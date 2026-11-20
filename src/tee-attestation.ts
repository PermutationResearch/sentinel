import {
	type PrivatePaymentHash,
	privatePaymentDomainHash,
} from "./private-payment-crypto.js";

export type TeePlatform = "intel_tdx" | "amd_sev_snp" | "aws_nitro_enclave";
export type TeeRegistryRole = "tee_security_admin" | "tee_measurement_approver";

export type TeeRegistryActor = {
	organizationId: string;
	actorId: string;
	roles: readonly TeeRegistryRole[];
};

export type TeeMeasurement = {
	organizationId: string;
	platform: TeePlatform;
	measurementHash: PrivatePaymentHash;
	status: "PENDING_APPROVAL" | "ACTIVE" | "REVOKED";
	registeredBy: string;
	approvedBy?: string;
	registeredAt: string;
	approvedAt?: string;
	validUntil: string;
	revokedAt?: string;
	revocationReason?: string;
};

export type TeeQuote = {
	provider: string;
	platform: TeePlatform;
	measurementHash: PrivatePaymentHash;
	quoteHash: PrivatePaymentHash;
	nonceHash: PrivatePaymentHash;
	ephemeralPublicKeyHash: PrivatePaymentHash;
	issuedAt: string;
	expiresAt: string;
	tcbStatus: "current" | "out_of_date" | "revoked";
	signature: string;
};

export interface TeeQuoteProviderAdapter {
	readonly provider: string;
	verifyQuoteSignature(quote: TeeQuote): Promise<boolean>;
}

export type TeeAttestationReceipt = {
	receiptHash: PrivatePaymentHash;
	organizationId: string;
	instructionId: string;
	provider: string;
	platform: TeePlatform;
	measurementHash: PrivatePaymentHash;
	quoteHash: PrivatePaymentHash;
	nonceHash: PrivatePaymentHash;
	ephemeralPublicKeyHash: PrivatePaymentHash;
	verifiedAt: string;
	expiresAt: string;
	registryStatus: "ACTIVE";
	liveSettlementEnabled: false;
};

function assertHash(value: string, field: string): void {
	if (!/^sha256:[a-f0-9]{64}$/.test(value))
		throw new Error(`${field} must be a normalized SHA-256 hash`);
}

function requireRole(actor: TeeRegistryActor, role: TeeRegistryRole): void {
	if (!actor.roles.includes(role))
		throw new Error(`Authenticated role ${role} is required`);
}

function measurementKey(
	organizationId: string,
	platform: TeePlatform,
	measurementHash: PrivatePaymentHash,
): string {
	return `${organizationId}:${platform}:${measurementHash}`;
}

function validTime(value: string, field: string): number {
	const parsed = Date.parse(value);
	if (!Number.isFinite(parsed))
		throw new Error(`${field} must be an ISO timestamp`);
	return parsed;
}

export class TeeMeasurementRegistry {
	private readonly measurements = new Map<string, TeeMeasurement>();
	private readonly consumedQuoteContexts = new Set<string>();

	register(
		actor: TeeRegistryActor,
		input: Omit<
			TeeMeasurement,
			"organizationId" | "status" | "registeredBy" | "registeredAt"
		> & {
			registeredAt: string;
		},
	): TeeMeasurement {
		requireRole(actor, "tee_security_admin");
		assertHash(input.measurementHash, "measurementHash");
		if (
			validTime(input.validUntil, "validUntil") <=
			validTime(input.registeredAt, "registeredAt")
		)
			throw new Error("TEE measurement validity period is invalid");
		const key = measurementKey(
			actor.organizationId,
			input.platform,
			input.measurementHash,
		);
		if (this.measurements.has(key))
			throw new Error("TEE measurement is already registered");
		const record: TeeMeasurement = {
			organizationId: actor.organizationId,
			platform: input.platform,
			measurementHash: input.measurementHash,
			status: "PENDING_APPROVAL",
			registeredBy: actor.actorId,
			registeredAt: input.registeredAt,
			validUntil: input.validUntil,
		};
		this.measurements.set(key, record);
		return structuredClone(record);
	}

	approve(
		actor: TeeRegistryActor,
		input: {
			platform: TeePlatform;
			measurementHash: PrivatePaymentHash;
			approvedAt: string;
		},
	): TeeMeasurement {
		requireRole(actor, "tee_measurement_approver");
		const key = measurementKey(
			actor.organizationId,
			input.platform,
			input.measurementHash,
		);
		const record = this.measurements.get(key);
		if (!record || record.status !== "PENDING_APPROVAL")
			throw new Error("Pending TEE measurement was not found");
		if (record.registeredBy === actor.actorId)
			throw new Error(
				"TEE measurement registration and approval require different actors",
			);
		if (
			validTime(input.approvedAt, "approvedAt") >=
			validTime(record.validUntil, "validUntil")
		)
			throw new Error("Expired TEE measurement cannot be approved");
		record.status = "ACTIVE";
		record.approvedBy = actor.actorId;
		record.approvedAt = input.approvedAt;
		return structuredClone(record);
	}

	revoke(
		actor: TeeRegistryActor,
		input: {
			platform: TeePlatform;
			measurementHash: PrivatePaymentHash;
			revokedAt: string;
			reason: string;
		},
	): TeeMeasurement {
		requireRole(actor, "tee_security_admin");
		const key = measurementKey(
			actor.organizationId,
			input.platform,
			input.measurementHash,
		);
		const record = this.measurements.get(key);
		if (!record || record.status === "REVOKED")
			throw new Error("Active TEE measurement was not found");
		if (!input.reason.trim())
			throw new Error("TEE revocation reason is required");
		record.status = "REVOKED";
		record.revokedAt = input.revokedAt;
		record.revocationReason = input.reason;
		return structuredClone(record);
	}

	/** The registry's current view of one measurement, if it knows it. */
	measurement(
		organizationId: string,
		platform: TeePlatform,
		measurementHash: PrivatePaymentHash,
	): TeeMeasurement | undefined {
		const record = this.measurements.get(
			measurementKey(organizationId, platform, measurementHash),
		);
		return record && structuredClone(record);
	}

	async verifyQuote(input: {
		organizationId: string;
		instructionId: string;
		quote: TeeQuote;
		expectedNonceHash: PrivatePaymentHash;
		expectedEphemeralPublicKeyHash: PrivatePaymentHash;
		verifiedAt: string;
		providerAdapter: TeeQuoteProviderAdapter;
	}): Promise<TeeAttestationReceipt> {
		const now = validTime(input.verifiedAt, "verifiedAt");
		const quote = input.quote;
		for (const [field, value] of [
			["measurementHash", quote.measurementHash],
			["quoteHash", quote.quoteHash],
			["nonceHash", quote.nonceHash],
			["ephemeralPublicKeyHash", quote.ephemeralPublicKeyHash],
			["expectedNonceHash", input.expectedNonceHash],
			["expectedEphemeralPublicKeyHash", input.expectedEphemeralPublicKeyHash],
		] as const)
			assertHash(value, field);
		if (input.providerAdapter.provider !== quote.provider)
			throw new Error("TEE quote provider adapter does not match the quote");
		if (
			quote.nonceHash !== input.expectedNonceHash ||
			quote.ephemeralPublicKeyHash !== input.expectedEphemeralPublicKeyHash
		)
			throw new Error(
				"TEE quote is not bound to the expected nonce and ephemeral key",
			);
		if (quote.tcbStatus !== "current")
			throw new Error("TEE quote TCB is not current");
		if (
			now < validTime(quote.issuedAt, "quote.issuedAt") ||
			now >= validTime(quote.expiresAt, "quote.expiresAt")
		)
			throw new Error("TEE quote is outside its validity period");
		const registryKey = measurementKey(
			input.organizationId,
			quote.platform,
			quote.measurementHash,
		);
		const measurement = this.measurements.get(registryKey);
		if (
			!measurement ||
			measurement.status !== "ACTIVE" ||
			now >= validTime(measurement.validUntil, "measurement.validUntil")
		)
			throw new Error("TEE measurement is not active and current");
		if (
			measurement.approvedAt &&
			validTime(quote.issuedAt, "quote.issuedAt") <
				validTime(measurement.approvedAt, "measurement.approvedAt")
		)
			throw new Error("TEE quote predates measurement approval");
		const contextKey = `${input.organizationId}:${quote.quoteHash}`;
		if (this.consumedQuoteContexts.has(contextKey))
			throw new Error("TEE quote context was already consumed");
		if (!(await input.providerAdapter.verifyQuoteSignature(quote)))
			throw new Error("TEE quote signature verification failed");
		this.consumedQuoteContexts.add(contextKey);
		return {
			receiptHash: privatePaymentDomainHash(
				"tee-attestation-receipt",
				input.organizationId,
				input.instructionId,
				quote.quoteHash,
				input.verifiedAt,
			),
			organizationId: input.organizationId,
			instructionId: input.instructionId,
			provider: quote.provider,
			platform: quote.platform,
			measurementHash: quote.measurementHash,
			quoteHash: quote.quoteHash,
			nonceHash: quote.nonceHash,
			ephemeralPublicKeyHash: quote.ephemeralPublicKeyHash,
			verifiedAt: input.verifiedAt,
			expiresAt: quote.expiresAt,
			registryStatus: "ACTIVE",
			liveSettlementEnabled: false,
		};
	}
}
