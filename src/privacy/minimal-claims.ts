import {
	createHash,
	createPrivateKey,
	createPublicKey,
	type KeyObject,
	randomUUID,
	sign,
	verify,
} from "node:crypto";
import type { Loan, SignedAttestation } from "../asset-passport.js";
import type { CustodyComplianceCase } from "../custody-compliance.js";
import { type Pool, withOrganizationPgTransaction } from "../pg-storage.js";
import type { DataPurpose } from "./data-inventory.js";
import {
	derivePairwiseSubjectReference,
	isPairwiseSubjectReference,
} from "./subject-reference.js";

export const MINIMAL_CLAIM_TYPES = [
	"identity.kyc.satisfied.v1",
	"identity.kyb.satisfied.v1",
	"screening.sanctions.clear.v1",
	"asset.custody.controlled.v1",
	"asset.title.clear.v1",
	"credit.repayment.outcome.v1",
] as const;
export type MinimalClaimType = (typeof MINIMAL_CLAIM_TYPES)[number];

export type MinimalClaimValue =
	| { result: "satisfied" }
	| { result: "no_match" }
	| { result: "controlled" }
	| { result: "clear" }
	| {
			outcome:
				| "repaid_on_time"
				| "repaid_late"
				| "recovered_in_full"
				| "partially_recovered"
				| "loss_realized";
			recoveryBand:
				| "100_percent"
				| "75_to_99_percent"
				| "25_to_74_percent"
				| "under_25_percent";
			durationBand: "up_to_30_days" | "31_to_90_days" | "over_90_days";
	  };

export type MinimalClaimPayload = {
	version: "minimal-claim-v1";
	claimId: string;
	claimType: MinimalClaimType;
	issuerId: string;
	audienceOrganizationId: string;
	purpose: DataPurpose;
	subjectRef: string;
	jurisdiction: string;
	value: MinimalClaimValue;
	verificationPolicy: string;
	sourceRecordHash: string;
	evidenceDigest: string;
	issuedAt: string;
	expiresAt: string;
};

export type SignedMinimalClaim = {
	payload: MinimalClaimPayload;
	envelope: {
		algorithm: "Ed25519";
		keyId: string;
		payloadHash: string;
		signature: string;
	};
};

function stable(value: unknown): string {
	if (Array.isArray(value)) return `[${value.map(stable).join(",")}]`;
	if (value && typeof value === "object") {
		const record = value as Record<string, unknown>;
		return `{${Object.keys(record)
			.filter((key) => record[key] !== undefined)
			.sort()
			.map((key) => `${JSON.stringify(key)}:${stable(record[key])}`)
			.join(",")}}`;
	}
	return JSON.stringify(value);
}

function normalizedHash(value: string): string {
	return `sha256:${createHash("sha256").update(value).digest("hex")}`;
}

function assertSha256(value: string, field: string): void {
	if (!/^sha256:[a-f0-9]{64}$/.test(value))
		throw new Error(`${field} must be a normalized SHA-256 hash`);
}

function assertPairwise(value: string): void {
	if (!isPairwiseSubjectReference(value))
		throw new Error(
			"Minimal claims require a pairwise rotating subject reference",
		);
}

function claimBytes(payload: MinimalClaimPayload): Buffer {
	return Buffer.from(stable(payload), "utf8");
}

function assertClaimSemantics(input: {
	claimType: MinimalClaimType;
	purpose: DataPurpose;
	value: MinimalClaimValue;
}): void {
	const result = "result" in input.value ? input.value.result : undefined;
	if (
		input.claimType === "identity.kyc.satisfied.v1" ||
		input.claimType === "identity.kyb.satisfied.v1"
	) {
		if (
			result !== "satisfied" ||
			!["regulatory_compliance", "credit_underwriting"].includes(input.purpose)
		)
			throw new Error("Identity claim value or purpose is invalid");
		return;
	}
	if (input.claimType === "screening.sanctions.clear.v1") {
		if (
			result !== "no_match" ||
			!["regulatory_compliance", "credit_underwriting"].includes(input.purpose)
		)
			throw new Error("Sanctions claim value or purpose is invalid");
		return;
	}
	if (input.claimType === "asset.custody.controlled.v1") {
		if (result !== "controlled" || input.purpose !== "custody_and_title")
			throw new Error("Custody claim value or purpose is invalid");
		return;
	}
	if (input.claimType === "asset.title.clear.v1") {
		if (result !== "clear" || input.purpose !== "custody_and_title")
			throw new Error("Title claim value or purpose is invalid");
		return;
	}
	if (!("outcome" in input.value) || input.purpose !== "credit_underwriting")
		throw new Error("Repayment claim value or purpose is invalid");
}

export class MinimalClaimIssuer {
	private readonly privateKey: KeyObject;
	private readonly publicKey: KeyObject;
	readonly issuerId: string;
	readonly keyId: string;

	constructor(input: {
		issuerId: string;
		keyId: string;
		privateKeyPem: string;
		publicKeyPem?: string;
	}) {
		this.issuerId = input.issuerId.trim();
		this.keyId = input.keyId.trim();
		if (!this.issuerId || !this.keyId)
			throw new Error("Minimal claim issuer and signing key IDs are required");
		this.privateKey = createPrivateKey(input.privateKeyPem);
		this.publicKey = input.publicKeyPem
			? createPublicKey(input.publicKeyPem)
			: createPublicKey(this.privateKey);
	}

	issue(input: Omit<MinimalClaimPayload, "version" | "claimId" | "issuerId">) {
		assertPairwise(input.subjectRef);
		assertSha256(input.sourceRecordHash, "sourceRecordHash");
		assertSha256(input.evidenceDigest, "evidenceDigest");
		assertClaimSemantics(input);
		if (
			!input.audienceOrganizationId.trim() ||
			!input.verificationPolicy.trim() ||
			!/^[A-Z]{2}(?:-[A-Z0-9]{1,8})?$/.test(input.jurisdiction.toUpperCase())
		)
			throw new Error(
				"Minimal claim audience, jurisdiction, and policy are required",
			);
		const issuedAt = Date.parse(input.issuedAt);
		const expiresAt = Date.parse(input.expiresAt);
		if (
			!Number.isFinite(issuedAt) ||
			!Number.isFinite(expiresAt) ||
			expiresAt <= Math.max(Date.now(), issuedAt) ||
			expiresAt - issuedAt > 366 * 86_400_000 ||
			issuedAt > Date.now() + 5 * 60_000
		)
			throw new Error("Minimal claim validity period is invalid");
		const payload: MinimalClaimPayload = {
			version: "minimal-claim-v1",
			claimId: randomUUID(),
			issuerId: this.issuerId,
			...input,
		};
		const bytes = claimBytes(payload);
		return {
			payload,
			envelope: {
				algorithm: "Ed25519" as const,
				keyId: this.keyId,
				payloadHash: normalizedHash(bytes.toString("utf8")),
				signature: sign(null, bytes, this.privateKey).toString("base64url"),
			},
		};
	}

	verifySignature(claim: SignedMinimalClaim): boolean {
		try {
			const bytes = claimBytes(claim.payload);
			return (
				claim.payload.version === "minimal-claim-v1" &&
				claim.payload.issuerId === this.issuerId &&
				claim.envelope.algorithm === "Ed25519" &&
				claim.envelope.keyId === this.keyId &&
				claim.envelope.payloadHash === normalizedHash(bytes.toString("utf8")) &&
				verify(
					null,
					bytes,
					this.publicKey,
					Buffer.from(claim.envelope.signature, "base64url"),
				)
			);
		} catch {
			return false;
		}
	}
}

export type MinimalClaimVerification = {
	valid: boolean;
	reason:
		| "valid_signature_and_context"
		| "signature_invalid"
		| "audience_mismatch"
		| "purpose_mismatch"
		| "expired"
		| "not_yet_valid"
		| "revoked";
	revocationChecked: boolean;
};

export interface MinimalClaimRevocationResolver {
	isRevoked(
		organizationId: string,
		principalId: string,
		claimId: string,
	): Promise<boolean>;
}

export async function verifyMinimalClaim(input: {
	claim: SignedMinimalClaim;
	issuer: MinimalClaimIssuer;
	audienceOrganizationId: string;
	purpose: DataPurpose;
	principalId: string;
	revocations: MinimalClaimRevocationResolver;
	now?: number;
}): Promise<MinimalClaimVerification> {
	if (!input.issuer.verifySignature(input.claim))
		return {
			valid: false,
			reason: "signature_invalid",
			revocationChecked: false,
		};
	if (
		input.claim.payload.audienceOrganizationId !== input.audienceOrganizationId
	)
		return {
			valid: false,
			reason: "audience_mismatch",
			revocationChecked: false,
		};
	if (input.claim.payload.purpose !== input.purpose)
		return {
			valid: false,
			reason: "purpose_mismatch",
			revocationChecked: false,
		};
	const now = input.now ?? Date.now();
	if (Date.parse(input.claim.payload.issuedAt) > now + 5 * 60_000)
		return { valid: false, reason: "not_yet_valid", revocationChecked: false };
	if (Date.parse(input.claim.payload.expiresAt) <= now)
		return { valid: false, reason: "expired", revocationChecked: false };
	if (
		await input.revocations.isRevoked(
			input.audienceOrganizationId,
			input.principalId,
			input.claim.payload.claimId,
		)
	)
		return { valid: false, reason: "revoked", revocationChecked: true };
	return {
		valid: true,
		reason: "valid_signature_and_context",
		revocationChecked: true,
	};
}

function complianceClaimType(
	caseType: CustodyComplianceCase["caseType"],
): Extract<
	MinimalClaimType,
	| "identity.kyc.satisfied.v1"
	| "identity.kyb.satisfied.v1"
	| "screening.sanctions.clear.v1"
> {
	if (caseType === "kyc") return "identity.kyc.satisfied.v1";
	if (caseType === "kyb") return "identity.kyb.satisfied.v1";
	if (caseType === "sanctions") return "screening.sanctions.clear.v1";
	throw new Error("Compliance case type does not map to a minimal claim");
}

export function issueComplianceMinimalClaim(input: {
	issuer: MinimalClaimIssuer;
	complianceCase: CustodyComplianceCase;
	purpose: "regulatory_compliance" | "credit_underwriting";
	verificationPolicy: string;
}): SignedMinimalClaim {
	const item = input.complianceCase;
	if (
		item.status !== "cleared" ||
		!item.reviewerOne ||
		!item.reviewerTwo ||
		item.reviewerOne === item.reviewerTwo ||
		!item.resultHash ||
		!item.expiresAt ||
		Date.parse(item.expiresAt) <= Date.now()
	)
		throw new Error(
			"Only current, dual-reviewed cleared compliance cases can become claims",
		);
	assertPairwise(item.subjectRefHash);
	assertSha256(item.resultHash, "compliance resultHash");
	const claimType = complianceClaimType(item.caseType);
	const claimSubjectRef = derivePairwiseSubjectReference({
		organizationId: item.organizationId,
		context: `minimal-claim:${claimType}:${input.purpose}`,
		subjectId: item.subjectRefHash,
	});
	return input.issuer.issue({
		claimType,
		audienceOrganizationId: item.organizationId,
		purpose: input.purpose,
		subjectRef: claimSubjectRef,
		jurisdiction: item.jurisdiction,
		value: {
			result: item.caseType === "sanctions" ? "no_match" : "satisfied",
		},
		verificationPolicy: input.verificationPolicy,
		sourceRecordHash: normalizedHash(
			stable({
				caseId: item.caseId,
				caseType: item.caseType,
				status: item.status,
				reviewers: [item.reviewerOne, item.reviewerTwo].sort(),
				updatedAt: item.updatedAt,
			}),
		),
		evidenceDigest: item.resultHash,
		issuedAt: new Date().toISOString(),
		expiresAt: item.expiresAt,
	});
}

function evidenceDigest(attestation: SignedAttestation): string {
	const hashes = attestation.evidence.map((item) => item.hash).sort();
	if (hashes.length === 0)
		throw new Error("Attestation has no evidence anchors");
	for (const hash of hashes) assertSha256(hash, "attestation evidence hash");
	return normalizedHash(stable(hashes));
}

function issueAssetMinimalClaim(input: {
	issuer: MinimalClaimIssuer;
	organizationId: string;
	assetId: string;
	attestation: SignedAttestation;
	claimType: "asset.custody.controlled.v1" | "asset.title.clear.v1";
	verificationPolicy: string;
}): SignedMinimalClaim {
	const expectedSchema =
		input.claimType === "asset.custody.controlled.v1"
			? "asset.custody.accepted.v1"
			: "asset.title.cleared.v1";
	if (
		input.attestation.assetId !== input.assetId ||
		input.attestation.schema !== expectedSchema ||
		Date.parse(input.attestation.expiresAt) <= Date.now()
	)
		throw new Error("A current matching signed attestation is required");
	const subjectRef = derivePairwiseSubjectReference({
		organizationId: input.organizationId,
		context: `minimal-claim:${input.claimType}:custody_and_title`,
		subjectId: input.assetId,
	});
	return input.issuer.issue({
		claimType: input.claimType,
		audienceOrganizationId: input.organizationId,
		purpose: "custody_and_title",
		subjectRef,
		jurisdiction: input.attestation.jurisdiction,
		value: {
			result:
				input.claimType === "asset.custody.controlled.v1"
					? "controlled"
					: "clear",
		},
		verificationPolicy: input.verificationPolicy,
		sourceRecordHash: normalizedHash(
			stable({
				attestationId: input.attestation.attestationId,
				schema: input.attestation.schema,
				issuerProviderId: input.attestation.issuerProviderId,
				issuedAt: input.attestation.issuedAt,
				verifiedAt: input.attestation.verifiedAt,
			}),
		),
		evidenceDigest: evidenceDigest(input.attestation),
		issuedAt: new Date().toISOString(),
		expiresAt: input.attestation.expiresAt,
	});
}

export function issueCustodyMinimalClaim(
	input: Omit<Parameters<typeof issueAssetMinimalClaim>[0], "claimType">,
) {
	return issueAssetMinimalClaim({
		...input,
		claimType: "asset.custody.controlled.v1",
	});
}

export function issueTitleMinimalClaim(
	input: Omit<Parameters<typeof issueAssetMinimalClaim>[0], "claimType">,
) {
	return issueAssetMinimalClaim({
		...input,
		claimType: "asset.title.clear.v1",
	});
}

function recoveryBand(bps: number) {
	if (bps >= 10_000) return "100_percent" as const;
	if (bps >= 7_500) return "75_to_99_percent" as const;
	if (bps >= 2_500) return "25_to_74_percent" as const;
	return "under_25_percent" as const;
}

function durationBand(days: number) {
	if (days <= 30) return "up_to_30_days" as const;
	if (days <= 90) return "31_to_90_days" as const;
	return "over_90_days" as const;
}

export function issueRepaymentMinimalClaim(input: {
	issuer: MinimalClaimIssuer;
	loan: Loan;
	verificationPolicy: string;
	expiresAt?: string;
}): SignedMinimalClaim {
	const loan = input.loan;
	if (!isPairwiseSubjectReference(loan.borrowerRef))
		throw new Error("Repayment claims require a pairwise borrower reference");
	if (
		!(["repaid", "recovered", "written_off"] as const).includes(
			loan.status as never,
		)
	)
		throw new Error("Repayment claims require a terminal facility outcome");
	const recoveredPrincipal = Math.min(
		loan.principalCents,
		loan.principalCents - loan.remainingPrincipalCents + loan.recoveredCents,
	);
	const recoveredBps = Math.max(
		0,
		Math.round((recoveredPrincipal / loan.principalCents) * 10_000),
	);
	const wasLate = loan.paymentSchedule.some(
		(installment) => installment.status === "past_due",
	);
	let outcome: Extract<MinimalClaimValue, { outcome: string }>["outcome"];
	if (loan.status === "repaid")
		outcome = wasLate ? "repaid_late" : "repaid_on_time";
	else if (loan.status === "recovered" && recoveredBps >= 10_000)
		outcome = "recovered_in_full";
	else if (loan.status === "recovered") outcome = "partially_recovered";
	else outcome = "loss_realized";
	const issuedAt = new Date().toISOString();
	const claimSubjectRef = derivePairwiseSubjectReference({
		organizationId: loan.organizationId,
		context: "minimal-claim:credit.repayment.outcome.v1:credit_underwriting",
		subjectId: loan.borrowerRef,
	});
	return input.issuer.issue({
		claimType: "credit.repayment.outcome.v1",
		audienceOrganizationId: loan.organizationId,
		purpose: "credit_underwriting",
		subjectRef: claimSubjectRef,
		jurisdiction: loan.fundingEvidence.jurisdiction,
		value: {
			outcome,
			recoveryBand: recoveryBand(recoveredBps),
			durationBand: durationBand(loan.durationDays),
		},
		verificationPolicy: input.verificationPolicy,
		sourceRecordHash: normalizedHash(
			stable({
				loanId: loan.loanId,
				status: loan.status,
				principalCents: loan.principalCents,
				remainingPrincipalCents: loan.remainingPrincipalCents,
				recoveredCents: loan.recoveredCents,
				writtenOffCents: loan.writtenOffCents,
				realizedLossCents: loan.realizedLossCents,
				paymentSchedule: loan.paymentSchedule,
			}),
		),
		evidenceDigest: normalizedHash(
			stable({
				fundingEvidenceHash: loan.fundingEvidenceHash,
				complianceCaseIds: [...loan.complianceCaseIds].sort(),
			}),
		),
		issuedAt,
		expiresAt:
			input.expiresAt ?? new Date(Date.now() + 90 * 86_400_000).toISOString(),
	});
}

export const MINIMAL_CLAIMS_POSTGRES_DDL = `
CREATE TABLE IF NOT EXISTS privacy_minimal_claims (
	claim_id UUID PRIMARY KEY,
	organization_id TEXT NOT NULL,
	claim_type TEXT NOT NULL,
	issuer_id TEXT NOT NULL,
	signing_key_id TEXT NOT NULL,
	purpose TEXT NOT NULL,
	subject_ref TEXT NOT NULL,
	claim_hash TEXT NOT NULL UNIQUE CHECK (claim_hash ~ '^sha256:[a-f0-9]{64}$'),
	issued_at TIMESTAMPTZ NOT NULL,
	expires_at TIMESTAMPTZ NOT NULL,
	registered_by TEXT NOT NULL,
	registered_at TIMESTAMPTZ NOT NULL DEFAULT now(),
	CHECK (expires_at > issued_at),
	CHECK (claim_type IN (
		'identity.kyc.satisfied.v1','identity.kyb.satisfied.v1','screening.sanctions.clear.v1',
		'asset.custody.controlled.v1','asset.title.clear.v1','credit.repayment.outcome.v1'
	)),
	CHECK (purpose IN (
		'regulatory_compliance','credit_underwriting','custody_and_title'
	)),
	CHECK (subject_ref ~ '^psr1_[0-9]+_[A-Za-z0-9_-]{43}$'),
	UNIQUE (organization_id,claim_id)
);
CREATE INDEX IF NOT EXISTS privacy_minimal_claim_subject_idx
	ON privacy_minimal_claims (organization_id,subject_ref,claim_type,expires_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS privacy_minimal_claim_binding_idx
	ON privacy_minimal_claims (organization_id,claim_id,subject_ref);

CREATE TABLE IF NOT EXISTS privacy_minimal_claim_revocations (
	revocation_id UUID PRIMARY KEY,
	organization_id TEXT NOT NULL,
	claim_id UUID NOT NULL,
	reason_code TEXT NOT NULL,
	revoked_by TEXT NOT NULL,
	revoked_at TIMESTAMPTZ NOT NULL,
	UNIQUE (organization_id,claim_id),
	FOREIGN KEY (organization_id,claim_id)
		REFERENCES privacy_minimal_claims(organization_id,claim_id) ON DELETE RESTRICT
);

CREATE OR REPLACE FUNCTION privacy_reject_claim_registry_delete()
RETURNS trigger AS $$
BEGIN
	RAISE EXCEPTION 'minimal claim registry is append-only';
END; $$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS privacy_minimal_claims_immutable ON privacy_minimal_claims;
CREATE TRIGGER privacy_minimal_claims_immutable
	BEFORE UPDATE OR DELETE ON privacy_minimal_claims
	FOR EACH ROW EXECUTE FUNCTION privacy_reject_claim_registry_delete();
DROP TRIGGER IF EXISTS privacy_claim_revocations_immutable ON privacy_minimal_claim_revocations;
CREATE TRIGGER privacy_claim_revocations_immutable
	BEFORE UPDATE OR DELETE ON privacy_minimal_claim_revocations
	FOR EACH ROW EXECUTE FUNCTION privacy_reject_claim_registry_delete();

DO $privacy_claim_rls$
DECLARE target_table TEXT;
BEGIN
	FOREACH target_table IN ARRAY ARRAY['privacy_minimal_claims','privacy_minimal_claim_revocations'] LOOP
		EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY',target_table);
		EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY',target_table);
		EXECUTE format('DROP POLICY IF EXISTS privacy_org_isolation ON %I',target_table);
		EXECUTE format(
			'CREATE POLICY privacy_org_isolation ON %I '
			|| 'USING (organization_id=NULLIF(current_setting(''app.organization_id'',true),'''') '
			|| 'AND NULLIF(current_setting(''app.principal_id'',true),'''') IS NOT NULL) '
			|| 'WITH CHECK (organization_id=NULLIF(current_setting(''app.organization_id'',true),'''') '
			|| 'AND NULLIF(current_setting(''app.principal_id'',true),'''') IS NOT NULL)',
			target_table
		);
	END LOOP;
END $privacy_claim_rls$;
`;

export class PostgresMinimalClaimRegistry
	implements MinimalClaimRevocationResolver
{
	constructor(private readonly pool: Pool) {}

	async initialize(): Promise<void> {
		await this.pool.query(MINIMAL_CLAIMS_POSTGRES_DDL);
	}

	async register(input: {
		claim: SignedMinimalClaim;
		principalId: string;
	}): Promise<void> {
		const { claim } = input;
		await withOrganizationPgTransaction(
			this.pool,
			{
				organizationId: claim.payload.audienceOrganizationId,
				principalId: input.principalId,
			},
			async (client) => {
				await client.query(
					`INSERT INTO privacy_minimal_claims
					 (claim_id,organization_id,claim_type,issuer_id,signing_key_id,purpose,subject_ref,
					  claim_hash,issued_at,expires_at,registered_by)
					 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
					[
						claim.payload.claimId,
						claim.payload.audienceOrganizationId,
						claim.payload.claimType,
						claim.payload.issuerId,
						claim.envelope.keyId,
						claim.payload.purpose,
						claim.payload.subjectRef,
						claim.envelope.payloadHash,
						claim.payload.issuedAt,
						claim.payload.expiresAt,
						input.principalId,
					],
				);
			},
		);
	}

	async revoke(input: {
		organizationId: string;
		claimId: string;
		reasonCode: string;
		principalId: string;
	}): Promise<boolean> {
		if (!input.reasonCode.trim())
			throw new Error("Claim revocation reason is required");
		return withOrganizationPgTransaction(this.pool, input, async (client) => {
			const { rows } = await client.query<{ claim_id: string }>(
				`INSERT INTO privacy_minimal_claim_revocations
					 (revocation_id,organization_id,claim_id,reason_code,revoked_by,revoked_at)
					 SELECT $1,$2,claim_id,$3,$4,now() FROM privacy_minimal_claims
					 WHERE claim_id=$5 AND organization_id=$2
					 ON CONFLICT (organization_id,claim_id) DO NOTHING RETURNING claim_id`,
				[
					randomUUID(),
					input.organizationId,
					input.reasonCode,
					input.principalId,
					input.claimId,
				],
			);
			return rows.length > 0;
		});
	}

	async isRevoked(
		organizationId: string,
		principalId: string,
		claimId: string,
	): Promise<boolean> {
		return withOrganizationPgTransaction(
			this.pool,
			{ organizationId, principalId },
			async (client) => {
				const { rows } = await client.query<{ revoked: boolean }>(
					`SELECT EXISTS (
					 SELECT 1 FROM privacy_minimal_claim_revocations
					 WHERE organization_id=$1 AND claim_id=$2
					) AS revoked`,
					[organizationId, claimId],
				);
				return rows[0]?.revoked === true;
			},
		);
	}
}
