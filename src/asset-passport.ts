import { createHash, randomUUID, verify } from "node:crypto";
import {
	type ComplianceEvidenceBinding,
	type CustodyComplianceCaseType,
	complianceSubjectReady,
	toComplianceSubjectReference,
} from "./custody-compliance.js";
import { assertCommitteeAuthorization } from "./custody-governance.js";
import { getActiveCustodyPolicy } from "./custody-policy.js";
import {
	fileMtimeMs,
	readJsonFile,
	withFileLock,
	writeJsonFileAtomic,
} from "./file-store.js";
import { derivePairwiseSubjectReference } from "./privacy/subject-reference.js";

/**
 * Custody-first collateral domain.  The passport is an operational record, not
 * a representation that a token itself conveys title.  Legal instruments and
 * the custodian/trustee register always outrank this record.
 */
export const ASSET_PASSPORT_POLICY_VERSION = "custody-first-pilot-v1";

export const AUTHORITY_HIERARCHY = [
	"governing_agreement",
	"official_title_or_lien_registry",
	"trustee_or_custodian_register",
	"signed_provider_attestation",
	"internal_asset_passport",
	"onchain_token_state",
	"self_reported_metadata",
] as const;

export const ASSET_STATES = [
	"DRAFT",
	"IDENTITY_VERIFIED",
	"AUTHENTICATED",
	"TITLE_CLEARED",
	"SPV_OWNED",
	"CUSTODY_ACCEPTED",
	"INSURED",
	"APPRAISED",
	"ENTITLEMENT_BOUND",
	"TOKENIZED",
	"ELIGIBLE",
	"PLEDGED",
	"FUNDED",
	"REPAID",
	"RELEASE_APPROVED",
	"REDEEMED",
	"DEFAULTED",
	"RIGHT_TRANSFERRED",
	"DELIVERY_OR_LIQUIDATION",
	"CLOSED",
] as const;

export type AssetPassportState = (typeof ASSET_STATES)[number];

export const PROVIDER_ROLES = [
	"identity_verifier",
	"authenticator",
	"title_verifier",
	"provenance_verifier",
	"stolen_property_verifier",
	"spv_operator",
	"trustee",
	"custodian",
	"insurer",
	"appraiser",
	"compliance_officer",
	"servicer",
	"liquidator",
	"legal_counsel",
	"security_auditor",
	"operational_auditor",
] as const;
export type ProviderRole = (typeof PROVIDER_ROLES)[number];

export const ATTESTATION_SCHEMAS = [
	"asset.identity.authenticated.v1",
	"asset.title.cleared.v1",
	"asset.provenance.verified.v1",
	"asset.stolen-check.cleared.v1",
	"asset.ownership.transferred.v1",
	"asset.custody.accepted.v1",
	"asset.condition.recorded.v1",
	"asset.insurance.active.v1",
	"asset.valuation.completed.v1",
	"asset.entitlement.bound.v1",
	"asset.entitlement.escrow-verified.v1",
	"asset.compliance.cleared.v1",
	"asset.release.authorized.v1",
	"asset.default.authorized.v1",
	"asset.right-transfer.completed.v1",
	"asset.delivery.completed.v1",
	"asset.liquidation.completed.v1",
] as const;
export type AttestationSchema = (typeof ATTESTATION_SCHEMAS)[number];

type EvidenceRef = { hash: string; uri?: string };

export type Provider = {
	providerId: string;
	organizationId: string;
	name: string;
	roles: ProviderRole[];
	jurisdictions: string[];
	/** PEM-encoded Ed25519 public key. Private signing keys never enter this API. */
	publicKeyPem: string;
	complianceSubjectRefHash: string;
	legalEntityRefHash: string;
	status: "active" | "suspended" | "revoked";
	createdAt: string;
};

export type AssetPassport = {
	assetId: string;
	organizationId: string;
	assetClass: string;
	jurisdiction: string;
	description: string;
	serialOrTitleRefHash?: string;
	physicalLocationRef?: string;
	spvComplianceRefHash: string;
	createdAt: string;
	createdBy: string;
	metadata?: Record<string, unknown>;
};

export type PassportEvent = {
	eventId: string;
	assetId: string;
	fromState: AssetPassportState | null;
	toState: AssetPassportState;
	actorRef: string;
	reason: string;
	evidenceRefs: EvidenceRef[];
	policyVersion: string;
	createdAt: string;
	previousEventHash: string | null;
	eventHash: string;
};

export type SignedAttestationInput = {
	attestationId?: string;
	schema: AttestationSchema;
	issuerProviderId: string;
	jurisdiction: string;
	claims: Record<string, unknown>;
	evidence: EvidenceRef[];
	issuedAt: string;
	expiresAt: string;
	supersedes?: string;
	/** base64 Ed25519 signature of canonicalAttestationPayload(input). */
	signature: string;
};

export type SignedAttestation = SignedAttestationInput & {
	attestationId: string;
	assetId: string;
	verifiedAt: string;
};

export type AttestationRevocation = {
	attestationId: string;
	reason: string;
	actorRef: string;
	revokedAt: string;
};

export type EntitlementBinding = {
	bindingId: string;
	assetId: string;
	legalAgreementRefHash: string;
	custodianWithdrawalRegisterRefHash: string;
	trusteeProviderId: string;
	custodianProviderId: string;
	chainId?: number;
	contractAddress?: string;
	tokenId?: string;
	escrowReference?: string;
	status: "bound" | "tokenized" | "pledged" | "right_transferred" | "released";
	createdAt: string;
};

export type ValuationResult = {
	assetId: string;
	policyVersion: string;
	marketValueCents: number;
	forcedSaleValueCents: number;
	netLiquidationValueCents: number;
	maximumPrincipalCents: number;
	advanceRateBps: number;
	liquidityHaircutBps: number;
	calculatedAt: string;
};

export type EligibilityDecision = {
	assetId: string;
	eligible: boolean;
	policyVersion: string;
	reasonCodes: string[];
	missingSchemas: AttestationSchema[];
	valuation: ValuationResult | null;
	checkedAt: string;
};

export type LedgerLine = {
	account: string;
	debitCents: number;
	creditCents: number;
};
export type JournalEntry = {
	journalId: string;
	loanId: string;
	idempotencyKey: string;
	commandPayloadHash: string;
	actorRef: string;
	previousJournalHash: string | null;
	journalHash: string;
	command:
		| "fund"
		| "accrue_interest"
		| "assess_fee"
		| "repay"
		| "default"
		| "recover"
		| "expense"
		| "write_off"
		| "refund";
	currency: string;
	externalSettlementRef?: string;
	lines: LedgerLine[];
	createdAt: string;
};
export type Loan = {
	loanId: string;
	organizationId: string;
	assetId: string;
	principalCents: number;
	remainingPrincipalCents: number;
	aprBps: number;
	durationDays: number;
	fundedAt: string;
	maturesAt: string;
	originationFeeCents: number;
	accruedInterestCents: number;
	accruedFeeCents: number;
	paidInterestCents: number;
	paidFeeCents: number;
	expenseCents: number;
	writtenOffCents: number;
	writtenOffInterestCents: number;
	writtenOffFeeCents: number;
	realizedLossCents: number;
	lastAccruedAt: string;
	paymentSchedule: Array<{
		installment: number;
		dueAt: string;
		principalDueCents: number;
		interestDueCents: number;
		feeDueCents: number;
		status: "scheduled" | "paid" | "past_due";
	}>;
	defaultedPrincipalCents: number;
	recoveredCents: number;
	recoveryIncomeCents: number;
	recoveryCutoffAt?: string;
	currency: string;
	lenderRef: string;
	borrowerRef: string;
	borrowerType?: "business" | "individual" | "agent";
	borrowerAgentId?: number;
	securityClientId?: string;
	borrowerComplianceRefHash: string;
	beneficialOwnerComplianceRefHashes: string[];
	lenderComplianceRefHash: string;
	spvComplianceRefHash: string;
	providerComplianceRefHashes: string[];
	complianceCaseIds: string[];
	fundingEvidenceHash: string;
	fundingEvidence: {
		jurisdiction: string;
		trusteeProviderId: string;
		custodianProviderId: string;
		legalAgreementRefHash: string;
		custodianWithdrawalRegisterRefHash: string;
		chainId: number;
		contractAddress: string;
		tokenId: string;
		escrowReference: string;
		committeeProposalId: string;
		complianceCaseIds: string[];
		complianceBindings: ComplianceEvidenceBinding[];
		attestationIds: string[];
		pledgedEventHash: string;
		eligibilityCheckedAt: string;
	};
	committeeProposalId: string;
	status: "funded" | "repaid" | "defaulted" | "recovered" | "written_off";
	createdAt: string;
};

type AssetDb = {
	assets: AssetPassport[];
	providers: Provider[];
	events: PassportEvent[];
	attestations: SignedAttestation[];
	revocations: AttestationRevocation[];
	bindings: EntitlementBinding[];
	loans: Loan[];
	journal: JournalEntry[];
};

const EMPTY_DB: AssetDb = {
	assets: [],
	providers: [],
	events: [],
	attestations: [],
	revocations: [],
	bindings: [],
	loans: [],
	journal: [],
};

const ROLE_FOR_SCHEMA: Record<AttestationSchema, ProviderRole[]> = {
	"asset.identity.authenticated.v1": ["identity_verifier", "authenticator"],
	"asset.title.cleared.v1": ["title_verifier"],
	"asset.provenance.verified.v1": ["provenance_verifier"],
	"asset.stolen-check.cleared.v1": ["stolen_property_verifier"],
	"asset.ownership.transferred.v1": ["spv_operator", "trustee"],
	"asset.custody.accepted.v1": ["custodian"],
	"asset.condition.recorded.v1": ["custodian", "authenticator"],
	"asset.insurance.active.v1": ["insurer"],
	"asset.valuation.completed.v1": ["appraiser"],
	"asset.entitlement.bound.v1": ["trustee", "custodian"],
	"asset.entitlement.escrow-verified.v1": ["trustee", "custodian"],
	"asset.compliance.cleared.v1": ["compliance_officer"],
	"asset.release.authorized.v1": ["trustee", "custodian", "servicer"],
	"asset.default.authorized.v1": ["servicer", "trustee"],
	"asset.right-transfer.completed.v1": ["trustee", "custodian"],
	"asset.delivery.completed.v1": ["custodian", "liquidator"],
	"asset.liquidation.completed.v1": ["liquidator", "trustee"],
};

const STATE_REQUIREMENTS: Partial<
	Record<AssetPassportState, AttestationSchema[]>
> = {
	IDENTITY_VERIFIED: ["asset.identity.authenticated.v1"],
	AUTHENTICATED: ["asset.identity.authenticated.v1"],
	TITLE_CLEARED: [
		"asset.title.cleared.v1",
		"asset.provenance.verified.v1",
		"asset.stolen-check.cleared.v1",
	],
	SPV_OWNED: ["asset.ownership.transferred.v1"],
	CUSTODY_ACCEPTED: [
		"asset.custody.accepted.v1",
		"asset.condition.recorded.v1",
	],
	INSURED: ["asset.insurance.active.v1"],
	APPRAISED: ["asset.valuation.completed.v1"],
	ENTITLEMENT_BOUND: ["asset.entitlement.bound.v1"],
	RELEASE_APPROVED: ["asset.release.authorized.v1"],
	DEFAULTED: ["asset.default.authorized.v1"],
	RIGHT_TRANSFERRED: ["asset.right-transfer.completed.v1"],
};

const FUNDING_REQUIREMENTS: AttestationSchema[] = [
	"asset.identity.authenticated.v1",
	"asset.title.cleared.v1",
	"asset.provenance.verified.v1",
	"asset.stolen-check.cleared.v1",
	"asset.ownership.transferred.v1",
	"asset.custody.accepted.v1",
	"asset.condition.recorded.v1",
	"asset.insurance.active.v1",
	"asset.valuation.completed.v1",
	"asset.entitlement.bound.v1",
	"asset.entitlement.escrow-verified.v1",
	"asset.compliance.cleared.v1",
];

const LINEAGE: Record<AssetPassportState, AssetPassportState[]> = {
	DRAFT: [],
	IDENTITY_VERIFIED: ["DRAFT"],
	AUTHENTICATED: ["IDENTITY_VERIFIED"],
	TITLE_CLEARED: ["AUTHENTICATED"],
	SPV_OWNED: ["TITLE_CLEARED"],
	CUSTODY_ACCEPTED: ["SPV_OWNED"],
	INSURED: ["CUSTODY_ACCEPTED"],
	APPRAISED: ["INSURED"],
	ENTITLEMENT_BOUND: ["APPRAISED"],
	TOKENIZED: ["ENTITLEMENT_BOUND"],
	ELIGIBLE: ["TOKENIZED"],
	PLEDGED: ["ELIGIBLE"],
	FUNDED: ["PLEDGED"],
	REPAID: ["FUNDED"],
	RELEASE_APPROVED: ["REPAID"],
	REDEEMED: ["RELEASE_APPROVED"],
	DEFAULTED: ["FUNDED"],
	RIGHT_TRANSFERRED: ["DEFAULTED"],
	DELIVERY_OR_LIQUIDATION: ["RIGHT_TRANSFERRED"],
	CLOSED: ["REDEEMED", "DELIVERY_OR_LIQUIDATION"],
};

export class PassportConflictError extends Error {
	constructor(message: string) {
		super(message);
		this.name = "PassportConflictError";
	}
}
export class PassportGateError extends Error {
	constructor(public readonly decision: EligibilityDecision) {
		super(`Asset is not eligible: ${decision.reasonCodes.join(", ")}`);
		this.name = "PassportGateError";
	}
}

function passportFile(): string {
	return process.env.ASSET_PASSPORT_FILE ?? "./data/asset-passports.json";
}
function hash(value: unknown): string {
	return createHash("sha256").update(stableStringify(value)).digest("hex");
}
function now(): string {
	return new Date().toISOString();
}
function dbRead(): AssetDb {
	return readJsonFile<AssetDb>(passportFile(), EMPTY_DB);
}
function isFinitePositive(value: unknown): value is number {
	return typeof value === "number" && Number.isSafeInteger(value) && value > 0;
}

function stableStringify(value: unknown): string {
	if (Array.isArray(value)) return `[${value.map(stableStringify).join(",")} ]`;
	if (value && typeof value === "object") {
		const object = value as Record<string, unknown>;
		return `{${Object.keys(object)
			.filter((key) => object[key] !== undefined)
			.sort()
			.map((key) => `${JSON.stringify(key)}:${stableStringify(object[key])}`)
			.join(",")}}`;
	}
	return JSON.stringify(value);
}

function claimRef(claims: Record<string, unknown>, key: string): string | null {
	const value = claims[key];
	return typeof value === "string" && value.length >= 16 ? value : null;
}

function claimTrue(claims: Record<string, unknown>, key: string): boolean {
	return claims[key] === true;
}

function assertAttestationClaims(
	schema: AttestationSchema,
	claims: Record<string, unknown>,
): void {
	const requireRefs = (...keys: string[]) => {
		if (keys.some((key) => !claimRef(claims, key)))
			throw new PassportConflictError(
				`${schema} requires claim references: ${keys.join(", ")}`,
			);
	};
	const requireTrue = (...keys: string[]) => {
		if (keys.some((key) => !claimTrue(claims, key)))
			throw new PassportConflictError(
				`${schema} requires affirmative claims: ${keys.join(", ")}`,
			);
	};

	switch (schema) {
		case "asset.identity.authenticated.v1":
			requireRefs("assetIdentityRefHash");
			requireTrue("authenticated");
			break;
		case "asset.title.cleared.v1":
			requireRefs("titleRefHash", "lienSearchRefHash");
			requireTrue("titleClear", "lienClear");
			break;
		case "asset.provenance.verified.v1":
			requireRefs("provenanceRefHash");
			requireTrue("verified");
			break;
		case "asset.stolen-check.cleared.v1":
			requireRefs("stolenPropertySearchRefHash");
			requireTrue("clear");
			break;
		case "asset.ownership.transferred.v1":
			requireRefs("transferInstrumentRefHash", "spvRefHash");
			requireTrue("completed", "bankruptcyRemote");
			break;
		case "asset.custody.accepted.v1":
			requireRefs("vaultReceiptRefHash", "custodyRegisterRefHash");
			requireTrue("accepted", "physicalPossession");
			break;
		case "asset.condition.recorded.v1":
			requireRefs("conditionReportRefHash");
			requireTrue("recorded");
			break;
		case "asset.insurance.active.v1":
			requireRefs("policyRefHash");
			requireTrue("active");
			if (!isFinitePositive(claims.coverageCents))
				throw new PassportConflictError(
					"asset.insurance.active.v1 requires positive coverageCents",
				);
			break;
		case "asset.valuation.completed.v1":
			requireRefs("appraisalRefHash");
			if (!isFinitePositive(claims.marketValueCents))
				throw new PassportConflictError(
					"asset.valuation.completed.v1 requires positive marketValueCents",
				);
			break;
		case "asset.entitlement.bound.v1":
			requireRefs(
				"legalAgreementRefHash",
				"custodianWithdrawalRegisterRefHash",
			);
			requireTrue("acknowledged");
			break;
		case "asset.entitlement.escrow-verified.v1":
			requireRefs(
				"escrowReference",
				"verificationRefHash",
				"blockHash",
				"contractCodeHash",
			);
			requireTrue("tokenExists", "escrowed", "escrowOwnerMatches");
			if (
				!Number.isSafeInteger(claims.chainId) ||
				!isFinitePositive(claims.blockNumber) ||
				typeof claims.contractAddress !== "string" ||
				!/^0x[a-f0-9]{40}$/.test(claims.contractAddress) ||
				typeof claims.escrowContractAddress !== "string" ||
				!/^0x[a-f0-9]{40}$/.test(claims.escrowContractAddress) ||
				typeof claims.blockHash !== "string" ||
				!/^0x[a-f0-9]{64}$/.test(claims.blockHash) ||
				typeof claims.contractCodeHash !== "string" ||
				!/^0x[a-f0-9]{64}$/.test(claims.contractCodeHash) ||
				typeof claims.tokenId !== "string" ||
				claims.tokenId.length === 0
			)
				throw new PassportConflictError(
					"asset.entitlement.escrow-verified.v1 requires normalized chain, contract, and token claims",
				);
			break;
		case "asset.compliance.cleared.v1":
			requireRefs("resultHash");
			requireTrue("cleared");
			break;
		case "asset.release.authorized.v1":
		case "asset.default.authorized.v1":
		case "asset.right-transfer.completed.v1":
		case "asset.delivery.completed.v1":
		case "asset.liquidation.completed.v1":
			requireRefs("loanId", "instructionRefHash");
			requireTrue(
				schema.endsWith("authorized.v1") ? "authorized" : "completed",
			);
			break;
	}
}

export function canonicalAttestationPayload(
	input: SignedAttestationInput,
	assetId: string,
): string {
	return stableStringify({
		assetId,
		schema: input.schema,
		issuerProviderId: input.issuerProviderId,
		jurisdiction: input.jurisdiction,
		claims: input.claims,
		evidence: input.evidence,
		issuedAt: input.issuedAt,
		expiresAt: input.expiresAt,
		supersedes: input.supersedes ?? null,
	});
}

function currentState(db: AssetDb, assetId: string): AssetPassportState {
	return (
		db.events.filter((event) => event.assetId === assetId).at(-1)?.toState ??
		"DRAFT"
	);
}

function passportEventChainValid(db: AssetDb, assetId: string): boolean {
	const events = db.events.filter((event) => event.assetId === assetId);
	return events.every((event, index) => {
		const { eventHash, ...base } = event;
		return (
			eventHash === hash(base) &&
			base.previousEventHash ===
				(index === 0 ? null : events[index - 1].eventHash)
		);
	});
}

export function verifyPassportEventChain(assetId: string): boolean {
	return passportEventChainValid(dbRead(), assetId);
}

function loanJournalChainValid(db: AssetDb, loanId: string): boolean {
	const journal = db.journal.filter((entry) => entry.loanId === loanId);
	return journal.every((entry, index) => {
		const { journalHash, ...base } = entry;
		return (
			journalHash === hash(base) &&
			base.previousJournalHash ===
				(index === 0 ? null : journal[index - 1].journalHash)
		);
	});
}

export function verifyLoanJournalChain(loanId: string): boolean {
	return loanJournalChainValid(dbRead(), loanId);
}
function currentBinding(
	db: AssetDb,
	assetId: string,
): EntitlementBinding | undefined {
	return db.bindings.filter((binding) => binding.assetId === assetId).at(-1);
}
function activeAttestation(
	db: AssetDb,
	assetId: string,
	schema: AttestationSchema,
	at = Date.now(),
): SignedAttestation | undefined {
	const asset = db.assets.find((candidate) => candidate.assetId === assetId);
	return db.attestations
		.filter(
			(attestation) =>
				attestation.assetId === assetId && attestation.schema === schema,
		)
		.filter(
			(attestation) =>
				Boolean(
					asset &&
						db.providers.some(
							(provider) =>
								provider.providerId === attestation.issuerProviderId &&
								provider.status === "active" &&
								provider.organizationId === asset.organizationId &&
								provider.jurisdictions.includes(attestation.jurisdiction) &&
								provider.roles.some((role) =>
									ROLE_FOR_SCHEMA[attestation.schema].includes(role),
								),
						),
				) &&
				Date.parse(attestation.issuedAt) <= at &&
				Date.parse(attestation.expiresAt) > at,
		)
		.filter(
			(attestation) =>
				!db.revocations.some(
					(revocation) =>
						revocation.attestationId === attestation.attestationId,
				),
		)
		.at(-1);
}

function activeAttestations(
	db: AssetDb,
	assetId: string,
	schema: AttestationSchema,
	at = Date.now(),
): SignedAttestation[] {
	const asset = db.assets.find((candidate) => candidate.assetId === assetId);
	return db.attestations.filter(
		(attestation) =>
			Boolean(
				asset &&
					db.providers.some(
						(provider) =>
							provider.providerId === attestation.issuerProviderId &&
							provider.status === "active" &&
							provider.organizationId === asset.organizationId &&
							provider.jurisdictions.includes(attestation.jurisdiction) &&
							provider.roles.some((role) =>
								ROLE_FOR_SCHEMA[attestation.schema].includes(role),
							),
					),
			) &&
			attestation.assetId === assetId &&
			attestation.schema === schema &&
			Date.parse(attestation.issuedAt) <= at &&
			Date.parse(attestation.expiresAt) > at &&
			!db.revocations.some(
				(revocation) => revocation.attestationId === attestation.attestationId,
			),
	);
}

function providerHasRole(provider: Provider, role: ProviderRole): boolean {
	return provider.status === "active" && provider.roles.includes(role);
}

function matchingAuthorityAttestation(
	db: AssetDb,
	assetId: string,
	schema: AttestationSchema,
	providerId: string,
	claims: Record<string, unknown>,
): SignedAttestation | undefined {
	return activeAttestations(db, assetId, schema).find(
		(attestation) =>
			attestation.issuerProviderId === providerId &&
			Object.entries(claims).every(
				([key, value]) => attestation.claims[key] === value,
			),
	);
}

function hasDualEntitlementAuthority(
	db: AssetDb,
	assetId: string,
	binding: EntitlementBinding | undefined,
	schema: "asset.entitlement.bound.v1" | "asset.entitlement.escrow-verified.v1",
): boolean {
	if (!binding) return false;
	const issuerIds = new Set(
		activeAttestations(db, assetId, schema).map(
			(attestation) => attestation.issuerProviderId,
		),
	);
	return (
		binding.trusteeProviderId !== binding.custodianProviderId &&
		db.providers.find(
			(provider) => provider.providerId === binding.trusteeProviderId,
		)?.legalEntityRefHash !==
			db.providers.find(
				(provider) => provider.providerId === binding.custodianProviderId,
			)?.legalEntityRefHash &&
		issuerIds.has(binding.trusteeProviderId) &&
		issuerIds.has(binding.custodianProviderId)
	);
}

function hasDistinctRoleEvidence(
	db: AssetDb,
	assetId: string,
	schema: AttestationSchema,
	firstRole: ProviderRole,
	secondRole: ProviderRole,
	claims: Record<string, unknown>,
): boolean {
	const evidence = activeAttestations(db, assetId, schema).filter(
		(attestation) =>
			Object.entries(claims).every(
				([key, value]) => attestation.claims[key] === value,
			),
	);
	const firstIssuers = evidence.filter((attestation) => {
		const provider = db.providers.find(
			(candidate) => candidate.providerId === attestation.issuerProviderId,
		);
		return provider ? providerHasRole(provider, firstRole) : false;
	});
	const secondIssuers = evidence.filter((attestation) => {
		const provider = db.providers.find(
			(candidate) => candidate.providerId === attestation.issuerProviderId,
		);
		return provider ? providerHasRole(provider, secondRole) : false;
	});
	return firstIssuers.some((first) =>
		secondIssuers.some((second) => {
			const firstProvider = db.providers.find(
				(provider) => provider.providerId === first.issuerProviderId,
			);
			const secondProvider = db.providers.find(
				(provider) => provider.providerId === second.issuerProviderId,
			);
			return (
				second.issuerProviderId !== first.issuerProviderId &&
				Boolean(firstProvider?.legalEntityRefHash) &&
				firstProvider?.legalEntityRefHash !== secondProvider?.legalEntityRefHash
			);
		}),
	);
}
function hasRequirement(
	db: AssetDb,
	assetId: string,
	schema: AttestationSchema,
): boolean {
	return Boolean(activeAttestation(db, assetId, schema));
}
function requiredForState(state: AssetPassportState): AttestationSchema[] {
	return STATE_REQUIREMENTS[state] ?? [];
}

function valuationFor(db: AssetDb, assetId: string): ValuationResult | null {
	const asset = db.assets.find((candidate) => candidate.assetId === assetId);
	if (!asset) return null;
	const policy = getActiveCustodyPolicy(
		asset.assetClass,
		asset.jurisdiction,
		asset.organizationId,
	);
	const attestation = activeAttestation(
		db,
		assetId,
		"asset.valuation.completed.v1",
	);
	if (!attestation) return null;
	const marketValueCents = attestation.claims.marketValueCents;
	const claimedLiquidityFactorBps =
		attestation.claims.liquidityHaircutBps ?? policy.liquidityFactorBps;
	const conditionFactorBps = attestation.claims.conditionFactorBps ?? 10_000;
	const saleCostsCents = attestation.claims.saleCostsCents ?? 0;
	if (
		!isFinitePositive(marketValueCents) ||
		typeof claimedLiquidityFactorBps !== "number" ||
		typeof conditionFactorBps !== "number" ||
		typeof saleCostsCents !== "number" ||
		!Number.isInteger(claimedLiquidityFactorBps) ||
		!Number.isInteger(conditionFactorBps) ||
		!Number.isInteger(saleCostsCents) ||
		saleCostsCents < 0
	)
		return null;
	const liquidityHaircutBps = Math.min(
		claimedLiquidityFactorBps,
		policy.liquidityFactorBps,
	);
	const forcedSaleValueCents = Math.floor(
		(marketValueCents * liquidityHaircutBps * conditionFactorBps) / 100_000_000,
	);
	const netLiquidationValueCents = Math.max(
		0,
		forcedSaleValueCents - saleCostsCents,
	);
	const advanceRateBps = policy.advanceRateBps;
	return {
		assetId,
		policyVersion: policy.version,
		marketValueCents,
		forcedSaleValueCents,
		netLiquidationValueCents,
		maximumPrincipalCents: Math.min(
			policy.maxPrincipalCents,
			Math.floor((netLiquidationValueCents * advanceRateBps) / 10_000),
		),
		advanceRateBps,
		liquidityHaircutBps,
		calculatedAt: now(),
	};
}

export function getEligibility(assetId: string): EligibilityDecision {
	const db = dbRead();
	const asset = db.assets.find((candidate) => candidate.assetId === assetId);
	if (!asset) throw new PassportConflictError("Asset passport not found");
	const reasonCodes: string[] = [];
	const missingSchemas = FUNDING_REQUIREMENTS.filter(
		(schema) => !hasRequirement(db, assetId, schema),
	);
	if (missingSchemas.length)
		reasonCodes.push("REQUIRED_ATTESTATION_MISSING_OR_INVALID");
	const binding = currentBinding(db, assetId);
	if (
		!binding ||
		!["tokenized", "pledged"].includes(binding.status) ||
		!binding.tokenId ||
		!binding.contractAddress
	)
		reasonCodes.push("ENTITLEMENT_TOKEN_MAPPING_INCOMPLETE");
	if (
		!hasDualEntitlementAuthority(
			db,
			assetId,
			binding,
			"asset.entitlement.bound.v1",
		) ||
		!hasDualEntitlementAuthority(
			db,
			assetId,
			binding,
			"asset.entitlement.escrow-verified.v1",
		)
	)
		reasonCodes.push("ENTITLEMENT_DUAL_AUTHORITY_INCOMPLETE");
	const valuation = valuationFor(db, assetId);
	if (!valuation) reasonCodes.push("VALID_VALUATION_UNAVAILABLE");
	if (currentState(db, assetId) !== "PLEDGED")
		reasonCodes.push("ASSET_NOT_PLEDGED");
	return {
		assetId,
		eligible: reasonCodes.length === 0,
		policyVersion: ASSET_PASSPORT_POLICY_VERSION,
		reasonCodes,
		missingSchemas,
		valuation,
		checkedAt: now(),
	};
}

export function getAssetPassport(assetId: string) {
	const db = dbRead();
	const asset = db.assets.find((candidate) => candidate.assetId === assetId);
	if (!asset) return null;
	return {
		asset,
		state: currentState(db, assetId),
		binding: currentBinding(db, assetId),
		attestations: db.attestations.filter((a) => a.assetId === assetId),
		revocations: db.revocations.filter((r) =>
			db.attestations.some(
				(a) => a.assetId === assetId && a.attestationId === r.attestationId,
			),
		),
	};
}
export function getPassportHistory(assetId: string): PassportEvent[] {
	return dbRead().events.filter((event) => event.assetId === assetId);
}
export function listProviders(organizationId?: string): Provider[] {
	const providers = dbRead().providers;
	return organizationId
		? providers.filter((provider) => provider.organizationId === organizationId)
		: providers;
}

export async function registerProvider(
	input: Omit<Provider, "providerId" | "createdAt" | "status"> & {
		status?: Provider["status"];
	},
): Promise<Provider> {
	if (!input.publicKeyPem.includes("BEGIN PUBLIC KEY"))
		throw new PassportConflictError("Provider public key must be PEM encoded");
	return withFileLock(passportFile(), () => {
		const db = dbRead();
		if (
			db.providers.some(
				(provider) =>
					provider.organizationId === input.organizationId &&
					provider.name === input.name,
			)
		)
			throw new PassportConflictError("Provider name already registered");
		const provider: Provider = {
			...input,
			complianceSubjectRefHash: toComplianceSubjectReference(
				input.organizationId,
				input.complianceSubjectRefHash,
			),
			legalEntityRefHash: derivePairwiseSubjectReference({
				organizationId: input.organizationId,
				context: "custody_provider_legal_entity",
				subjectId: input.legalEntityRefHash,
			}),
			providerId: `provider_${randomUUID()}`,
			status: input.status ?? "active",
			createdAt: now(),
		};
		db.providers.push(provider);
		writeJsonFileAtomic(passportFile(), db);
		return provider;
	});
}

export async function createAssetPassport(
	input: Omit<AssetPassport, "assetId" | "createdAt">,
): Promise<AssetPassport> {
	return withFileLock(passportFile(), () => {
		const db = dbRead();
		const asset: AssetPassport = {
			...input,
			spvComplianceRefHash: toComplianceSubjectReference(
				input.organizationId,
				input.spvComplianceRefHash,
			),
			assetId: `asset_${randomUUID()}`,
			createdAt: now(),
		};
		db.assets.push(asset);
		writeJsonFileAtomic(passportFile(), db);
		return asset;
	});
}

export async function recordAttestation(
	assetId: string,
	input: SignedAttestationInput,
): Promise<SignedAttestation> {
	return withFileLock(passportFile(), () => {
		const db = dbRead();
		const asset = db.assets.find((candidate) => candidate.assetId === assetId);
		if (!asset) throw new PassportConflictError("Asset passport not found");
		if (input.jurisdiction !== asset.jurisdiction)
			throw new PassportConflictError(
				"Attestation jurisdiction must match the asset passport",
			);
		const provider = db.providers.find(
			(candidate) => candidate.providerId === input.issuerProviderId,
		);
		if (!provider || provider.status !== "active")
			throw new PassportConflictError("Attestation provider is not active");
		if (provider.organizationId !== asset.organizationId)
			throw new PassportConflictError(
				"Attestation provider must belong to the asset organization",
			);
		if (
			!provider.jurisdictions.includes(input.jurisdiction) ||
			!provider.roles.some((role) =>
				ROLE_FOR_SCHEMA[input.schema].includes(role),
			)
		)
			throw new PassportConflictError(
				"Provider lacks authority for this attestation",
			);
		if (
			Date.parse(input.issuedAt) > Date.now() + 5 * 60 * 1000 ||
			Date.parse(input.expiresAt) <= Date.parse(input.issuedAt)
		)
			throw new PassportConflictError("Invalid attestation validity period");
		assertAttestationClaims(input.schema, input.claims);
		const attestationId = input.attestationId ?? `att_${randomUUID()}`;
		if (
			db.attestations.some(
				(attestation) => attestation.attestationId === attestationId,
			)
		)
			throw new PassportConflictError("Attestation ID already exists");
		const valid = verify(
			null,
			Buffer.from(canonicalAttestationPayload(input, assetId)),
			provider.publicKeyPem,
			Buffer.from(input.signature, "base64"),
		);
		if (!valid)
			throw new PassportConflictError(
				"Attestation signature verification failed",
			);
		const attestation: SignedAttestation = {
			...input,
			attestationId,
			assetId,
			verifiedAt: now(),
		};
		db.attestations.push(attestation);
		writeJsonFileAtomic(passportFile(), db);
		return attestation;
	});
}

export async function revokeAttestation(
	attestationId: string,
	reason: string,
	actorRef: string,
): Promise<AttestationRevocation> {
	return withFileLock(passportFile(), () => {
		const db = dbRead();
		if (!db.attestations.some((a) => a.attestationId === attestationId))
			throw new PassportConflictError("Attestation not found");
		if (db.revocations.some((r) => r.attestationId === attestationId))
			throw new PassportConflictError("Attestation already revoked");
		const revocation = { attestationId, reason, actorRef, revokedAt: now() };
		db.revocations.push(revocation);
		writeJsonFileAtomic(passportFile(), db);
		return revocation;
	});
}

export async function bindEntitlement(
	assetId: string,
	input: Omit<
		EntitlementBinding,
		"bindingId" | "assetId" | "createdAt" | "status"
	>,
): Promise<EntitlementBinding> {
	return withFileLock(passportFile(), () => {
		const db = dbRead();
		const asset = db.assets.find((candidate) => candidate.assetId === assetId);
		if (!asset) throw new PassportConflictError("Asset passport not found");
		const trustee = db.providers.find(
			(provider) => provider.providerId === input.trusteeProviderId,
		);
		const custodian = db.providers.find(
			(provider) => provider.providerId === input.custodianProviderId,
		);
		if (
			!trustee ||
			!custodian ||
			trustee.organizationId !== asset.organizationId ||
			custodian.organizationId !== asset.organizationId ||
			trustee.providerId === custodian.providerId ||
			trustee.legalEntityRefHash === custodian.legalEntityRefHash ||
			!providerHasRole(trustee, "trustee") ||
			!providerHasRole(custodian, "custodian") ||
			!trustee.jurisdictions.includes(asset.jurisdiction) ||
			!custodian.jurisdictions.includes(asset.jurisdiction)
		)
			throw new PassportConflictError(
				"Entitlement binding requires distinct active trustee and custodian providers for the asset jurisdiction",
			);
		const bindingClaims = {
			legalAgreementRefHash: input.legalAgreementRefHash,
			custodianWithdrawalRegisterRefHash:
				input.custodianWithdrawalRegisterRefHash,
		};
		if (
			!matchingAuthorityAttestation(
				db,
				assetId,
				"asset.entitlement.bound.v1",
				trustee.providerId,
				bindingClaims,
			) ||
			!matchingAuthorityAttestation(
				db,
				assetId,
				"asset.entitlement.bound.v1",
				custodian.providerId,
				bindingClaims,
			)
		)
			throw new PassportConflictError(
				"Matching trustee and custodian entitlement attestations are required",
			);
		if (currentBinding(db, assetId))
			throw new PassportConflictError(
				"Asset already has an entitlement binding",
			);
		const binding: EntitlementBinding = {
			...input,
			assetId,
			bindingId: `ent_${randomUUID()}`,
			status: "bound",
			createdAt: now(),
		};
		db.bindings.push(binding);
		writeJsonFileAtomic(passportFile(), db);
		return binding;
	});
}

export async function updateEntitlementToken(
	assetId: string,
	token: {
		chainId: number;
		contractAddress: string;
		tokenId: string;
		escrowReference?: string;
	},
): Promise<EntitlementBinding> {
	return withFileLock(passportFile(), () => {
		const db = dbRead();
		const binding = currentBinding(db, assetId);
		if (!binding)
			throw new PassportConflictError("Entitlement binding not found");
		if (binding.tokenId || binding.contractAddress)
			throw new PassportConflictError("Entitlement already tokenized");
		if (!token.escrowReference)
			throw new PassportConflictError(
				"Tokenization requires a verified escrow reference",
			);
		const tokenClaims = {
			chainId: token.chainId,
			contractAddress: token.contractAddress.toLowerCase(),
			tokenId: token.tokenId,
			escrowReference: token.escrowReference,
		};
		if (
			!matchingAuthorityAttestation(
				db,
				assetId,
				"asset.entitlement.escrow-verified.v1",
				binding.trusteeProviderId,
				tokenClaims,
			) ||
			!matchingAuthorityAttestation(
				db,
				assetId,
				"asset.entitlement.escrow-verified.v1",
				binding.custodianProviderId,
				tokenClaims,
			)
		)
			throw new PassportConflictError(
				"Tokenization requires matching trustee and custodian attestations of the on-chain token and escrow state",
			);
		Object.assign(binding, {
			...token,
			contractAddress: token.contractAddress.toLowerCase(),
			status: "pledged",
		});
		writeJsonFileAtomic(passportFile(), db);
		return binding;
	});
}

export async function transitionAsset(
	assetId: string,
	toState: AssetPassportState,
	input: { actorRef: string; reason: string; evidenceRefs?: EvidenceRef[] },
): Promise<PassportEvent> {
	return withFileLock(passportFile(), () => {
		if (["FUNDED", "REPAID", "DEFAULTED"].includes(toState))
			throw new PassportConflictError(
				"Financial lifecycle states may only be entered by funding or servicing commands",
			);
		const db = dbRead();
		if (!db.assets.some((asset) => asset.assetId === assetId))
			throw new PassportConflictError("Asset passport not found");
		if (!passportEventChainValid(db, assetId))
			throw new PassportConflictError(
				"Asset passport event-chain integrity failed",
			);
		const fromState = currentState(db, assetId);
		if (!LINEAGE[toState].includes(fromState))
			throw new PassportConflictError(
				`Invalid transition from ${fromState} to ${toState}`,
			);
		const missing = requiredForState(toState).filter(
			(schema) => !hasRequirement(db, assetId, schema),
		);
		if (missing.length)
			throw new PassportConflictError(
				`Transition requires valid attestations: ${missing.join(", ")}`,
			);
		const loan = db.loans.find((candidate) => candidate.assetId === assetId);
		if (
			toState === "RELEASE_APPROVED" &&
			(!loan ||
				!hasDistinctRoleEvidence(
					db,
					assetId,
					"asset.release.authorized.v1",
					"servicer",
					"trustee",
					{ loanId: loan.loanId, authorized: true },
				))
		)
			throw new PassportConflictError(
				"Release requires matching authorization from distinct servicer and trustee providers",
			);
		if (
			toState === "RIGHT_TRANSFERRED" &&
			(!loan ||
				!hasDistinctRoleEvidence(
					db,
					assetId,
					"asset.right-transfer.completed.v1",
					"trustee",
					"custodian",
					{ loanId: loan.loanId, completed: true },
				))
		)
			throw new PassportConflictError(
				"Right transfer requires matching evidence from distinct trustee and custodian providers",
			);
		if (toState === "DELIVERY_OR_LIQUIDATION") {
			const deliveryComplete = Boolean(
				loan &&
					hasDistinctRoleEvidence(
						db,
						assetId,
						"asset.delivery.completed.v1",
						"custodian",
						"liquidator",
						{ loanId: loan.loanId, completed: true },
					),
			);
			const liquidationComplete = Boolean(
				loan &&
					hasDistinctRoleEvidence(
						db,
						assetId,
						"asset.liquidation.completed.v1",
						"liquidator",
						"trustee",
						{ loanId: loan.loanId, completed: true },
					),
			);
			if (!deliveryComplete && !liquidationComplete)
				throw new PassportConflictError(
					"Delivery or liquidation requires matching completion evidence from two independent providers",
				);
		}
		const binding = currentBinding(db, assetId);
		if (
			toState === "TOKENIZED" &&
			(!binding?.tokenId || !binding.contractAddress)
		)
			throw new PassportConflictError(
				"Tokenized state requires an entitlement token mapping",
			);
		if (toState === "PLEDGED" && binding?.status !== "pledged")
			throw new PassportConflictError(
				"Pledged state requires an escrow reference",
			);
		if (toState === "ELIGIBLE") {
			const decision = getEligibilityFromDb(db, assetId, "TOKENIZED");
			if (!decision.eligible) throw new PassportGateError(decision);
		}
		if (toState === "FUNDED") {
			const decision = getEligibilityFromDb(db, assetId, "PLEDGED");
			if (!decision.eligible) throw new PassportGateError(decision);
		}
		const previous = db.events
			.filter((event) => event.assetId === assetId)
			.at(-1);
		const base = {
			eventId: `ape_${randomUUID()}`,
			assetId,
			fromState,
			toState,
			actorRef: input.actorRef,
			reason: input.reason,
			evidenceRefs: input.evidenceRefs ?? [],
			policyVersion: ASSET_PASSPORT_POLICY_VERSION,
			createdAt: now(),
			previousEventHash: previous?.eventHash ?? null,
		};
		const event: PassportEvent = { ...base, eventHash: hash(base) };
		if (toState === "RIGHT_TRANSFERRED" && binding)
			binding.status = "right_transferred";
		if (toState === "REDEEMED" && binding) binding.status = "released";
		db.events.push(event);
		writeJsonFileAtomic(passportFile(), db);
		return event;
	});
}

function getEligibilityFromDb(
	db: AssetDb,
	assetId: string,
	requiredState: AssetPassportState,
): EligibilityDecision {
	const reasonCodes: string[] = [];
	const missingSchemas = FUNDING_REQUIREMENTS.filter(
		(schema) => !hasRequirement(db, assetId, schema),
	);
	if (missingSchemas.length)
		reasonCodes.push("REQUIRED_ATTESTATION_MISSING_OR_INVALID");
	const binding = currentBinding(db, assetId);
	if (
		!binding ||
		binding.status !== "pledged" ||
		!binding.tokenId ||
		!binding.contractAddress
	)
		reasonCodes.push("ENTITLEMENT_TOKEN_MAPPING_INCOMPLETE");
	if (
		!hasDualEntitlementAuthority(
			db,
			assetId,
			binding,
			"asset.entitlement.bound.v1",
		) ||
		!hasDualEntitlementAuthority(
			db,
			assetId,
			binding,
			"asset.entitlement.escrow-verified.v1",
		)
	)
		reasonCodes.push("ENTITLEMENT_DUAL_AUTHORITY_INCOMPLETE");
	const valuation = valuationFor(db, assetId);
	if (!valuation) reasonCodes.push("VALID_VALUATION_UNAVAILABLE");
	if (currentState(db, assetId) !== requiredState)
		reasonCodes.push("ASSET_NOT_PLEDGED");
	return {
		assetId,
		eligible: reasonCodes.length === 0,
		policyVersion: ASSET_PASSPORT_POLICY_VERSION,
		reasonCodes,
		missingSchemas,
		valuation,
		checkedAt: now(),
	};
}

function assertBalanced(lines: LedgerLine[]): void {
	const debit = lines.reduce((sum, line) => sum + line.debitCents, 0);
	const credit = lines.reduce((sum, line) => sum + line.creditCents, 0);
	if (
		!lines.length ||
		debit !== credit ||
		lines.some(
			(line) =>
				!Number.isSafeInteger(line.debitCents) ||
				!Number.isSafeInteger(line.creditCents) ||
				line.debitCents < 0 ||
				line.creditCents < 0 ||
				(line.debitCents === 0 && line.creditCents === 0),
		)
	)
		throw new PassportConflictError(
			"Journal entry must contain non-zero balanced integer lines",
		);
}
export function assertJournalBalanced(
	entry: Pick<JournalEntry, "lines">,
): void {
	assertBalanced(entry.lines);
}

function requireCompliance(
	subjectRefHash: string,
	required: CustodyComplianceCaseType[],
	subjectType: Parameters<typeof complianceSubjectReady>[2] extends infer O
		? O extends { subjectType?: infer T }
			? Exclude<T, undefined>
			: never
		: never,
	jurisdiction: string,
	organizationId: string,
): ComplianceEvidenceBinding[] {
	const result = complianceSubjectReady(subjectRefHash, required, {
		subjectType,
		jurisdiction,
		organizationId,
	});
	if (!result.ready)
		throw new PassportConflictError(
			`${subjectType} compliance is incomplete: ${result.missing.join(", ")}`,
		);
	return result.evidence;
}

function buildPaymentSchedule(input: {
	principalCents: number;
	aprBps: number;
	durationDays: number;
	paymentCount: number;
	originationFeeCents: number;
	fundedAt: string;
}): Loan["paymentSchedule"] {
	const totalInterestCents = Math.round(
		(input.principalCents * input.aprBps * input.durationDays) / (10_000 * 365),
	);
	let principalAllocated = 0;
	let interestAllocated = 0;
	return Array.from({ length: input.paymentCount }, (_, index) => {
		const final = index === input.paymentCount - 1;
		const principalDueCents = final
			? input.principalCents - principalAllocated
			: Math.floor(input.principalCents / input.paymentCount);
		const interestDueCents = final
			? totalInterestCents - interestAllocated
			: Math.floor(totalInterestCents / input.paymentCount);
		principalAllocated += principalDueCents;
		interestAllocated += interestDueCents;
		return {
			installment: index + 1,
			dueAt: new Date(
				Date.parse(input.fundedAt) +
					Math.round(
						(input.durationDays * (index + 1) * 86_400_000) /
							input.paymentCount,
					),
			).toISOString(),
			principalDueCents,
			interestDueCents,
			feeDueCents: index === 0 ? input.originationFeeCents : 0,
			status: "scheduled" as const,
		};
	});
}

export async function fundLoan(input: {
	assetId: string;
	principalCents: number;
	currency: string;
	lenderRef: string;
	lenderComplianceRefHash: string;
	borrowerRef: string;
	borrowerType?: "business" | "individual" | "agent";
	borrowerAgentId?: number;
	securityClientId?: string;
	committeeProposalId: string;
	idempotencyKey: string;
	externalSettlementRef?: string;
	actorRef: string;
}): Promise<{
	loan: Loan;
	journal: JournalEntry;
	fundingEvent: PassportEvent;
}> {
	if (process.env.CUSTODY_SIMULATION_MODE !== "true")
		throw new PassportConflictError(
			"Real-capital funding is disabled; fundLoan is available only in explicit simulation mode",
		);
	if (
		input.externalSettlementRef &&
		!input.externalSettlementRef.startsWith("simulation:")
	)
		throw new PassportConflictError(
			"Simulation funding rejects real settlement references",
		);
	const authorityProbe = input as typeof input & {
		shadowRecommendationId?: unknown;
		banditRecommendationId?: unknown;
		decisionAuthority?: unknown;
	};
	if (
		authorityProbe.shadowRecommendationId !== undefined ||
		authorityProbe.banditRecommendationId !== undefined ||
		authorityProbe.decisionAuthority === "bandit" ||
		authorityProbe.decisionAuthority === "shadow"
	)
		throw new PassportConflictError(
			"Shadow or bandit output cannot authorize funding",
		);
	if (!isFinitePositive(input.principalCents))
		throw new PassportConflictError(
			"principalCents must be a positive integer",
		);
	const fundingCommandPayloadHash = hash({
		command: "fund",
		assetId: input.assetId,
		principalCents: input.principalCents,
		currency: input.currency,
		lenderRef: input.lenderRef,
		lenderComplianceRefHash: input.lenderComplianceRefHash,
		borrowerRef: input.borrowerRef,
		committeeProposalId: input.committeeProposalId,
		externalSettlementRef: input.externalSettlementRef ?? null,
	});
	return withFileLock(passportFile(), () => {
		const db = dbRead();
		const existing = db.journal.find(
			(entry) => entry.idempotencyKey === input.idempotencyKey,
		);
		if (existing) {
			if (existing.commandPayloadHash !== fundingCommandPayloadHash)
				throw new PassportConflictError(
					"Funding idempotency key already exists with a different command",
				);
			const loan = db.loans.find(
				(candidate) => candidate.loanId === existing.loanId,
			);
			const fundingEvent = db.events.find(
				(event) =>
					event.assetId === input.assetId && event.toState === "FUNDED",
			);
			if (!loan || !fundingEvent)
				throw new PassportConflictError(
					"Funding idempotency record is incomplete",
				);
			if (
				!passportEventChainValid(db, input.assetId) ||
				!loanJournalChainValid(db, loan.loanId)
			)
				throw new PassportConflictError("Funding audit-chain integrity failed");
			return { loan, journal: existing, fundingEvent };
		}
		const proposal = assertCommitteeAuthorization({
			proposalId: input.committeeProposalId,
			assetId: input.assetId,
			borrowerRef: input.borrowerRef,
			principalCents: input.principalCents,
			currency: input.currency,
		});
		if (
			proposal.proposedBy === input.actorRef ||
			proposal.approvals.some(
				(approval) => approval.actorRef === input.actorRef,
			)
		)
			throw new PassportConflictError(
				"Funding execution requires an authenticated principal outside origination and credit committee",
			);
		const asset = db.assets.find(
			(candidate) => candidate.assetId === input.assetId,
		);
		const binding = currentBinding(db, input.assetId);
		if (!asset || !binding)
			throw new PassportConflictError(
				"Asset and entitlement binding are required for funding",
			);
		if (!passportEventChainValid(db, input.assetId))
			throw new PassportConflictError(
				"Asset passport event-chain integrity failed",
			);
		if (asset.organizationId !== proposal.organizationId)
			throw new PassportConflictError(
				"Funding proposal organization does not own the asset passport",
			);
		if (input.borrowerType && input.borrowerType !== proposal.borrowerType)
			throw new PassportConflictError(
				"Funding borrower type must match the committee-approved proposal",
			);
		if (!/^[A-Z]{3,8}$/.test(input.currency))
			throw new PassportConflictError("Funding currency must be normalized");
		const trustee = db.providers.find(
			(provider) => provider.providerId === binding.trusteeProviderId,
		);
		const custodian = db.providers.find(
			(provider) => provider.providerId === binding.custodianProviderId,
		);
		if (!trustee || !custodian)
			throw new PassportConflictError("Funding providers are not registered");
		const jurisdiction = asset.jurisdiction;
		const complianceBindings: ComplianceEvidenceBinding[] = [];
		const borrowerRequirements: CustodyComplianceCaseType[] =
			proposal.borrowerType === "individual"
				? ["kyc", "sanctions", "pep", "source_of_funds", "source_of_asset"]
				: [
						"kyb",
						"beneficial_ownership",
						"sanctions",
						"source_of_funds",
						"source_of_asset",
					];
		complianceBindings.push(
			...requireCompliance(
				proposal.borrowerComplianceRefHash,
				borrowerRequirements,
				"borrower",
				jurisdiction,
				proposal.organizationId,
			),
		);
		for (const ownerRefHash of proposal.beneficialOwnerComplianceRefHashes)
			complianceBindings.push(
				...requireCompliance(
					ownerRefHash,
					["kyc", "sanctions", "pep"],
					"beneficial_owner",
					jurisdiction,
					proposal.organizationId,
				),
			);
		complianceBindings.push(
			...requireCompliance(
				input.lenderComplianceRefHash,
				["kyb", "sanctions", "source_of_funds"],
				"lender",
				jurisdiction,
				proposal.organizationId,
			),
		);
		complianceBindings.push(
			...requireCompliance(
				asset.spvComplianceRefHash,
				["kyb", "sanctions"],
				"spv",
				jurisdiction,
				proposal.organizationId,
			),
		);
		for (const provider of [trustee, custodian])
			complianceBindings.push(
				...requireCompliance(
					provider.complianceSubjectRefHash,
					["kyb", "sanctions"],
					"provider",
					jurisdiction,
					proposal.organizationId,
				),
			);
		const decision = getEligibilityFromDb(db, input.assetId, "PLEDGED");
		if (!decision.eligible) throw new PassportGateError(decision);
		if (
			!decision.valuation ||
			input.principalCents > decision.valuation.maximumPrincipalCents
		)
			throw new PassportConflictError(
				"Requested principal exceeds collateral policy maximum",
			);
		const activePolicy = getActiveCustodyPolicy(
			asset.assetClass,
			asset.jurisdiction,
			asset.organizationId,
		);
		if (
			proposal.durationDays > activePolicy.maxDurationDays ||
			proposal.requestedPrincipalCents > activePolicy.maxPrincipalCents ||
			proposal.aprBps < (activePolicy.minAprBps ?? 1_200) ||
			proposal.aprBps > (activePolicy.maxAprBps ?? 2_400)
		)
			throw new PassportConflictError(
				"Committee-approved terms no longer satisfy the active underwriting policy",
			);
		if (
			db.loans.some(
				(loan) => loan.assetId === input.assetId && loan.status === "funded",
			)
		)
			throw new PassportConflictError("Asset already backs an active loan");
		const fundedAt = now();
		if (
			binding.chainId === undefined ||
			!binding.contractAddress ||
			!binding.tokenId ||
			!binding.escrowReference
		)
			throw new PassportConflictError(
				"Funding requires a complete token and escrow entitlement binding",
			);
		const uniqueComplianceBindings = [
			...new Map(
				complianceBindings.map((binding) => [binding.caseId, binding]),
			).values(),
		].sort((a, b) => a.caseId.localeCompare(b.caseId));
		const uniqueComplianceCaseIds = uniqueComplianceBindings.map(
			(binding) => binding.caseId,
		);
		const fundingAttestationIds = FUNDING_REQUIREMENTS.flatMap((schema) =>
			activeAttestations(db, input.assetId, schema).map(
				(attestation) => attestation.attestationId,
			),
		).sort();
		const pledgedEventHash = db.events
			.filter((event) => event.assetId === input.assetId)
			.at(-1)?.eventHash;
		if (
			!pledgedEventHash ||
			fundingAttestationIds.length < FUNDING_REQUIREMENTS.length
		)
			throw new PassportConflictError(
				"Funding requires a complete immutable passport and attestation evidence chain",
			);
		const fundingEvidence = {
			jurisdiction,
			trusteeProviderId: trustee.providerId,
			custodianProviderId: custodian.providerId,
			legalAgreementRefHash: binding.legalAgreementRefHash,
			custodianWithdrawalRegisterRefHash:
				binding.custodianWithdrawalRegisterRefHash,
			chainId: binding.chainId,
			contractAddress: binding.contractAddress,
			tokenId: binding.tokenId,
			escrowReference: binding.escrowReference,
			committeeProposalId: input.committeeProposalId,
			complianceCaseIds: uniqueComplianceCaseIds,
			complianceBindings: uniqueComplianceBindings,
			attestationIds: fundingAttestationIds,
			pledgedEventHash,
			eligibilityCheckedAt: decision.checkedAt,
		};
		const loan: Loan = {
			loanId: `loan_${randomUUID()}`,
			organizationId: proposal.organizationId,
			assetId: input.assetId,
			principalCents: input.principalCents,
			remainingPrincipalCents: input.principalCents,
			aprBps: proposal.aprBps,
			durationDays: proposal.durationDays,
			fundedAt,
			maturesAt: new Date(
				Date.parse(fundedAt) + proposal.durationDays * 86_400_000,
			).toISOString(),
			originationFeeCents: proposal.originationFeeCents,
			accruedInterestCents: 0,
			accruedFeeCents: proposal.originationFeeCents,
			paidInterestCents: 0,
			paidFeeCents: 0,
			expenseCents: 0,
			writtenOffCents: 0,
			writtenOffInterestCents: 0,
			writtenOffFeeCents: 0,
			realizedLossCents: 0,
			lastAccruedAt: fundedAt,
			paymentSchedule: buildPaymentSchedule({
				principalCents: input.principalCents,
				aprBps: proposal.aprBps,
				durationDays: proposal.durationDays,
				paymentCount: proposal.scheduledPaymentCount,
				originationFeeCents: proposal.originationFeeCents,
				fundedAt,
			}),
			defaultedPrincipalCents: 0,
			recoveredCents: 0,
			recoveryIncomeCents: 0,
			currency: input.currency,
			lenderRef: derivePairwiseSubjectReference({
				organizationId: proposal.organizationId,
				context: "loan_servicing_lender",
				subjectId: input.lenderRef,
			}),
			borrowerRef: proposal.borrowerRef,
			borrowerType: proposal.borrowerType,
			borrowerAgentId: proposal.borrowerAgentId,
			securityClientId: proposal.securityClientId,
			borrowerComplianceRefHash: proposal.borrowerComplianceRefHash,
			beneficialOwnerComplianceRefHashes: [
				...proposal.beneficialOwnerComplianceRefHashes,
			],
			lenderComplianceRefHash: toComplianceSubjectReference(
				proposal.organizationId,
				input.lenderComplianceRefHash,
			),
			spvComplianceRefHash: asset.spvComplianceRefHash,
			providerComplianceRefHashes: [
				trustee.complianceSubjectRefHash,
				custodian.complianceSubjectRefHash,
			],
			complianceCaseIds: uniqueComplianceCaseIds,
			fundingEvidence,
			fundingEvidenceHash: hash(fundingEvidence),
			committeeProposalId: input.committeeProposalId,
			status: "funded",
			createdAt: fundedAt,
		};
		const journalBase = {
			journalId: `jrnl_${randomUUID()}`,
			loanId: loan.loanId,
			idempotencyKey: input.idempotencyKey,
			commandPayloadHash: fundingCommandPayloadHash,
			actorRef: input.actorRef,
			command: "fund" as const,
			currency: input.currency,
			externalSettlementRef: input.externalSettlementRef,
			lines: [
				{
					account: "principal_receivable",
					debitCents: input.principalCents,
					creditCents: 0,
				},
				{ account: "cash", debitCents: 0, creditCents: input.principalCents },
				...(proposal.originationFeeCents > 0
					? [
							{
								account: "fee_receivable",
								debitCents: proposal.originationFeeCents,
								creditCents: 0,
							},
							{
								account: "origination_fee_income",
								debitCents: 0,
								creditCents: proposal.originationFeeCents,
							},
						]
					: []),
			],
			createdAt: now(),
			previousJournalHash: null,
		};
		const journal: JournalEntry = {
			...journalBase,
			journalHash: hash(journalBase),
		};
		assertBalanced(journal.lines);
		const previous = db.events
			.filter((event) => event.assetId === input.assetId)
			.at(-1);
		if (currentState(db, input.assetId) !== "PLEDGED")
			throw new PassportConflictError("Asset must be pledged before funding");
		const base = {
			eventId: `ape_${randomUUID()}`,
			assetId: input.assetId,
			fromState: "PLEDGED" as const,
			toState: "FUNDED" as const,
			actorRef: input.actorRef,
			reason: `Loan ${loan.loanId} funded`,
			evidenceRefs: [],
			policyVersion: ASSET_PASSPORT_POLICY_VERSION,
			createdAt: now(),
			previousEventHash: previous?.eventHash ?? null,
		};
		const fundingEvent: PassportEvent = { ...base, eventHash: hash(base) };
		db.loans.push(loan);
		db.journal.push(journal);
		db.events.push(fundingEvent);
		writeJsonFileAtomic(passportFile(), db);
		return { loan, journal, fundingEvent };
	});
}

function appendLifecycleEvent(
	db: AssetDb,
	assetId: string,
	fromState: AssetPassportState,
	toState: AssetPassportState,
	actorRef: string,
	reason: string,
): PassportEvent {
	const previous = db.events
		.filter((event) => event.assetId === assetId)
		.at(-1);
	const base = {
		eventId: `ape_${randomUUID()}`,
		assetId,
		fromState,
		toState,
		actorRef,
		reason,
		evidenceRefs: [],
		policyVersion: ASSET_PASSPORT_POLICY_VERSION,
		createdAt: now(),
		previousEventHash: previous?.eventHash ?? null,
	};
	const event: PassportEvent = { ...base, eventHash: hash(base) };
	db.events.push(event);
	return event;
}

export type LoanServicingCommand = {
	loanId: string;
	command:
		| "accrue_interest"
		| "assess_fee"
		| "repay"
		| "default"
		| "recover"
		| "expense"
		| "write_off";
	amountCents?: number;
	effectiveAt?: string;
	idempotencyKey: string;
	externalSettlementRef?: string;
	actorRef: string;
};

function refreshPaymentSchedule(loan: Loan, at = Date.now()): void {
	let paid =
		loan.principalCents -
		loan.remainingPrincipalCents +
		loan.paidInterestCents +
		loan.paidFeeCents;
	for (const installment of loan.paymentSchedule) {
		const due =
			installment.principalDueCents +
			installment.interestDueCents +
			installment.feeDueCents;
		if (paid >= due) {
			installment.status = "paid";
			paid -= due;
		} else {
			installment.status =
				Date.parse(installment.dueAt) < at ? "past_due" : "scheduled";
			paid = 0;
		}
	}
}

function recomputeRealizedLoss(loan: Loan): void {
	loan.realizedLossCents = Math.max(
		0,
		loan.writtenOffCents +
			loan.writtenOffInterestCents +
			loan.writtenOffFeeCents +
			loan.expenseCents -
			loan.recoveryIncomeCents,
	);
}

export async function serviceLoan(input: LoanServicingCommand): Promise<{
	loan: Loan;
	journal: JournalEntry;
	lifecycleEvent?: PassportEvent;
}> {
	return withFileLock(passportFile(), () => {
		const db = dbRead();
		const commandPayloadHash = hash({
			command: input.command,
			loanId: input.loanId,
			amountCents: input.amountCents ?? null,
			effectiveAt: input.effectiveAt ?? null,
			externalSettlementRef: input.externalSettlementRef ?? null,
		});
		const duplicate = db.journal.find(
			(entry) =>
				entry.loanId === input.loanId &&
				entry.idempotencyKey === input.idempotencyKey,
		);
		if (duplicate) {
			if (duplicate.commandPayloadHash !== commandPayloadHash)
				throw new PassportConflictError(
					"Idempotency key already exists with a different servicing command",
				);
			const duplicateLoan = db.loans.find(
				(candidate) => candidate.loanId === input.loanId,
			);
			if (!duplicateLoan)
				throw new PassportConflictError("Loan journal is orphaned");
			return { loan: duplicateLoan, journal: duplicate };
		}
		const loan = db.loans.find(
			(candidate) => candidate.loanId === input.loanId,
		);
		if (!loan) throw new PassportConflictError("Loan not found");
		if (
			!passportEventChainValid(db, loan.assetId) ||
			!loanJournalChainValid(db, loan.loanId)
		)
			throw new PassportConflictError(
				"Loan servicing audit-chain integrity failed",
			);
		let lines: LedgerLine[];
		let amountCents = input.amountCents ?? 0;
		let lifecycleEvent: PassportEvent | undefined;

		if (
			["repay", "recover", "expense"].includes(input.command) &&
			!input.externalSettlementRef
		)
			throw new PassportConflictError(
				"Cash-moving servicing commands require an external settlement reference",
			);
		if (
			["repay", "recover", "expense"].includes(input.command) &&
			(process.env.CUSTODY_SIMULATION_MODE !== "true" ||
				!input.externalSettlementRef?.startsWith("simulation:"))
		)
			throw new PassportConflictError(
				"Cash-moving servicing is disabled outside explicit simulation settlements",
			);

		if (input.command === "accrue_interest") {
			if (loan.status !== "funded")
				throw new PassportConflictError(
					"Interest accrual requires a funded loan",
				);
			const requestedAt = Date.parse(input.effectiveAt ?? now());
			if (!Number.isFinite(requestedAt))
				throw new PassportConflictError("Invalid interest accrual date");
			const accrualEnd = Math.min(requestedAt, Date.parse(loan.maturesAt));
			const accrualStart = Date.parse(loan.lastAccruedAt);
			if (accrualEnd <= accrualStart)
				throw new PassportConflictError(
					"Interest has already been accrued through that date",
				);
			amountCents = Math.round(
				(loan.remainingPrincipalCents *
					loan.aprBps *
					((accrualEnd - accrualStart) / 86_400_000)) /
					(10_000 * 365),
			);
			if (!isFinitePositive(amountCents))
				throw new PassportConflictError("Accrual amount rounds to zero");
			lines = [
				{
					account: "interest_receivable",
					debitCents: amountCents,
					creditCents: 0,
				},
				{
					account: "interest_income",
					debitCents: 0,
					creditCents: amountCents,
				},
			];
			loan.accruedInterestCents += amountCents;
			loan.lastAccruedAt = new Date(accrualEnd).toISOString();
		} else if (input.command === "assess_fee") {
			if (loan.status !== "funded" || !isFinitePositive(amountCents))
				throw new PassportConflictError("Invalid fee assessment");
			lines = [
				{ account: "fee_receivable", debitCents: amountCents, creditCents: 0 },
				{ account: "fee_income", debitCents: 0, creditCents: amountCents },
			];
			loan.accruedFeeCents += amountCents;
		} else if (input.command === "repay") {
			if (loan.status !== "funded")
				throw new PassportConflictError("Only a funded loan can be repaid");
			const totalDue =
				loan.accruedFeeCents +
				loan.accruedInterestCents +
				loan.remainingPrincipalCents;
			if (!isFinitePositive(amountCents) || amountCents > totalDue)
				throw new PassportConflictError("Invalid repayment amount");
			let remaining = amountCents;
			const feePaid = Math.min(remaining, loan.accruedFeeCents);
			remaining -= feePaid;
			const interestPaid = Math.min(remaining, loan.accruedInterestCents);
			remaining -= interestPaid;
			const principalPaid = Math.min(remaining, loan.remainingPrincipalCents);
			lines = [
				{ account: "cash", debitCents: amountCents, creditCents: 0 },
				...(feePaid > 0
					? [{ account: "fee_receivable", debitCents: 0, creditCents: feePaid }]
					: []),
				...(interestPaid > 0
					? [
							{
								account: "interest_receivable",
								debitCents: 0,
								creditCents: interestPaid,
							},
						]
					: []),
				...(principalPaid > 0
					? [
							{
								account: "principal_receivable",
								debitCents: 0,
								creditCents: principalPaid,
							},
						]
					: []),
			];
			loan.accruedFeeCents -= feePaid;
			loan.paidFeeCents += feePaid;
			loan.accruedInterestCents -= interestPaid;
			loan.paidInterestCents += interestPaid;
			loan.remainingPrincipalCents -= principalPaid;
			refreshPaymentSchedule(loan);
			if (
				loan.remainingPrincipalCents === 0 &&
				loan.accruedInterestCents === 0 &&
				loan.accruedFeeCents === 0
			) {
				loan.status = "repaid";
				if (currentState(db, loan.assetId) !== "FUNDED")
					throw new PassportConflictError(
						"Asset lifecycle is inconsistent with funded loan",
					);
				lifecycleEvent = appendLifecycleEvent(
					db,
					loan.assetId,
					"FUNDED",
					"REPAID",
					input.actorRef,
					`Loan ${loan.loanId} repaid in full`,
				);
			}
		} else if (input.command === "default") {
			if (loan.status !== "funded")
				throw new PassportConflictError("Only a funded loan can default");
			if (
				!hasDistinctRoleEvidence(
					db,
					loan.assetId,
					"asset.default.authorized.v1",
					"servicer",
					"trustee",
					{ loanId: loan.loanId, authorized: true },
				)
			)
				throw new PassportConflictError(
					"Default requires matching authorization from distinct servicer and trustee providers",
				);
			amountCents = loan.remainingPrincipalCents;
			if (!isFinitePositive(amountCents))
				throw new PassportConflictError("Loan has no principal to default");
			lines = [
				{
					account: "defaulted_principal_receivable",
					debitCents: amountCents,
					creditCents: 0,
				},
				{
					account: "principal_receivable",
					debitCents: 0,
					creditCents: amountCents,
				},
			];
			loan.remainingPrincipalCents = 0;
			loan.defaultedPrincipalCents = amountCents;
			loan.status = "defaulted";
			const configuredCutoffDays = Number(
				process.env.CUSTODY_RECOVERY_CUTOFF_DAYS ?? 90,
			);
			const cutoffDays =
				Number.isFinite(configuredCutoffDays) && configuredCutoffDays >= 1
					? Math.min(3_650, Math.floor(configuredCutoffDays))
					: 90;
			loan.recoveryCutoffAt = new Date(
				Date.now() + cutoffDays * 86_400_000,
			).toISOString();
			if (currentState(db, loan.assetId) !== "FUNDED")
				throw new PassportConflictError(
					"Asset lifecycle is inconsistent with funded loan",
				);
			lifecycleEvent = appendLifecycleEvent(
				db,
				loan.assetId,
				"FUNDED",
				"DEFAULTED",
				input.actorRef,
				`Loan ${loan.loanId} default authorized`,
			);
		} else if (input.command === "recover") {
			if (
				!(["defaulted", "written_off"] as const).includes(
					loan.status as "defaulted",
				)
			)
				throw new PassportConflictError("Recoveries require a defaulted loan");
			if (
				loan.recoveryCutoffAt &&
				Date.now() > Date.parse(loan.recoveryCutoffAt)
			)
				throw new PassportConflictError(
					"Recovery cutoff has passed and the facility economics are final",
				);
			const remainingRecovery =
				loan.defaultedPrincipalCents - loan.recoveredCents;
			if (!isFinitePositive(amountCents) || amountCents > remainingRecovery)
				throw new PassportConflictError("Invalid recovery amount");
			const receivableOutstanding = Math.max(
				0,
				loan.defaultedPrincipalCents -
					loan.recoveredCents -
					loan.writtenOffCents,
			);
			const receivableRecovery = Math.min(amountCents, receivableOutstanding);
			const recoveryIncome = amountCents - receivableRecovery;
			lines = [
				{ account: "cash", debitCents: amountCents, creditCents: 0 },
				...(receivableRecovery > 0
					? [
							{
								account: "defaulted_principal_receivable",
								debitCents: 0,
								creditCents: receivableRecovery,
							},
						]
					: []),
				...(recoveryIncome > 0
					? [
							{
								account: "recovery_income",
								debitCents: 0,
								creditCents: recoveryIncome,
							},
						]
					: []),
			];
			loan.recoveredCents += amountCents;
			loan.recoveryIncomeCents += recoveryIncome;
			recomputeRealizedLoss(loan);
			if (
				loan.recoveredCents === loan.defaultedPrincipalCents &&
				loan.accruedFeeCents === 0 &&
				loan.accruedInterestCents === 0
			)
				loan.status = "recovered";
		} else if (input.command === "expense") {
			if (
				!(["defaulted", "written_off"] as const).includes(
					loan.status as "defaulted",
				) ||
				!isFinitePositive(amountCents)
			)
				throw new PassportConflictError(
					"Recovery expenses require a defaulted loan and positive amount",
				);
			lines = [
				{
					account: "recovery_expense",
					debitCents: amountCents,
					creditCents: 0,
				},
				{ account: "cash", debitCents: 0, creditCents: amountCents },
			];
			loan.expenseCents += amountCents;
			recomputeRealizedLoss(loan);
		} else {
			if (loan.status !== "defaulted" || !isFinitePositive(amountCents))
				throw new PassportConflictError(
					"Write-offs require a defaulted loan and positive amount",
				);
			const maximumWriteOff =
				loan.accruedFeeCents +
				loan.accruedInterestCents +
				loan.defaultedPrincipalCents -
				loan.recoveredCents -
				loan.writtenOffCents;
			if (amountCents > maximumWriteOff)
				throw new PassportConflictError(
					"Write-off exceeds unresolved exposure",
				);
			let remaining = amountCents;
			const feeWriteOff = Math.min(remaining, loan.accruedFeeCents);
			remaining -= feeWriteOff;
			const interestWriteOff = Math.min(remaining, loan.accruedInterestCents);
			remaining -= interestWriteOff;
			const principalWriteOff = remaining;
			lines = [
				{
					account: "credit_loss_expense",
					debitCents: amountCents,
					creditCents: 0,
				},
				...(feeWriteOff > 0
					? [
							{
								account: "fee_receivable",
								debitCents: 0,
								creditCents: feeWriteOff,
							},
						]
					: []),
				...(interestWriteOff > 0
					? [
							{
								account: "interest_receivable",
								debitCents: 0,
								creditCents: interestWriteOff,
							},
						]
					: []),
				...(principalWriteOff > 0
					? [
							{
								account: "defaulted_principal_receivable",
								debitCents: 0,
								creditCents: principalWriteOff,
							},
						]
					: []),
			];
			loan.accruedFeeCents -= feeWriteOff;
			loan.writtenOffFeeCents += feeWriteOff;
			loan.accruedInterestCents -= interestWriteOff;
			loan.writtenOffInterestCents += interestWriteOff;
			loan.writtenOffCents += principalWriteOff;
			recomputeRealizedLoss(loan);
			if (
				loan.defaultedPrincipalCents -
					loan.recoveredCents -
					loan.writtenOffCents ===
					0 &&
				loan.accruedFeeCents === 0 &&
				loan.accruedInterestCents === 0
			)
				loan.status = "written_off";
		}

		const previousJournalHash = db.journal
			.filter((entry) => entry.loanId === loan.loanId)
			.at(-1)?.journalHash;
		const journalBase = {
			journalId: `jrnl_${randomUUID()}`,
			loanId: loan.loanId,
			idempotencyKey: input.idempotencyKey,
			commandPayloadHash,
			actorRef: input.actorRef,
			command: input.command,
			currency: loan.currency,
			externalSettlementRef: input.externalSettlementRef,
			lines,
			createdAt: now(),
			previousJournalHash: previousJournalHash ?? null,
		};
		const journal: JournalEntry = {
			...journalBase,
			journalHash: hash(journalBase),
		};
		assertBalanced(lines);
		db.journal.push(journal);
		writeJsonFileAtomic(passportFile(), db);
		return { loan, journal, lifecycleEvent };
	});
}

export function getLoan(
	loanId: string,
): { loan: Loan; journal: JournalEntry[] } | null {
	const db = dbRead();
	const loan = db.loans.find((candidate) => candidate.loanId === loanId);
	return loan
		? { loan, journal: db.journal.filter((entry) => entry.loanId === loanId) }
		: null;
}

export function listAssetPassports(organizationId?: string) {
	const db = dbRead();
	return db.assets
		.filter(
			(asset) => !organizationId || asset.organizationId === organizationId,
		)
		.map((asset) => ({
			asset,
			state: currentState(db, asset.assetId),
			binding: currentBinding(db, asset.assetId),
			attestations: db.attestations.filter(
				(attestation) => attestation.assetId === asset.assetId,
			),
		}));
}

export function listLoans(
	organizationId?: string,
): Array<{ loan: Loan; journal: JournalEntry[] }> {
	const db = dbRead();
	return db.loans
		.filter((loan) => !organizationId || loan.organizationId === organizationId)
		.map((loan) => ({
			loan,
			journal: db.journal.filter((entry) => entry.loanId === loan.loanId),
		}));
}

// Keep these imports live for file-watch test runners that change DATA_DIR between imports.
void fileMtimeMs;
