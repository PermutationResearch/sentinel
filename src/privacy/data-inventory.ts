/**
 * Authoritative privacy inventory for persisted Reputation API data.
 *
 * This registry is deliberately code, not a spreadsheet: tests verify that
 * every module which owns file, Redis, Postgres, or chain persistence is mapped
 * to at least one dataset. Field paths are classified by explicit rules, with
 * a fail-closed guard for names that look sensitive but match no rule.
 */

export const DATA_CLASSIFICATIONS = [
	"public",
	"internal",
	"confidential",
	"restricted",
	"regulated",
] as const;
export type DataClassification = (typeof DATA_CLASSIFICATIONS)[number];

export const DATA_PURPOSES = [
	"account_security",
	"api_protection",
	"fraud_prevention",
	"identity_verification",
	"regulatory_compliance",
	"credit_underwriting",
	"custody_and_title",
	"loan_servicing",
	"billing",
	"audit_and_disputes",
	"privacy_delivery",
	"system_operations",
] as const;
export type DataPurpose = (typeof DATA_PURPOSES)[number];

export type RetentionBasis =
	| { kind: "ttl"; maxDays: number }
	| { kind: "account_lifecycle"; postClosureDays: number }
	| { kind: "legal_schedule"; scheduleId: string }
	| { kind: "owning_dataset" }
	| { kind: "until_revoked" }
	| { kind: "public_record" };

export type StorageKind =
	| "encrypted_file"
	| "file"
	| "redis"
	| "postgresql"
	| "onchain"
	| "external_provider";

export type PrivacyFieldRule = {
	pattern: string;
	classification: DataClassification;
	purposes: readonly DataPurpose[];
	retention?: RetentionBasis;
};

export type PrivacyDataset = {
	id: string;
	description: string;
	storage: readonly StorageKind[];
	defaultClassification: DataClassification;
	purposes: readonly DataPurpose[];
	retention: RetentionBasis;
	sourceModules: readonly string[];
	fieldRules?: readonly PrivacyFieldRule[];
};

const SECURITY = ["account_security", "api_protection"] as const;
const CREDIT = ["credit_underwriting", "loan_servicing"] as const;
const CUSTODY = ["custody_and_title", "regulatory_compliance"] as const;
const AUDIT = ["audit_and_disputes"] as const;

const datasets = [
	{
		id: "users",
		description:
			"User accounts, authentication material, and organization identity",
		storage: ["encrypted_file", "postgresql"],
		defaultClassification: "confidential",
		purposes: ["account_security", "system_operations"],
		retention: { kind: "account_lifecycle", postClosureDays: 30 },
		sourceModules: [
			"src/store.ts",
			"src/pg-storage.ts",
			"src/user-authority.ts",
			"src/auth-session-authority.ts",
			"src/mfa-authority.ts",
			"src/user-outbox.ts",
			"src/security-outbox.ts",
			"src/chat-passkeys.ts",
			// Purges a deleted account's trail, delivered outbox copies and
			// accounts nobody confirmed.
			"src/privacy/retention-jobs.ts",
		],
	},
	{
		id: "runtime_configuration",
		description:
			"Deployment configuration, external-provider credentials, signing-key references, and authority connection settings",
		storage: ["external_provider"],
		defaultClassification: "restricted",
		purposes: ["account_security", "system_operations"],
		retention: { kind: "until_revoked" },
		sourceModules: ["src/config.ts"],
	},
	{
		id: "proxy_clients_and_tokens",
		description:
			"Protected endpoint configuration and scoped proxy credentials",
		storage: ["postgresql", "encrypted_file", "file"],
		defaultClassification: "confidential",
		purposes: SECURITY,
		retention: { kind: "account_lifecycle", postClosureDays: 30 },
		sourceModules: [
			"src/proxy-store.ts",
			"src/proxy-token-store.ts",
			"src/pg-storage.ts",
		],
	},
	{
		id: "research_desk_tokens",
		description:
			"Hashes of the tokens a Research Chat desk uses to reach the model proxy",
		storage: ["postgresql"],
		defaultClassification: "confidential",
		purposes: SECURITY,
		retention: { kind: "account_lifecycle", postClosureDays: 0 },
		sourceModules: ["src/research-desk-tokens.ts"],
	},
	{
		id: "research_oauth_grants",
		description:
			"Apps signed in to the hosted Research MCP with OAuth: the account, the app's client id and name, and hashes of its access and refresh tokens",
		storage: ["postgresql"],
		defaultClassification: "confidential",
		purposes: SECURITY,
		retention: { kind: "account_lifecycle", postClosureDays: 0 },
		sourceModules: ["src/research-oauth.ts"],
	},
	{
		id: "research_credit_ledger",
		description:
			"Research Chat prepaid balances, purchases, per-call charges with their token counts, and in-flight holds",
		storage: ["postgresql"],
		defaultClassification: "regulated",
		purposes: ["billing", "audit_and_disputes"],
		retention: { kind: "legal_schedule", scheduleId: "payment_records" },
		sourceModules: ["src/research-credits.ts"],
	},
	{
		id: "veilstream_reversible_vaults",
		description:
			"Short-lived reversible mappings used for local pseudonymization",
		storage: ["redis"],
		defaultClassification: "restricted",
		purposes: ["privacy_delivery"],
		retention: { kind: "ttl", maxDays: 1 },
		sourceModules: ["src/veilstream/stores/redis.ts"],
	},
	{
		id: "trust_and_security_receipts",
		description: "Signed decision evidence and compliance audit records",
		storage: ["file", "postgresql"],
		defaultClassification: "confidential",
		purposes: AUDIT,
		retention: { kind: "legal_schedule", scheduleId: "security_receipts" },
		sourceModules: [
			"src/trust-receipts.ts",
			"src/compliance.ts",
			"src/privacy/access-grants.ts",
			"src/privacy/minimal-claims.ts",
			// Private mode's archive of user and security outbox events: unchangeable,
			// purged once past this schedule (purgeExpiredPrivateOutboxArchive).
			"src/private-outbox.ts",
			// The authentication audit (rep_auth_audit), a global hash chain with
			// pseudonymous ids, and the jobs that purge it oldest-first on this schedule.
			"src/auth-session-authority.ts",
			"src/privacy/retention-jobs.ts",
		],
	},
	{
		id: "agent_trust_records",
		description:
			"Pseudonymized agent identity bindings, short-lived request-proof nonces, validation, feedback, and security history",
		storage: ["file", "redis", "postgresql"],
		defaultClassification: "confidential",
		purposes: ["api_protection", "fraud_prevention", "audit_and_disputes"],
		retention: { kind: "legal_schedule", scheduleId: "agent_trust" },
		sourceModules: [
			"src/trust-records.ts",
			"src/reputation-store.ts",
			"src/reputation-authority.ts",
			"src/agent-security-history.ts",
			"src/probation.ts",
			"src/decay-lane.ts",
		],
	},
	{
		id: "entity_and_threat_reputation",
		description:
			"Domain, IP, package, ASN, and threat-intelligence observations",
		storage: ["file", "redis"],
		defaultClassification: "confidential",
		purposes: ["api_protection", "fraud_prevention"],
		retention: { kind: "ttl", maxDays: 90 },
		sourceModules: [
			"src/entity-reputation-store.ts",
			"src/threat-intel.ts",
			"src/asn-weight.ts",
			"src/attack-fingerprint.ts",
		],
	},
	{
		id: "federation",
		description:
			"Cross-tenant membership, consent, and aggregated abuse signals",
		storage: ["redis", "postgresql"],
		defaultClassification: "restricted",
		purposes: ["api_protection", "fraud_prevention"],
		retention: { kind: "ttl", maxDays: 8 },
		sourceModules: ["src/federation.ts"],
	},
	{
		id: "subject_privacy_and_disputes",
		description:
			"Verified subject bindings, rights requests, dispute status, and disclosure views",
		storage: ["postgresql"],
		defaultClassification: "regulated",
		purposes: ["privacy_delivery", "audit_and_disputes"],
		retention: {
			kind: "legal_schedule",
			scheduleId: "privacy_requests_and_disputes",
		},
		sourceModules: ["src/privacy/subject-rights.ts"],
	},
	{
		id: "custody_assets_and_evidence",
		description:
			"Asset passports, attestations, entitlement, and custody history",
		storage: ["file", "postgresql", "onchain", "external_provider"],
		defaultClassification: "regulated",
		purposes: CUSTODY,
		retention: { kind: "legal_schedule", scheduleId: "custody_evidence" },
		sourceModules: [
			"src/asset-passport.ts",
			"src/custody-pg.ts",
			"src/privacy/evidence-vault.ts",
			"src/erc8004-write.ts",
			"src/erc8004-mapping-store.ts",
		],
	},
	{
		id: "custody_authority_and_governance",
		description:
			"Provider authority, policy, approvals, and governance evidence",
		storage: ["file", "postgresql"],
		defaultClassification: "regulated",
		purposes: ["custody_and_title", "audit_and_disputes"],
		retention: { kind: "legal_schedule", scheduleId: "custody_governance" },
		sourceModules: [
			"src/custody-authority.ts",
			"src/custody-policy.ts",
			"src/custody-governance.ts",
		],
	},
	{
		id: "compliance_cases",
		description:
			"KYC, sanctions, beneficial-owner, and source-of-funds case results",
		storage: ["file", "postgresql", "external_provider"],
		defaultClassification: "regulated",
		purposes: ["identity_verification", "regulatory_compliance"],
		retention: { kind: "legal_schedule", scheduleId: "compliance_cases" },
		sourceModules: ["src/custody-compliance.ts"],
	},
	{
		id: "credit_and_servicing",
		description:
			"Credit decisions, facilities, cash flows, and double-entry journals",
		storage: ["file", "postgresql"],
		defaultClassification: "regulated",
		purposes: CREDIT,
		retention: { kind: "legal_schedule", scheduleId: "lending_records" },
		sourceModules: ["src/credit-engine.ts", "src/bandit-store.ts"],
	},
	{
		id: "credit_shadow_learning",
		description:
			"Candidate offers, propensities, model artifacts, and delayed outcomes",
		storage: ["file", "postgresql"],
		defaultClassification: "regulated",
		purposes: ["credit_underwriting", "audit_and_disputes"],
		retention: {
			kind: "legal_schedule",
			scheduleId: "credit_model_governance",
		},
		sourceModules: ["src/credit-shadow.ts", "src/credit-bandit.ts"],
	},
	{
		id: "operational_metrics_and_escalations",
		description:
			"Reporting metrics, false-positive reviews, and escalation tickets",
		storage: ["file", "postgresql"],
		defaultClassification: "confidential",
		purposes: ["system_operations", "audit_and_disputes"],
		retention: { kind: "legal_schedule", scheduleId: "operations_and_reviews" },
		sourceModules: [
			"src/reporting.ts",
			"src/escalation-queue.ts",
			"src/false-positive-reviews.ts",
			"src/routes/admin.ts",
		],
	},
	{
		id: "x402_payment_state",
		description:
			"Payment settlement idempotency, wallet settlement, and credit bridge state",
		storage: ["redis", "postgresql", "onchain", "external_provider"],
		defaultClassification: "regulated",
		purposes: ["billing", "fraud_prevention", "audit_and_disputes"],
		retention: { kind: "legal_schedule", scheduleId: "payment_records" },
		sourceModules: [
			"src/x402-idempotency.ts",
			"src/x402-instance.ts",
			"src/x402-ledger.ts",
		],
	},
	{
		id: "private_payment_operations",
		description:
			"Confidential payment instructions, proof references, chain finality, disclosure governance, reconciliation journals, and outbox events",
		storage: ["postgresql", "onchain", "external_provider"],
		defaultClassification: "regulated",
		purposes: [
			"regulatory_compliance",
			"privacy_delivery",
			"audit_and_disputes",
			"system_operations",
		],
		retention: {
			kind: "legal_schedule",
			scheduleId: "payment_records",
		},
		sourceModules: ["src/private-payment-pg.ts"],
		fieldRules: [
			{
				pattern:
					"**.*payment*|**.*amount*|**.*journal*|**.*proof*|**.*nullifier*|**.*commitment*",
				classification: "regulated",
				purposes: [
					"regulatory_compliance",
					"privacy_delivery",
					"audit_and_disputes",
				],
			},
		],
	},
	{
		id: "ephemeral_security_state",
		description: "Rate, velocity, lockout, cache, and idempotency state",
		storage: ["redis"],
		defaultClassification: "confidential",
		purposes: ["account_security", "api_protection", "system_operations"],
		retention: { kind: "ttl", maxDays: 30 },
		sourceModules: [
			"src/redis-cache.ts",
			"src/runtime-cache.ts",
			"src/cache.ts",
			"src/rate-signal.ts",
			"src/actor-velocity.ts",
			"src/auth-lockout.ts",
			"src/middleware/rate-limiter.ts",
			"src/index.ts",
			// Prompt and search counters per chat account, kept for one window.
			"src/chat-allowance.ts",
		],
	},
	{
		id: "storage_infrastructure",
		description:
			"File and database persistence, migrations, transactions, and outbox infrastructure",
		storage: ["file", "postgresql"],
		defaultClassification: "internal",
		purposes: ["system_operations"],
		retention: { kind: "owning_dataset" },
		sourceModules: ["src/pg-storage.ts", "src/file-store.ts"],
	},
] as const satisfies readonly PrivacyDataset[];

export const PRIVACY_DATASETS: readonly PrivacyDataset[] = datasets;

const GLOBAL_FIELD_RULES: readonly PrivacyFieldRule[] = [
	{
		pattern: "**.*email*",
		classification: "restricted",
		purposes: ["account_security", "identity_verification"],
	},
	{
		pattern: "**.*address*|**.*phone*|**.*ssn*|**.*passport*|**.*biometric*",
		classification: "regulated",
		purposes: ["identity_verification", "regulatory_compliance"],
	},
	{
		pattern:
			"**.*token*|**.*secret*|**.*password*|**.*cookie*|**.*privateKey*|**.*apiKey*",
		classification: "restricted",
		purposes: ["account_security"],
	},
	{
		pattern:
			"**.ip|**.ipAddress|**.sourceIp|**.clientIp|**.*userAgent*|**.*fingerprint*|**.*actorId*|**.*agentId*|**.*clientId*",
		classification: "confidential",
		purposes: ["api_protection", "fraud_prevention"],
	},
	{
		pattern: "**.*prompt*|**.*response*|**realToEntry**|**pseudoToReal**",
		classification: "restricted",
		purposes: ["privacy_delivery", "api_protection"],
	},
	{
		pattern:
			"**.*borrower*|**.*lender*|**.*beneficial*|**.*subject*|**.*kyc*|**.*sanction*|**.*sourceOfFunds*|**.*sourceOfAsset*",
		classification: "regulated",
		purposes: [
			"identity_verification",
			"regulatory_compliance",
			"credit_underwriting",
		],
	},
	{
		pattern:
			"**.*principal*|**.*payment*|**.*amount*|**.*fee*|**.*apr*|**.*recovery*|**.*writeOff*|**.*balance*",
		classification: "regulated",
		purposes: CREDIT,
	},
	{
		pattern:
			"**.*signature*|**.*publicKey*|**.*idempotencyKey*|**.*keyId*|**.kid|**.*hash*|**.*receipt*|**.*audit*",
		classification: "confidential",
		purposes: AUDIT,
	},
	{
		pattern: "**.*name*|**.*owner*|**.*wallet*|**.*identity*",
		classification: "regulated",
		purposes: ["identity_verification", "custody_and_title"],
	},
];

const SENSITIVE_FIELD_TOKENS = new Set([
	"email",
	"address",
	"phone",
	"ssn",
	"passport",
	"biometric",
	"token",
	"secret",
	"password",
	"cookie",
	"key",
	"ip",
	"user",
	"fingerprint",
	"actor",
	"agent",
	"client",
	"prompt",
	"response",
	"real",
	"pseudonym",
	"borrower",
	"lender",
	"beneficial",
	"subject",
	"kyc",
	"sanction",
	"principal",
	"payment",
	"amount",
	"fee",
	"apr",
	"recovery",
	"balance",
	"signature",
	"hash",
	"receipt",
	"audit",
	"owner",
	"wallet",
	"identity",
	"bank",
	"account",
	"tax",
]);

function wildcardPart(part: string): string {
	return part
		.replace(/[.+?^${}()|[\]\\]/g, "\\$&")
		.replaceAll("**", "§DOUBLE§")
		.replaceAll("*", "[^.]*")
		.replaceAll("§DOUBLE§", ".*");
}

function matchesPattern(pattern: string, path: string): boolean {
	return pattern
		.split("|")
		.some((part) => new RegExp(`^${wildcardPart(part)}$`, "i").test(path));
}

function fieldTokens(path: string): string[] {
	const leaf = path.split(".").at(-1) ?? path;
	return leaf
		.replace(/([a-z0-9])([A-Z])/g, "$1 $2")
		.split(/[^a-zA-Z0-9]+/)
		.map((token) => token.toLowerCase())
		.filter(Boolean);
}

export function getPrivacyDataset(datasetId: string): PrivacyDataset {
	const dataset = PRIVACY_DATASETS.find((item) => item.id === datasetId);
	if (!dataset) throw new Error(`Unknown privacy dataset: ${datasetId}`);
	return dataset;
}

export function classifyStoredField(
	datasetId: string,
	path: string,
): {
	classification: DataClassification;
	purposes: readonly DataPurpose[];
	retention: RetentionBasis;
} {
	const dataset = getPrivacyDataset(datasetId);
	const rule = [...(dataset.fieldRules ?? []), ...GLOBAL_FIELD_RULES].find(
		(candidate) => matchesPattern(candidate.pattern, path),
	);
	if (
		!rule &&
		fieldTokens(path).some((token) => SENSITIVE_FIELD_TOKENS.has(token))
	) {
		throw new Error(
			`Sensitive field has no explicit privacy rule: ${datasetId}.${path}`,
		);
	}
	return {
		classification: rule?.classification ?? dataset.defaultClassification,
		purposes: rule?.purposes ?? dataset.purposes,
		retention: rule?.retention ?? dataset.retention,
	};
}

export type ClassifiedStoredField = {
	path: string;
	classification: DataClassification;
	purposes: readonly DataPurpose[];
	retention: RetentionBasis;
};

export function inventoryStoredRecord(
	datasetId: string,
	value: unknown,
): ClassifiedStoredField[] {
	getPrivacyDataset(datasetId);
	const fields: ClassifiedStoredField[] = [];
	const seen = new Set<object>();
	const visit = (current: unknown, path: string): void => {
		if (current && typeof current === "object") {
			if (seen.has(current)) {
				throw new Error(
					`Cyclic value cannot be inventoried at ${datasetId}.${path}`,
				);
			}
			seen.add(current);
			if (Array.isArray(current)) {
				if (current.length === 0) {
					fields.push({ path, ...classifyStoredField(datasetId, path) });
				} else {
					for (const item of current) visit(item, `${path}[]`);
				}
			} else {
				const entries = Object.entries(current as Record<string, unknown>);
				if (entries.length === 0) {
					fields.push({ path, ...classifyStoredField(datasetId, path) });
				} else {
					for (const [key, child] of entries) {
						visit(child, path ? `${path}.${key}` : key);
					}
				}
			}
			seen.delete(current);
			return;
		}
		fields.push({ path, ...classifyStoredField(datasetId, path) });
	};
	visit(value, "");
	return fields;
}

export const PERSISTENCE_MODULE_INVENTORY: ReadonlyMap<
	string,
	readonly string[]
> = new Map(
	PRIVACY_DATASETS.flatMap((dataset) =>
		dataset.sourceModules.map((module) => [module, [dataset.id]] as const),
	).reduce<Array<readonly [string, readonly string[]]>>((entries, entry) => {
		const existing = entries.find(([module]) => module === entry[0]);
		if (existing) {
			const index = entries.indexOf(existing);
			entries[index] = [existing[0], [...existing[1], ...entry[1]]];
		} else {
			entries.push(entry);
		}
		return entries;
	}, []),
);

export function listDatasetsForModule(sourceModule: string): readonly string[] {
	return PERSISTENCE_MODULE_INVENTORY.get(sourceModule) ?? [];
}
