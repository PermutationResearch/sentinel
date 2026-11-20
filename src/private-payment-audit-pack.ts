import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import {
	type PrivatePaymentHash,
	privatePaymentDomainHash,
} from "./private-payment-crypto.js";
import { PRIVATE_PAYMENT_LAUNCH_EVIDENCE } from "./private-payments.js";

export const PRIVATE_PAYMENT_AUDIT_WORKSTREAMS = [
	"circuit",
	"contract",
	"tee",
	"bridge_and_data_availability",
	"iso20022",
	"sanctions_and_travel_rule",
	"privacy",
	"key_ceremony",
] as const;
export type PrivatePaymentAuditWorkstream =
	(typeof PRIVATE_PAYMENT_AUDIT_WORKSTREAMS)[number];

type AuditWorkstreamDefinition = {
	workstream: PrivatePaymentAuditWorkstream;
	status: "READY_FOR_EXTERNAL_REVIEW" | "BLOCKED_ON_PRODUCTION_ARTIFACT";
	scope: string[];
	acceptanceCriteria: string[];
	sourceFiles: string[];
	testFiles: string[];
	externalInputs: string[];
};

const WORKSTREAMS: readonly AuditWorkstreamDefinition[] = [
	{
		workstream: "circuit",
		status: "BLOCKED_ON_PRODUCTION_ARTIFACT",
		scope: [
			"Commitment domain separation",
			"Merkle membership",
			"Nullifier uniqueness",
			"Constraint soundness",
		],
		acceptanceCriteria: [
			"Production circuit and verifier audited",
			"No unresolved critical or high findings",
			"Test-only reference is not deployed",
		],
		sourceFiles: ["src/private-payment-crypto.ts"],
		testFiles: ["test/private-payment-crypto.test.ts"],
		externalInputs: [
			"Production circuit source",
			"Trusted-setup or transparent-setup record",
			"Verifier bytecode",
		],
	},
	{
		workstream: "contract",
		status: "BLOCKED_ON_PRODUCTION_ARTIFACT",
		scope: [
			"Shielded pool",
			"Escrow",
			"Nullifier registry",
			"Upgrade and emergency controls",
		],
		acceptanceCriteria: [
			"Deployed bytecode matches audited source",
			"Admin and upgrade paths are disclosed",
			"Reentrancy, replay, and invariant suites pass",
		],
		sourceFiles: ["src/private-payment-adapters.ts"],
		testFiles: ["test/private-payment-adapters.test.ts"],
		externalInputs: [
			"Production Solidity/Noir contracts",
			"Deployment manifests",
			"Chain configuration",
		],
	},
	{
		workstream: "tee",
		status: "BLOCKED_ON_PRODUCTION_ARTIFACT",
		scope: [
			"Quote verification",
			"Measurement governance",
			"TCB revocation",
			"Nonce and ephemeral-key binding",
		],
		acceptanceCriteria: [
			"Vendor quote chain verified",
			"Revocation drill passes",
			"Measurements use dual control",
			"Quote replay is rejected",
		],
		sourceFiles: ["src/tee-attestation.ts"],
		testFiles: ["test/tee-attestation.test.ts"],
		externalInputs: [
			"Production enclave image",
			"Vendor attestation roots",
			"Cloud and TCB configuration",
		],
	},
	{
		workstream: "bridge_and_data_availability",
		status: "BLOCKED_ON_PRODUCTION_ARTIFACT",
		scope: [
			"Checkpoint validity",
			"Data availability",
			"Forced exit",
			"Reorg and operator failure",
		],
		acceptanceCriteria: [
			"Users can reconstruct exits without operator cooperation",
			"DA failure drill passes",
			"Finality and reorg assumptions are measured",
		],
		sourceFiles: ["src/private-payments.ts", "src/private-payment-adapters.ts"],
		testFiles: [
			"test/private-payments.test.ts",
			"test/private-payment-adapters.test.ts",
		],
		externalInputs: [
			"Production bridge contracts",
			"DA network configuration",
			"Forced-exit runbook",
		],
	},
	{
		workstream: "iso20022",
		status: "BLOCKED_ON_PRODUCTION_ARTIFACT",
		scope: [
			"XXE and parser hardening",
			"Official XSD validation",
			"CBPR+ usage guidelines",
			"Acknowledgement correlation",
		],
		acceptanceCriteria: [
			"Approved official schema hashes recorded",
			"Positive and negative conformance corpus passes",
			"Market-practice deviations are rejected",
		],
		sourceFiles: [
			"src/iso20022.ts",
			"src/iso20022-schema-pack.ts",
			"src/iso20022-external-validator.ts",
		],
		testFiles: [
			"test/iso20022.test.ts",
			"test/iso20022-schema-pack.test.ts",
			"test/iso20022-external-validator.test.ts",
		],
		externalInputs: [
			"Licensed official XSD packs",
			"Applicable CBPR+ usage guidelines",
			"Independent conformance report",
		],
	},
	{
		workstream: "sanctions_and_travel_rule",
		status: "BLOCKED_ON_PRODUCTION_ARTIFACT",
		scope: [
			"Originator and beneficiary screening",
			"Beneficial ownership",
			"Travel-rule payload handling",
			"List-update and false-positive operations",
		],
		acceptanceCriteria: [
			"Applicable jurisdictions documented",
			"Provider list freshness tested",
			"Blocked and escalated scenarios replayed",
			"No protected data leaks on-chain",
		],
		sourceFiles: ["src/private-payments.ts", "src/custody-compliance.ts"],
		testFiles: [
			"test/private-payments.test.ts",
			"test/custody-operations.test.ts",
		],
		externalInputs: [
			"Sanctions provider contract and configuration",
			"Jurisdiction matrix",
			"Travel-rule legal opinion",
		],
	},
	{
		workstream: "privacy",
		status: "READY_FOR_EXTERNAL_REVIEW",
		scope: [
			"Data minimization",
			"Viewing-key disclosure",
			"Tenant isolation",
			"Retention and subject rights",
		],
		acceptanceCriteria: [
			"DPIA accepted",
			"Threshold disclosure cannot be bypassed",
			"Retention and deletion drill reconciles",
			"No raw PII appears on-chain",
		],
		sourceFiles: [
			"src/privacy/data-inventory.ts",
			"src/private-payments.ts",
			"src/private-payment-pg.ts",
			"src/private-payment-audits.ts",
			"src/private-payment-audit-verification.ts",
		],
		testFiles: [
			"test/privacy-data-inventory.test.ts",
			"test/private-payments.test.ts",
			"test/postgres-tenant-isolation.test.ts",
			"test/private-payment-audits.test.ts",
			"test/private-payment-audit-verification.test.ts",
		],
		externalInputs: [
			"Production data-flow map",
			"Cloud and database configuration",
			"DPIA and legal basis analysis",
		],
	},
	{
		workstream: "key_ceremony",
		status: "BLOCKED_ON_PRODUCTION_ARTIFACT",
		scope: [
			"Viewing keys",
			"Threshold authority keys",
			"Rotation",
			"Backup and recovery",
			"Compromise response",
		],
		acceptanceCriteria: [
			"Dual-controlled ceremony witnessed",
			"No unilateral authority master key exists",
			"Rotation and recovery drills pass",
			"Every disclosure produces a signed receipt",
		],
		sourceFiles: ["src/private-payments.ts", "src/co-snark-coordinator.ts"],
		testFiles: [
			"test/private-payments.test.ts",
			"test/co-snark-coordinator.test.ts",
		],
		externalInputs: [
			"HSM/KMS configuration",
			"Ceremony transcript",
			"Recovery and compromise runbooks",
		],
	},
] as const;

export type PrivatePaymentAuditPack = {
	version: "private-payment-audit-pack-v1";
	releaseId: string;
	generatedAt: string;
	files: Array<{ path: string; sha256: PrivatePaymentHash }>;
	workstreams: Array<
		AuditWorkstreamDefinition & { sourceHashes: PrivatePaymentHash[] }
	>;
	requiredLaunchEvidence: readonly string[];
	verificationCommands: string[];
	manifestHash: PrivatePaymentHash;
	liveSettlementEnabled: false;
	fundingAuthority: "none";
};

async function fileHash(
	rootDir: string,
	path: string,
): Promise<PrivatePaymentHash> {
	const bytes = await readFile(resolve(rootDir, path));
	return `sha256:${createHash("sha256").update(bytes).digest("hex")}`;
}

export async function buildPrivatePaymentAuditPack(input: {
	rootDir: string;
	releaseId: string;
	generatedAt: string;
}): Promise<PrivatePaymentAuditPack> {
	if (!input.releaseId.trim())
		throw new Error("Audit pack releaseId is required");
	if (!Number.isFinite(Date.parse(input.generatedAt)))
		throw new Error("Audit pack generatedAt must be an ISO timestamp");
	const allPaths = [
		...new Set([
			"src/private-payment-audit-pack.ts",
			"test/private-payment-audit-pack.test.ts",
			...WORKSTREAMS.flatMap((item) => [
				...item.sourceFiles,
				...item.testFiles,
			]),
		]),
	].sort();
	const files = await Promise.all(
		allPaths.map(async (path) => ({
			path,
			sha256: await fileHash(input.rootDir, path),
		})),
	);
	const byPath = new Map(files.map((file) => [file.path, file.sha256]));
	const workstreams = WORKSTREAMS.map((definition) => ({
		...definition,
		scope: [...definition.scope],
		acceptanceCriteria: [...definition.acceptanceCriteria],
		sourceFiles: [...definition.sourceFiles],
		testFiles: [...definition.testFiles],
		externalInputs: [...definition.externalInputs],
		sourceHashes: definition.sourceFiles.map((path) => {
			const value = byPath.get(path);
			if (!value) throw new Error(`Audit source hash is missing for ${path}`);
			return value;
		}),
	}));
	const verificationCommands = [
		"npm run typecheck",
		"npm run check",
		"npm run build",
		"LOG_LEVEL=silent node --test --test-concurrency=1 --test-reporter=dot --import tsx test/*.test.ts",
	];
	const manifestMaterial = JSON.stringify({
		version: "private-payment-audit-pack-v1",
		releaseId: input.releaseId,
		generatedAt: input.generatedAt,
		files,
		workstreams,
		requiredLaunchEvidence: PRIVATE_PAYMENT_LAUNCH_EVIDENCE,
		verificationCommands,
	});
	return {
		version: "private-payment-audit-pack-v1",
		releaseId: input.releaseId,
		generatedAt: input.generatedAt,
		files,
		workstreams,
		requiredLaunchEvidence: PRIVATE_PAYMENT_LAUNCH_EVIDENCE,
		verificationCommands,
		manifestHash: privatePaymentDomainHash(
			"audit-pack-manifest",
			manifestMaterial,
		),
		liveSettlementEnabled: false,
		fundingAuthority: "none",
	};
}
