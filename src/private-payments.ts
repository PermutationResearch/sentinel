import { createHash } from "node:crypto";

export const PRIVATE_PAYMENT_RAILS = [
	"aztec_private_l2",
	"fhenix_fhe",
	"shielded_l1",
	"plasma_validity_l2",
] as const;
export type PrivatePaymentRail = (typeof PRIVATE_PAYMENT_RAILS)[number];

export const ISO_20022_PAYMENT_MESSAGES = [
	"pain.001",
	"pain.002",
	"pacs.008",
	"pacs.009",
	"camt.052",
	"camt.053",
	"camt.054",
] as const;
export type Iso20022PaymentMessage =
	(typeof ISO_20022_PAYMENT_MESSAGES)[number];

export const PRIVATE_PAYMENT_STATES = [
	"DRAFT",
	"POLICY_APPROVED",
	"PROOF_READY",
	"SUBMITTED",
	"INCLUDED",
	"FINALIZED",
	"RECONCILED",
	"FAILED",
	"REORGED",
	"CANCELLED",
] as const;
export type PrivatePaymentState = (typeof PRIVATE_PAYMENT_STATES)[number];

export const PRIVATE_PAYMENT_LAUNCH_EVIDENCE = [
	"privacy_payment_legal_opinion",
	"zk_circuit_and_verifier_audit",
	"private_payment_contract_audit",
	"tee_remote_attestation_audit",
	"key_ceremony_and_recovery_drill",
	"selective_disclosure_governance_audit",
	"iso20022_conformance_report",
	"bridge_data_availability_and_forced_exit_audit",
	"sanctions_and_travel_rule_controls_audit",
	"private_payment_penetration_test",
	"treasury_reconciliation_rehearsal",
] as const;
export type PrivatePaymentLaunchEvidence =
	(typeof PRIVATE_PAYMENT_LAUNCH_EVIDENCE)[number];

type Hash = `sha256:${string}`;

export type SelectiveDisclosurePolicy = {
	subjectViewingKeyRef: string;
	authorityEscrowKeyRefs: string[];
	authorityThreshold: number;
	scopes: Array<
		| "identity"
		| "counterparty"
		| "asset"
		| "amount"
		| "purpose"
		| "complete_transaction"
	>;
	notBefore: string;
	expiresAt: string;
	legalAuthorityEvidenceHash: Hash;
	requiresSignedDisclosureReceipt: true;
};

export type TeeProofBinding = {
	platform: "intel_tdx" | "amd_sev_snp" | "aws_nitro_enclave";
	measurementHash: Hash;
	quoteHash: Hash;
	nonceHash: Hash;
	ephemeralPublicKeyHash: Hash;
	verifiedAt: string;
	expiresAt: string;
	tcbStatus: "current";
};

export type CollaborativeProofBinding = {
	protocol: "co_snark";
	participantCommitmentRoot: Hash;
	transcriptHash: Hash;
	participantCount: number;
	threshold: number;
	witnessDomainHash: Hash;
};

export type PlasmaCheckpoint = {
	stateRoot: Hash;
	dataAvailabilityCommitment: Hash;
	exitGameVersion: string;
	operatorSetHash: Hash;
	l1BlockNumber: number;
};

export type PrivatePaymentInstruction = {
	instructionId: string;
	organizationId: string;
	rail: PrivatePaymentRail;
	assetKind: "payment_token" | "regulated_security";
	confidentialPayloadEvidenceId: string;
	publicCommitment: Hash;
	iso20022: {
		messageType: Iso20022PaymentMessage;
		schemaVersion: string;
		businessMessageIdHash: Hash;
		endToEndIdHash: Hash;
		messagePayloadHash: Hash;
	};
	compliance: {
		policyVersion: string;
		minimalClaimIds: string[];
		decisionReceiptHash: Hash;
		erc3643IdentityRegistryCheckHash?: Hash;
	};
	disclosure: SelectiveDisclosurePolicy;
	plasmaCheckpoint?: PlasmaCheckpoint;
	createdAt: string;
};

export type PrivatePaymentProof = {
	proofSystem: "zk_snark" | "co_snark" | "tee_attested_zk";
	circuitId: string;
	verifierId: string;
	proofHash: Hash;
	publicInputsHash: Hash;
	commitmentRoot: Hash;
	nullifiers: Hash[];
	tee?: TeeProofBinding;
	collaborativeProof?: CollaborativeProofBinding;
};

const TRANSITIONS: Record<PrivatePaymentState, PrivatePaymentState[]> = {
	DRAFT: ["POLICY_APPROVED", "CANCELLED"],
	POLICY_APPROVED: ["PROOF_READY", "CANCELLED", "FAILED"],
	PROOF_READY: ["SUBMITTED", "FAILED", "CANCELLED"],
	SUBMITTED: ["INCLUDED", "FAILED"],
	INCLUDED: ["FINALIZED", "REORGED", "FAILED"],
	FINALIZED: ["RECONCILED"],
	RECONCILED: [],
	FAILED: [],
	REORGED: ["SUBMITTED", "FAILED"],
	CANCELLED: [],
};

function assertHash(value: string, field: string): asserts value is Hash {
	if (!/^sha256:[a-f0-9]{64}$/.test(value))
		throw new Error(`${field} must be a normalized SHA-256 hash`);
}

function assertIsoDate(value: string, field: string): number {
	const timestamp = Date.parse(value);
	if (!Number.isFinite(timestamp))
		throw new Error(`${field} must be an ISO date`);
	return timestamp;
}

export function assertPrivatePaymentInstruction(
	instruction: PrivatePaymentInstruction,
): void {
	if (
		!instruction.instructionId.trim() ||
		!instruction.organizationId.trim() ||
		!instruction.confidentialPayloadEvidenceId.match(/^ev1_[0-9a-f-]{36}$/i)
	)
		throw new Error(
			"Private payment requires organization identity and encrypted evidence",
		);
	assertHash(instruction.publicCommitment, "publicCommitment");
	assertHash(
		instruction.iso20022.businessMessageIdHash,
		"businessMessageIdHash",
	);
	assertHash(instruction.iso20022.endToEndIdHash, "endToEndIdHash");
	assertHash(instruction.iso20022.messagePayloadHash, "messagePayloadHash");
	assertHash(instruction.compliance.decisionReceiptHash, "decisionReceiptHash");
	if (
		instruction.assetKind === "regulated_security" &&
		!instruction.compliance.erc3643IdentityRegistryCheckHash
	)
		throw new Error(
			"Regulated securities require a bound ERC-3643 compliance check",
		);
	if (instruction.compliance.erc3643IdentityRegistryCheckHash)
		assertHash(
			instruction.compliance.erc3643IdentityRegistryCheckHash,
			"erc3643IdentityRegistryCheckHash",
		);
	if (instruction.compliance.minimalClaimIds.length === 0)
		throw new Error(
			"Private payment requires current minimal compliance claims",
		);

	const disclosure = instruction.disclosure;
	assertHash(
		disclosure.legalAuthorityEvidenceHash,
		"legalAuthorityEvidenceHash",
	);
	if (
		!disclosure.subjectViewingKeyRef.trim() ||
		disclosure.authorityEscrowKeyRefs.length < 2 ||
		disclosure.authorityThreshold < 2 ||
		disclosure.authorityThreshold > disclosure.authorityEscrowKeyRefs.length ||
		new Set(disclosure.authorityEscrowKeyRefs).size !==
			disclosure.authorityEscrowKeyRefs.length ||
		disclosure.scopes.length === 0 ||
		assertIsoDate(disclosure.expiresAt, "disclosure.expiresAt") <=
			assertIsoDate(disclosure.notBefore, "disclosure.notBefore")
	)
		throw new Error(
			"Selective disclosure requires time-bound threshold authority and subject control",
		);

	if (instruction.rail === "plasma_validity_l2") {
		const checkpoint = instruction.plasmaCheckpoint;
		if (!checkpoint)
			throw new Error(
				"Plasma settlement requires data availability and forced-exit metadata, not only a state root",
			);
		assertHash(checkpoint.stateRoot, "stateRoot");
		assertHash(
			checkpoint.dataAvailabilityCommitment,
			"dataAvailabilityCommitment",
		);
		assertHash(checkpoint.operatorSetHash, "operatorSetHash");
		if (!checkpoint.exitGameVersion.trim() || checkpoint.l1BlockNumber < 1)
			throw new Error("Plasma checkpoint exit metadata is incomplete");
	}
}

export function assertPrivatePaymentProof(proof: PrivatePaymentProof): void {
	for (const [field, value] of [
		["proofHash", proof.proofHash],
		["publicInputsHash", proof.publicInputsHash],
		["commitmentRoot", proof.commitmentRoot],
	] as const)
		assertHash(value, field);
	if (!proof.circuitId.trim() || !proof.verifierId.trim())
		throw new Error("Proof circuit and verifier identities are required");
	if (proof.nullifiers.length === 0)
		throw new Error("A spend proof requires at least one nullifier");
	for (const nullifier of proof.nullifiers) assertHash(nullifier, "nullifier");
	if (new Set(proof.nullifiers).size !== proof.nullifiers.length)
		throw new Error("Duplicate nullifiers are forbidden");

	if (proof.proofSystem === "co_snark") {
		const binding = proof.collaborativeProof;
		if (
			!binding ||
			binding.participantCount < 2 ||
			binding.threshold < 2 ||
			binding.threshold > binding.participantCount
		)
			throw new Error(
				"co-SNARK proof requires a multi-party threshold transcript binding",
			);
		assertHash(binding.participantCommitmentRoot, "participantCommitmentRoot");
		assertHash(binding.transcriptHash, "transcriptHash");
		assertHash(binding.witnessDomainHash, "witnessDomainHash");
	}
	if (proof.proofSystem === "tee_attested_zk") {
		const tee = proof.tee;
		if (!tee || tee.tcbStatus !== "current")
			throw new Error(
				"TEE proof requires a current remote attestation binding",
			);
		for (const [field, value] of [
			["measurementHash", tee.measurementHash],
			["quoteHash", tee.quoteHash],
			["nonceHash", tee.nonceHash],
			["ephemeralPublicKeyHash", tee.ephemeralPublicKeyHash],
		] as const)
			assertHash(value, field);
		if (
			assertIsoDate(tee.expiresAt, "tee.expiresAt") <=
			assertIsoDate(tee.verifiedAt, "tee.verifiedAt")
		)
			throw new Error("TEE attestation validity period is invalid");
	}
}

export function transitionPrivatePayment(
	state: PrivatePaymentState,
	next: PrivatePaymentState,
): PrivatePaymentState {
	if (!TRANSITIONS[state].includes(next))
		throw new Error(`Invalid private payment transition: ${state} -> ${next}`);
	return next;
}

export function privatePaymentSnapshotHash(value: unknown): Hash {
	return `sha256:${createHash("sha256")
		.update(JSON.stringify(value))
		.digest("hex")}`;
}

export function evaluatePrivatePaymentLaunch(
	presentEvidence: Iterable<string>,
): {
	controlEvidenceReady: boolean;
	missing: PrivatePaymentLaunchEvidence[];
	liveSettlementEnabled: false;
	fundingAuthority: "none";
} {
	const present = new Set(presentEvidence);
	const missing = PRIVATE_PAYMENT_LAUNCH_EVIDENCE.filter(
		(kind) => !present.has(kind),
	);
	return {
		controlEvidenceReady: missing.length === 0,
		missing,
		liveSettlementEnabled: false,
		fundingAuthority: "none",
	};
}
