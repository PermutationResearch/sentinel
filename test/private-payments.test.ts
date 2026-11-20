import assert from "node:assert/strict";
import test from "node:test";
import {
	assertPrivatePaymentInstruction,
	assertPrivatePaymentProof,
	evaluatePrivatePaymentLaunch,
	PRIVATE_PAYMENT_LAUNCH_EVIDENCE,
	type PrivatePaymentInstruction,
	transitionPrivatePayment,
} from "../src/private-payments.js";

const hash = (character: string) =>
	`sha256:${character.repeat(64)}` as `sha256:${string}`;

function instruction(): PrivatePaymentInstruction {
	return {
		instructionId: "pay_private_1",
		organizationId: "treasury_one",
		rail: "aztec_private_l2",
		assetKind: "payment_token",
		confidentialPayloadEvidenceId: "ev1_00000000-0000-0000-0000-000000000001",
		publicCommitment: hash("a"),
		iso20022: {
			messageType: "pacs.008",
			schemaVersion: "pacs.008.001.13",
			businessMessageIdHash: hash("b"),
			endToEndIdHash: hash("c"),
			messagePayloadHash: hash("d"),
		},
		compliance: {
			policyVersion: "institutional-private-payments-v1",
			minimalClaimIds: ["claim-kyb", "claim-sanctions"],
			decisionReceiptHash: hash("e"),
		},
		disclosure: {
			subjectViewingKeyRef: "key:subject:1",
			authorityEscrowKeyRefs: ["key:counsel:1", "key:compliance:1"],
			authorityThreshold: 2,
			scopes: ["counterparty", "amount"],
			notBefore: "2026-07-14T00:00:00.000Z",
			expiresAt: "2026-07-15T00:00:00.000Z",
			legalAuthorityEvidenceHash: hash("f"),
			requiresSignedDisclosureReceipt: true,
		},
		createdAt: "2026-07-14T00:00:00.000Z",
	};
}

test("private instruction binds encrypted ISO data, compliance, and threshold disclosure", () => {
	assert.doesNotThrow(() => assertPrivatePaymentInstruction(instruction()));
	const regulated = instruction();
	regulated.assetKind = "regulated_security";
	assert.throws(
		() => assertPrivatePaymentInstruction(regulated),
		/ERC-3643 compliance check/,
	);
	regulated.compliance.erc3643IdentityRegistryCheckHash = hash("1");
	assert.doesNotThrow(() => assertPrivatePaymentInstruction(regulated));
});

test("root-only Plasma claims are rejected without DA and forced-exit metadata", () => {
	const plasma = instruction();
	plasma.rail = "plasma_validity_l2";
	assert.throws(
		() => assertPrivatePaymentInstruction(plasma),
		/not only a state root/,
	);
	plasma.plasmaCheckpoint = {
		stateRoot: hash("2"),
		dataAvailabilityCommitment: hash("3"),
		exitGameVersion: "forced-exit-v1",
		operatorSetHash: hash("4"),
		l1BlockNumber: 22_000_000,
	};
	assert.doesNotThrow(() => assertPrivatePaymentInstruction(plasma));
});

test("co-SNARK and TEE proofs require threshold and attestation bindings", () => {
	const base = {
		proofSystem: "co_snark" as const,
		circuitId: "private-transfer-v1",
		verifierId: "verifier:private-transfer-v1",
		proofHash: hash("5"),
		publicInputsHash: hash("6"),
		commitmentRoot: hash("7"),
		nullifiers: [hash("8")],
	};
	assert.throws(() => assertPrivatePaymentProof(base), /threshold transcript/);
	assert.doesNotThrow(() =>
		assertPrivatePaymentProof({
			...base,
			collaborativeProof: {
				protocol: "co_snark",
				participantCommitmentRoot: hash("9"),
				transcriptHash: hash("a"),
				participantCount: 3,
				threshold: 2,
				witnessDomainHash: hash("b"),
			},
		}),
	);
});

test("private payment state and launch evidence never acquire funding authority", () => {
	assert.equal(
		transitionPrivatePayment("DRAFT", "POLICY_APPROVED"),
		"POLICY_APPROVED",
	);
	assert.throws(
		() => transitionPrivatePayment("DRAFT", "SUBMITTED"),
		/Invalid private payment transition/,
	);
	const ready = evaluatePrivatePaymentLaunch(PRIVATE_PAYMENT_LAUNCH_EVIDENCE);
	assert.equal(ready.controlEvidenceReady, true);
	assert.equal(ready.liveSettlementEnabled, false);
	assert.equal(ready.fundingAuthority, "none");
});
