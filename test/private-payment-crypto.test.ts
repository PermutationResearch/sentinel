import assert from "node:assert/strict";
import test from "node:test";
import {
	buildReferenceMerkleTree,
	createReferenceSpendProof,
	privatePaymentDomainHash,
	referenceNoteCommitment,
	verifyReferenceMerklePath,
	verifyReferenceSpendProof,
} from "../src/private-payment-crypto.js";

const hash = (value: string) => privatePaymentDomainHash("fixture", value);

test("test-only commitment/nullifier model verifies membership and detects tampering", () => {
	const note = referenceNoteCommitment({
		ownerPublicKeyHash: hash("owner"),
		assetIdHash: hash("USD"),
		amountMinor: "12500000",
		blindingHash: hash("blind"),
	});
	const tree = buildReferenceMerkleTree([note, hash("other")]);
	const proof = createReferenceSpendProof({
		allowTestOnly: true,
		tree,
		leafIndex: 0,
		nullifierKeyHash: hash("nullifier-key"),
		chainId: "local-aztec",
		spendNonce: "1",
		outputCommitments: [hash("change")],
	});
	assert.equal(verifyReferenceSpendProof(proof, { allowTestOnly: true }), true);
	assert.equal(
		verifyReferenceMerklePath({
			leaf: hash("wrong"),
			path: proof.path,
			root: proof.root,
		}),
		false,
	);
	assert.equal(
		verifyReferenceSpendProof(
			{ ...proof, statementHash: hash("tampered") },
			{ allowTestOnly: true },
		),
		false,
	);
	assert.equal(proof.implementation, "test-only-not-zero-knowledge");
});
