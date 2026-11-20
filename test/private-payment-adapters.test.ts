import assert from "node:assert/strict";
import test from "node:test";
import {
	AztecLocalAdapter,
	FhenixShadowAdapter,
	ShieldedL1LocalAdapter,
} from "../src/private-payment-adapters.js";
import { privatePaymentDomainHash } from "../src/private-payment-crypto.js";

const hash = (value: string) =>
	privatePaymentDomainHash("adapter-fixture", value);

function submission(root: ReturnType<AztecLocalAdapter["currentRoot"]>) {
	return {
		organizationId: "org_treasury",
		instructionId: "ppi_001",
		idempotencyKey: "idem_001",
		expectedCommitmentRoot: root,
		proofHash: hash("proof"),
		nullifiers: [hash("nullifier")],
		outputCommitments: [hash("output")],
	};
}

test("Aztec-local enforces roots, nullifier replay prevention, idempotency, and finality", () => {
	const adapter = new AztecLocalAdapter(2);
	const input = submission(adapter.currentRoot());
	const first = adapter.submit(input);
	assert.equal(first.state, "SUBMITTED");
	assert.equal(adapter.submit(input).receiptId, first.receiptId);
	assert.throws(
		() => adapter.submit({ ...input, instructionId: "ppi_changed" }),
		/Idempotency key/,
	);
	assert.throws(
		() => adapter.submit({ ...input, idempotencyKey: "idem_002" }),
		/already spent or reserved/,
	);
	assert.throws(
		() =>
			adapter.submit({
				...input,
				idempotencyKey: "idem_003",
				nullifiers: [hash("new-nullifier")],
				expectedCommitmentRoot: hash("wrong-root"),
			}),
		/current rail root/,
	);
	assert.equal(adapter.mineBlock()[0]?.state, "INCLUDED");
	adapter.mineBlock();
	assert.equal(adapter.getReceipt(first.receiptId)?.state, "FINALIZED");
	assert.equal(adapter.getReceipt(first.receiptId)?.settlementAuthority, false);
});

test("shielded-L1 simulator marks removed inclusion as reorged and releases nullifier", () => {
	const adapter = new ShieldedL1LocalAdapter(3);
	const input = submission(adapter.currentRoot());
	const receipt = adapter.submit(input);
	adapter.mineBlock();
	assert.equal(adapter.reorg(1)[0]?.state, "REORGED");
	const retried = adapter.submit({
		...input,
		idempotencyKey: "retry-after-reorg",
		expectedCommitmentRoot: adapter.currentRoot(),
	});
	assert.equal(
		retried.receiptId,
		receipt.receiptId,
		"the same semantic submission keeps a deterministic receipt identity",
	);
	assert.equal(retried.liveSettlementEnabled, false);
});

test("Fhenix shadow computation can never authorize settlement", () => {
	const adapter = new FhenixShadowAdapter();
	const receipt = adapter.compute({
		organizationId: "org_treasury",
		instructionId: "ppi_003",
		idempotencyKey: "fhe_001",
		encryptedInputHandleHash: hash("encrypted-balance"),
		operation: "compare",
	});
	assert.equal(receipt.state, "SHADOW_COMPUTED");
	assert.equal(receipt.settlementAuthority, false);
	assert.equal(receipt.canAuthorizePayment, false);
	assert.equal(receipt.liveSettlementEnabled, false);
	assert.throws(
		() =>
			adapter.compute({
				organizationId: "org_treasury",
				instructionId: "ppi_changed",
				idempotencyKey: "fhe_001",
				encryptedInputHandleHash: hash("different-balance"),
				operation: "add",
			}),
		/idempotency key/,
	);
});
