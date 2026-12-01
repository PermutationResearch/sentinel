import assert from "node:assert/strict";
import test from "node:test";
import { receiptV1Hash, verdictReceiptV1 } from "../src/receipt-v1.js";

test("receipt.v1 hash matches the HSM-II reference on French and non-BMP text", () => {
	// Expected value from HSM-II scripts/receipt-verify.mjs receiptHash().
	const receipt = {
		schema: "receipt.v1",
		id: "mailops:approval:é",
		system: "mailops",
		tenant: "gestion-velora",
		seq: 1,
		prev: null,
		at: "2026-12-01T14:03:00Z",
		actor: "agent:opérations",
		action: "call.session.start",
		external: true,
		request: "a".repeat(64),
		approval: null,
		outcome: "refused",
		evidence: ["b".repeat(64)],
		note: "Cet appel peut être enregistré   \u0007 😀",
	};
	assert.equal(
		receiptV1Hash(receipt),
		"724e51af6ba655f746f63805543d5e13086c7cac4fef0b83110e5ee5124cf6eb",
	);
});

test("a verdict becomes an unapproved internal receipt chained to the previous one", () => {
	const verdict = (id: string) => ({
		payload: {
			receipt_id: id,
			issued_at: "2026-12-01T14:03:00.123Z",
			tenant_id: "tenant-a",
			request_id: `request-${id}`,
			trace_id: `trace-${id}`,
			agent_ref: null,
		},
		envelope: { payload_sha256: "c".repeat(64) },
	});
	const first = verdictReceiptV1(verdict("tr_1"), 1, null);
	const second = verdictReceiptV1(verdict("tr_2"), 2, first.hash);

	assert.equal(first.id, "sentinel:tr_1");
	assert.equal(first.action, "gateway.verdict");
	assert.equal(first.external, false);
	assert.equal(first.approval, null);
	assert.deepEqual(first.evidence, ["c".repeat(64)]);
	assert.equal(second.prev, first.hash);
	assert.notEqual(
		first.request,
		second.request,
		"each request has its own digest",
	);
	assert.equal(second.hash, receiptV1Hash(second));
});
