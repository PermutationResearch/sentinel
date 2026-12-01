import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { assertPostgresRuntimeRoleSafe, getPgPool } from "../src/pg-storage.js";
import { receiptV1Hash } from "../src/receipt-v1.js";
import {
	getReceiptById,
	issueSignedReceipt,
	listReceiptChain,
	listReceiptsForTenants,
	verifySignedReceipt,
} from "../src/trust-receipts.js";

if (!process.env.DATABASE_URL?.trim())
	throw new Error("DATABASE_URL is required for trust-receipt verification");
const verificationDatabase = decodeURIComponent(
	new URL(process.env.DATABASE_URL).pathname.replace(/^\//, ""),
);
if (!/(?:test|verify|verification|isolated)/i.test(verificationDatabase))
	throw new Error(
		"Trust-receipt verification refuses databases whose name does not contain test, verify, verification, or isolated",
	);

const suffix = randomUUID().slice(0, 8);
const tenantA = `receipt-a-${suffix}`;
const tenantB = `receipt-b-${suffix}`;
const pool = await getPgPool();
assert.ok(pool, "PostgreSQL pool must be available");

try {
	const runtimeRole = await assertPostgresRuntimeRoleSafe(pool);
	const receiptA1 = await issueSignedReceipt({
		tenant_id: tenantA,
		request_id: `request-a1-${suffix}`,
		trace_id: `trace-a1-${suffix}`,
		agent_ref: "sha256:receipt-verifier-agent-a",
		decision: "block",
		reason_codes: ["INJ_PROMPT_DIRECT"],
		policy_version: "policy:receipt-verifier:v1",
		latency_ms: 8,
		trust_decision_latency_ms: 5,
	});
	const receiptA2 = await issueSignedReceipt({
		tenant_id: tenantA,
		request_id: `request-a2-${suffix}`,
		trace_id: `trace-a2-${suffix}`,
		agent_ref: "sha256:receipt-verifier-agent-b",
		decision: "allow",
		reason_codes: [],
		policy_version: "policy:receipt-verifier:v1",
		latency_ms: 4,
		trust_decision_latency_ms: 3,
	});
	const receiptB = await issueSignedReceipt({
		tenant_id: tenantB,
		request_id: `request-b-${suffix}`,
		trace_id: `trace-b-${suffix}`,
		agent_ref: null,
		decision: "challenge",
		reason_codes: ["REP_BELOW_THRESHOLD"],
		policy_version: "policy:receipt-verifier:v2",
		latency_ms: 6,
	});

	for (const receipt of [receiptA1, receiptA2, receiptB])
		assert.equal(verifySignedReceipt(receipt), true);
	const tenantAReceipts = await listReceiptsForTenants([tenantA], 100);
	assert.equal(tenantAReceipts.length, 2);
	assert.equal(
		tenantAReceipts.every((receipt) => receipt.payload.tenant_id === tenantA),
		true,
	);
	assert.equal(
		(await getReceiptById(receiptA1.payload.receipt_id, tenantA))?.payload
			.receipt_id,
		receiptA1.payload.receipt_id,
	);
	assert.equal(
		await getReceiptById(receiptA1.payload.receipt_id, tenantB),
		undefined,
	);

	const reconciliation = await pool.query<{
		receipts: string;
		outbox: string;
	}>(
		`SELECT
		 (SELECT count(*)::text FROM rep_trust_receipts WHERE tenant_id=ANY($1::text[])) AS receipts,
		 (SELECT count(*)::text FROM rep_security_outbox WHERE tenant_id=ANY($1::text[])
		   AND aggregate_type='trust_receipt') AS outbox`,
		[[tenantA, tenantB]],
	);
	assert.deepEqual(reconciliation.rows[0], { receipts: "3", outbox: "3" });

	await assert.rejects(
		pool.query(
			"UPDATE rep_trust_receipts SET policy_version='tampered' WHERE receipt_id=$1",
			[receiptA1.payload.receipt_id],
		),
		/append-only/,
	);
	await assert.rejects(
		pool.query("DELETE FROM rep_trust_receipts WHERE receipt_id=$1", [
			receiptA1.payload.receipt_id,
		]),
		/append-only/,
	);
	const chainA = await listReceiptChain(tenantA);
	assert.deepEqual(
		chainA.map((r) => [r.seq, r.id]),
		[
			[1, `sentinel:${receiptA1.payload.receipt_id}`],
			[2, `sentinel:${receiptA2.payload.receipt_id}`],
		],
	);
	assert.equal(chainA[0].prev, null);
	assert.equal(chainA[1].prev, chainA[0].hash);
	for (const r of chainA) assert.equal(r.hash, receiptV1Hash(r));
	const chainB = await listReceiptChain(tenantB);
	assert.deepEqual(
		chainB.map((r) => [r.seq, r.prev]),
		[[1, null]],
	);
	await assert.rejects(
		pool.query("UPDATE rep_receipt_chain SET hash='x' WHERE tenant_id=$1", [
			tenantA,
		]),
		/append-only/,
	);
	const stored = await getReceiptById(receiptA1.payload.receipt_id, tenantA);
	assert.ok(stored);
	assert.equal(verifySignedReceipt(stored), true);

	console.log(
		JSON.stringify({
			status: "passed",
			postgresRuntimeRole: runtimeRole.roleName,
			receipts: Number(reconciliation.rows[0].receipts),
			outboxEvents: Number(reconciliation.rows[0].outbox),
			tenantAVisibleReceipts: tenantAReceipts.length,
			crossTenantReadDenied: true,
			appendOnlyMutationDenied: true,
			signaturesVerified: 3,
			receiptV1ChainsVerified: 2,
		}),
	);
} finally {
	await pool.end();
}
