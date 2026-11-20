import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { appendComplianceAuditEvent } from "../src/compliance.js";
import { assertPostgresRuntimeRoleSafe, getPgPool } from "../src/pg-storage.js";
import {
	claimSecurityOutbox,
	dispatchSecurityOutboxBatch,
	getSecurityOutboxStats,
	markSecurityOutboxPublished,
	requeueSecurityOutboxDeadLetter,
} from "../src/security-outbox.js";
import { issueSignedReceipt } from "../src/trust-receipts.js";

if (!process.env.DATABASE_URL?.trim())
	throw new Error("DATABASE_URL is required for security-outbox verification");
const verificationDatabase = decodeURIComponent(
	new URL(process.env.DATABASE_URL).pathname.replace(/^\//, ""),
);
if (!/(?:test|verify|verification|isolated)/i.test(verificationDatabase))
	throw new Error(
		"Security-outbox verification refuses databases whose name does not contain test, verify, verification, or isolated",
	);
assert.equal(
	process.env.SECURITY_OUTBOX_MAX_ATTEMPTS,
	"2",
	"verification requires SECURITY_OUTBOX_MAX_ATTEMPTS=2",
);

const suffix = randomUUID().slice(0, 8);
const tenantId = `security-outbox-${suffix}`;
const pool = await getPgPool();
assert.ok(pool, "PostgreSQL pool must be available");

async function createReceipt(label: string) {
	return issueSignedReceipt({
		tenant_id: tenantId,
		request_id: `request-${label}-${suffix}`,
		trace_id: `trace-${label}-${suffix}`,
		agent_ref: `sha256:security-outbox-${label}`,
		decision: label === "failure" ? "block" : "allow",
		reason_codes: label === "failure" ? ["VERIFY_FAILURE"] : [],
		policy_version: "policy:security-outbox-verifier:v1",
		latency_ms: 3,
		trust_decision_latency_ms: 2,
	});
}

try {
	const runtimeRole = await assertPostgresRuntimeRoleSafe(pool);
	const baseline = await getSecurityOutboxStats(pool);
	const successReceipt = await createReceipt("success");
	const complianceEvent = await appendComplianceAuditEvent({
		type: "policy-update",
		actor: "user:security-outbox-verifier",
		clientId: tenantId,
		summary: "Security outbox verifier event",
		details: { verifier: true, suffix },
	});

	const delivered = new Set<string>();
	const deliveredTopics = new Set<string>();
	const readyBeforeSuccess = await pool.query<{ count: string }>(
		`SELECT count(*)::text AS count FROM rep_security_outbox
		 WHERE published_at IS NULL AND dead_lettered_at IS NULL
		   AND available_at <= now() AND locked_at IS NULL`,
	);
	const expectedSuccessCount = Number(readyBeforeSuccess.rows[0]?.count);
	const successfulDispatch = await dispatchSecurityOutboxBatch(
		pool,
		`security-outbox-success-${suffix}`,
		async (message) => {
			assert.equal(delivered.has(message.idempotencyKey), false);
			delivered.add(message.idempotencyKey);
			deliveredTopics.add(message.topic);
		},
		250,
	);
	assert.equal(successfulDispatch.claimed, expectedSuccessCount);
	assert.equal(successfulDispatch.published, expectedSuccessCount);
	assert.equal(successfulDispatch.failed, 0);
	assert.equal(successfulDispatch.deadLettered, 0);
	assert.equal(deliveredTopics.has("security.trust-receipt.issued"), true);
	assert.equal(deliveredTopics.has("security.compliance-audit.recorded"), true);
	const successRows = await pool.query<{ published: string }>(
		`SELECT count(*) FILTER (WHERE published_at IS NOT NULL)::text AS published
		 FROM rep_security_outbox WHERE aggregate_id=ANY($1::text[])`,
		[[successReceipt.payload.receipt_id, complianceEvent.id]],
	);
	assert.equal(successRows.rows[0]?.published, "2");

	const repeatDispatch = await dispatchSecurityOutboxBatch(
		pool,
		`security-outbox-repeat-${suffix}`,
		async () => {
			throw new Error("published security events must not be redelivered");
		},
		250,
	);
	assert.equal(repeatDispatch.claimed, 0);

	const failedReceipt = await createReceipt("failure");
	const failedOutbox = await pool.query<{ outbox_id: string }>(
		`SELECT outbox_id FROM rep_security_outbox
		 WHERE aggregate_type='trust_receipt' AND aggregate_id=$1`,
		[failedReceipt.payload.receipt_id],
	);
	const failedOutboxId = failedOutbox.rows[0]?.outbox_id;
	assert.ok(failedOutboxId);
	const firstFailure = await dispatchSecurityOutboxBatch(
		pool,
		`security-outbox-failure-1-${suffix}`,
		async () => {
			throw new Error("intentional first delivery failure");
		},
		1,
	);
	assert.deepEqual(firstFailure, {
		claimed: 1,
		published: 0,
		failed: 1,
		deadLettered: 0,
	});
	const scheduled = await pool.query<{
		attempts: number;
		available_in_seconds: string;
		dead_lettered_at: string | null;
		last_error: string | null;
	}>(
		`SELECT attempts,
		        EXTRACT(EPOCH FROM (available_at-now()))::text AS available_in_seconds,
		        dead_lettered_at,last_error
		 FROM rep_security_outbox WHERE outbox_id=$1`,
		[failedOutboxId],
	);
	assert.equal(scheduled.rows[0]?.attempts, 1);
	assert.ok(Number(scheduled.rows[0]?.available_in_seconds) > 0);
	assert.equal(scheduled.rows[0]?.dead_lettered_at, null);
	assert.match(scheduled.rows[0]?.last_error ?? "", /intentional first/);

	await pool.query(
		"UPDATE rep_security_outbox SET available_at=now() WHERE outbox_id=$1",
		[failedOutboxId],
	);
	const secondFailure = await dispatchSecurityOutboxBatch(
		pool,
		`security-outbox-failure-2-${suffix}`,
		async () => {
			throw new Error("intentional terminal delivery failure");
		},
		1,
	);
	assert.deepEqual(secondFailure, {
		claimed: 1,
		published: 0,
		failed: 1,
		deadLettered: 1,
	});
	const deadLetterStats = await getSecurityOutboxStats(pool);
	assert.equal(deadLetterStats.deadLettered, baseline.deadLettered + 1);
	const replayEvidence = await requeueSecurityOutboxDeadLetter(
		pool,
		failedOutboxId,
		{
			actorRef: "user:security-outbox-verifier",
			reason: "receiver repaired during verifier rehearsal",
		},
	);
	assert.match(replayEvidence?.replayId ?? "", /^[0-9a-f-]{36}$/);
	const storedReplay = await pool.query<{
		actor_ref: string;
		reason: string;
		previous_attempts: number;
		previous_error: string | null;
	}>(
		`SELECT actor_ref,reason,previous_attempts,previous_error
		 FROM rep_security_outbox_replays WHERE replay_id=$1`,
		[replayEvidence?.replayId],
	);
	assert.equal(
		storedReplay.rows[0]?.actor_ref,
		"user:security-outbox-verifier",
	);
	assert.equal(storedReplay.rows[0]?.previous_attempts, 2);
	assert.match(storedReplay.rows[0]?.reason ?? "", /receiver repaired/);
	assert.match(storedReplay.rows[0]?.previous_error ?? "", /terminal/);
	const replayKeys = new Set<string>();
	const replay = await dispatchSecurityOutboxBatch(
		pool,
		`security-outbox-replay-${suffix}`,
		async (message) => {
			assert.equal(message.outboxId, failedOutboxId);
			replayKeys.add(message.idempotencyKey);
		},
		1,
	);
	assert.deepEqual(replay, {
		claimed: 1,
		published: 1,
		failed: 0,
		deadLettered: 0,
	});
	assert.equal(replayKeys.size, 1);
	await assert.rejects(
		pool.query(
			"UPDATE rep_security_outbox_replays SET reason='tampered' WHERE replay_id=$1",
			[replayEvidence?.replayId],
		),
		/append-only/,
	);

	const crashReceipt = await createReceipt("crash-recovery");
	const firstClaim = await claimSecurityOutbox(
		pool,
		`security-outbox-crashed-${suffix}`,
		1,
	);
	assert.equal(firstClaim.length, 1);
	assert.equal(firstClaim[0].aggregateId, crashReceipt.payload.receipt_id);
	const receiverAcceptedKeys = new Set([firstClaim[0].idempotencyKey]);
	await pool.query(
		"UPDATE rep_security_outbox SET locked_at=now()-interval '2 hours' WHERE outbox_id=$1",
		[firstClaim[0].outboxId],
	);
	const recoveredClaim = await claimSecurityOutbox(
		pool,
		`security-outbox-recovered-${suffix}`,
		1,
	);
	assert.equal(recoveredClaim.length, 1);
	assert.equal(recoveredClaim[0].idempotencyKey, firstClaim[0].idempotencyKey);
	assert.equal(
		receiverAcceptedKeys.has(recoveredClaim[0].idempotencyKey),
		true,
		"receiver can de-duplicate a delivery repeated after worker failure",
	);
	await markSecurityOutboxPublished(
		pool,
		recoveredClaim[0].outboxId,
		`security-outbox-recovered-${suffix}`,
	);

	const finalStats = await getSecurityOutboxStats(pool);
	assert.equal(finalStats.ready, 0);
	assert.equal(finalStats.locked, 0);
	assert.equal(finalStats.deadLettered, baseline.deadLettered);

	console.log(
		JSON.stringify({
			status: "passed",
			postgresRuntimeRole: runtimeRole.roleName,
			published: successfulDispatch.published + replay.published + 1,
			topicsVerified: [...deliveredTopics].sort(),
			retryBackoffVerified: true,
			deadLetterVerified: true,
			deadLetterReplayVerified: true,
			replayEvidenceAppendOnly: true,
			crashRecoveryIdempotencyVerified: true,
			ready: finalStats.ready,
			locked: finalStats.locked,
			deadLetteredDelta: finalStats.deadLettered - baseline.deadLettered,
		}),
	);
} finally {
	await pool.end();
}
