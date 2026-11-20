import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import {
	issueAuthSession,
	listUserAuthSessions,
	readAuthSession,
	revokeAuthSession,
	revokeUserSessions,
	rotateAuthSession,
} from "../src/auth-session-authority.js";
import { assertPostgresRuntimeRoleSafe, getPgPool } from "../src/pg-storage.js";
import { createEmailUserAuthoritative } from "../src/user-authority.js";

if (!process.env.DATABASE_URL?.trim())
	throw new Error(
		"DATABASE_URL is required for session-authority verification",
	);
const verificationDatabase = decodeURIComponent(
	new URL(process.env.DATABASE_URL).pathname.replace(/^\//, ""),
);
if (!/(?:test|verify|verification|isolated)/i.test(verificationDatabase))
	throw new Error(
		"Session-authority verification refuses databases whose name does not contain test, verify, verification, or isolated",
	);

const suffix = randomUUID().slice(0, 8);
const pool = await getPgPool();
assert.ok(pool, "PostgreSQL pool must be available");

try {
	const runtimeRole = await assertPostgresRuntimeRoleSafe(pool);
	const user = await createEmailUserAuthoritative(
		`session-authority-${suffix}@example.test`,
	);
	const first = await issueAuthSession({
		userId: user.id,
		authMethod: "api_key",
		ip: "203.0.113.10",
		userAgent: "Verifier Browser A",
	});
	const second = await issueAuthSession({
		userId: user.id,
		authMethod: "privy",
		ip: "203.0.113.11",
		userAgent: "Verifier Browser B",
	});
	assert.match(first.token, /^rps_[A-Za-z0-9_-]{40,}$/);
	assert.notEqual(first.token, second.token);
	assert.equal((await readAuthSession(first.token))?.userId, user.id);
	assert.equal((await listUserAuthSessions(user.id)).length, 2);
	const rawTokenLookup = await pool.query<{ count: string }>(
		"SELECT count(*)::text AS count FROM rep_auth_sessions WHERE token_hash=$1",
		[first.token],
	);
	assert.equal(rawTokenLookup.rows[0]?.count, "0");

	const rotations = await Promise.all([
		rotateAuthSession(first.token, {
			actorRef: `user:${user.id}`,
			ip: "203.0.113.12",
			userAgent: "Verifier Browser Rotated",
		}),
		rotateAuthSession(first.token, {
			actorRef: `user:${user.id}`,
			ip: "203.0.113.12",
			userAgent: "Verifier Browser Rotated",
		}),
	]);
	const successfulRotations = rotations.filter((rotation) => rotation !== null);
	assert.equal(successfulRotations.length, 1);
	const rotated = successfulRotations[0];
	assert.ok(rotated);
	assert.equal(await readAuthSession(first.token), null);
	assert.equal(
		(await readAuthSession(rotated.token))?.rotatedFrom,
		first.session.sessionId,
	);
	assert.equal(
		await revokeAuthSession(rotated.token, {
			actorRef: `user:${user.id}`,
			reason: "verifier single-session revocation",
		}),
		true,
	);
	assert.equal(await readAuthSession(rotated.token), null);
	assert.equal(
		await revokeUserSessions({
			userId: user.id,
			actorRef: `user:${user.id}`,
			reason: "verifier global revocation",
		}),
		1,
	);
	assert.equal(await readAuthSession(second.token), null);

	const idle = await issueAuthSession({
		userId: user.id,
		authMethod: "api_key",
	});
	await pool.query(
		"UPDATE rep_auth_sessions SET idle_expires_at=now()-interval '1 second' WHERE session_id=$1",
		[idle.session.sessionId],
	);
	assert.equal(await readAuthSession(idle.token), null);

	const reconciliation = await pool.query<{
		audit: string;
		outbox: string;
	}>(
		`SELECT
		 (SELECT count(*)::text FROM rep_auth_audit WHERE user_id=$1) AS audit,
		 (SELECT count(*)::text FROM rep_security_outbox
		   WHERE aggregate_type='auth_session' AND tenant_id=$1) AS outbox`,
		[user.id],
	);
	assert.deepEqual(reconciliation.rows[0], { audit: "6", outbox: "6" });
	const auditRows = await pool.query<{
		event_id: string;
		previous_event_hash: string | null;
		event_hash: string;
	}>(
		"SELECT event_id,previous_event_hash,event_hash FROM rep_auth_audit WHERE user_id=$1 ORDER BY sequence",
		[user.id],
	);
	for (let index = 1; index < auditRows.rows.length; index += 1)
		assert.equal(
			auditRows.rows[index].previous_event_hash,
			auditRows.rows[index - 1].event_hash,
		);
	await assert.rejects(
		pool.query(
			"UPDATE rep_auth_audit SET actor_ref='tampered' WHERE event_id=$1",
			[auditRows.rows[0].event_id],
		),
		/append-only/,
	);

	console.log(
		JSON.stringify({
			status: "passed",
			postgresRuntimeRole: runtimeRole.roleName,
			opaqueTokens: true,
			rawTokensStored: false,
			concurrentRotationSingleWinner: true,
			singleSessionRevocation: true,
			globalRevocation: true,
			idleExpiry: true,
			auditEvents: Number(reconciliation.rows[0].audit),
			outboxEvents: Number(reconciliation.rows[0].outbox),
			appendOnlyAudit: true,
		}),
	);
} finally {
	await pool.end();
}
