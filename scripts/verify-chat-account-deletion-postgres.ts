/**
 * Checks on a real PostgreSQL database that deleting a chat account removes
 * everything tied to it, and that the private-mode outbox archive can lose
 * rows only once they are past their retention.
 *
 * Run with npm run verify:chat-account-deletion-postgres against a throwaway
 * database whose name contains test, verify, verification or isolated, as a
 * NOSUPERUSER NOBYPASSRLS role. It drops and recreates the archive table.
 */

import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import {
	issueAuthSession,
	readAuthSession,
} from "../src/auth-session-authority.js";
import { pgPasskeyStore, preparePasskeyTable } from "../src/chat-passkeys.js";
import {
	beginTotpEnrollment,
	totpCodeAt,
	verifyTotpEnrollment,
} from "../src/mfa-authority.js";
import { assertPostgresRuntimeRoleSafe, getPgPool } from "../src/pg-storage.js";
import {
	PRIVATE_ARCHIVE_RETENTION_DAYS,
	preparePrivateOutboxArchive,
	purgeExpiredPrivateOutboxArchive,
} from "../src/private-outbox.js";
import {
	createEmailUserAuthoritative,
	deleteUserAuthoritative,
	getUserByEmailAuthoritative,
	getUserByIdAuthoritative,
} from "../src/user-authority.js";

if (!process.env.DATABASE_URL?.trim())
	throw new Error("DATABASE_URL is required for account-deletion verification");
const verificationDatabase = decodeURIComponent(
	new URL(process.env.DATABASE_URL).pathname.replace(/^\//, ""),
);
if (!/(?:test|verify|verification|isolated)/i.test(verificationDatabase))
	throw new Error(
		"Account-deletion verification refuses databases whose name does not contain test, verify, verification, or isolated",
	);

const suffix = randomUUID().slice(0, 8);
const pool = await getPgPool();
assert.ok(pool, "PostgreSQL pool must be available");

const count = async (sql: string, params: unknown[]) =>
	Number(
		(await pool.query<{ count: string }>(sql, params)).rows[0]?.count ?? "NaN",
	);

try {
	const role = await assertPostgresRuntimeRoleSafe(pool);

	// ── Account deletion ──────────────────────────────────────────────────────
	await preparePasskeyTable(pool);
	const passkeys = pgPasskeyStore(pool);
	const email = `chat-delete-${suffix}@example.test`;
	const user = await createEmailUserAuthoritative(email);
	const kept = await createEmailUserAuthoritative(
		`chat-keep-${suffix}@example.test`,
	);
	const session = await issueAuthSession({
		userId: user.id,
		authMethod: "api_key",
		ip: "203.0.113.20",
		userAgent: "Verifier Browser",
	});
	const enrollment = await beginTotpEnrollment({
		userId: user.id,
		actorRef: `user:${user.id}`,
		issuer: "Sentinel",
		accountName: email,
	});
	const activated = await verifyTotpEnrollment({
		userId: user.id,
		factorId: enrollment.factor.factorId,
		code: totpCodeAt(enrollment.secret),
		actorRef: `user:${user.id}`,
	});
	assert.ok(activated?.recoveryCodes.length, "two-factor is active");
	for (const [id, userId] of [
		[`pk-a-${suffix}`, user.id],
		[`pk-b-${suffix}`, user.id],
		[`pk-k-${suffix}`, kept.id],
	])
		await passkeys.add({
			id,
			userId,
			publicKey: "public-key",
			counter: 0,
			transports: [],
			backedUp: false,
			createdAt: Date.now(),
			lastUsedAt: null,
		});

	assert.equal(await passkeys.removeAllForUser(user.id), 2);
	assert.deepEqual(await deleteUserAuthoritative(user.id), { deleted: true });

	assert.equal(await getUserByIdAuthoritative(user.id), undefined);
	assert.equal(await getUserByEmailAuthoritative(email), undefined);
	assert.equal(await readAuthSession(session.token), null, "signed out");
	for (const [table, column, value] of [
		["rep_auth_sessions", "user_id", user.id],
		["rep_mfa_factors", "user_id", user.id],
		["rep_mfa_recovery_codes", "factor_id", enrollment.factor.factorId],
		["sentinel_chat_passkeys", "user_id", user.id],
	])
		assert.equal(
			await count(
				`SELECT count(*)::text AS count FROM ${table} WHERE ${column}=$1`,
				[value],
			),
			0,
			`${table} holds nothing of the deleted account`,
		);

	// The audit trail keeps only the pseudonymous id, ending with "deleted".
	const audit = await pool.query<{ event_type: string }>(
		"SELECT event_type,payload FROM rep_user_audit WHERE user_id=$1 ORDER BY sequence",
		[user.id],
	);
	assert.equal(audit.rows.at(-1)?.event_type, "deleted");
	assert.ok(
		!JSON.stringify(audit.rows).includes(email),
		"the audit trail does not hold the email address",
	);
	assert.equal(
		await count(
			"SELECT count(*)::text AS count FROM rep_user_outbox WHERE aggregate_id=$1 AND topic='user.deleted'",
			[user.id],
		),
		1,
	);

	assert.equal((await getUserByIdAuthoritative(kept.id))?.id, kept.id);
	assert.equal(
		await count(
			"SELECT count(*)::text AS count FROM sentinel_chat_passkeys WHERE user_id=$1",
			[kept.id],
		),
		1,
		"another account keeps its passkey",
	);
	assert.deepEqual(await deleteUserAuthoritative(user.id), {
		deleted: false,
		reason: "not_found",
	});

	// ── Archive retention ─────────────────────────────────────────────────────
	// Start from the earlier table, whose trigger refused every DELETE, to check
	// that preparing it replaces that trigger.
	await pool.query(`
		DROP TABLE IF EXISTS sentinel_private_outbox_archive;
		CREATE TABLE sentinel_private_outbox_archive (
			source text NOT NULL CHECK (source IN ('user', 'security')),
			idempotency_key text NOT NULL,
			body jsonb NOT NULL,
			archived_at timestamptz NOT NULL DEFAULT clock_timestamp(),
			PRIMARY KEY (source, idempotency_key)
		);
		CREATE OR REPLACE FUNCTION sentinel_private_archive_immutable() RETURNS trigger
		LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'private outbox archive is append-only'; END; $$;
		CREATE TRIGGER sentinel_private_archive_no_change BEFORE UPDATE OR DELETE OR TRUNCATE
		ON sentinel_private_outbox_archive FOR EACH STATEMENT
		EXECUTE FUNCTION sentinel_private_archive_immutable();
	`);
	await preparePrivateOutboxArchive(pool);
	const expired = `expired-${suffix}`;
	const recent = `recent-${suffix}`;
	await pool.query(
		`INSERT INTO sentinel_private_outbox_archive (source,idempotency_key,body,archived_at)
		 VALUES ('user',$1,'{}'::jsonb, now() - make_interval(days => $3)),
		        ('user',$2,'{}'::jsonb, now())`,
		[expired, recent, PRIVATE_ARCHIVE_RETENTION_DAYS + 1],
	);
	for (const [label, sql, params] of [
		[
			"changing a recent row",
			"UPDATE sentinel_private_outbox_archive SET body='{\"x\":1}'::jsonb WHERE idempotency_key=$1",
			[recent],
		],
		[
			"changing an expired row",
			"UPDATE sentinel_private_outbox_archive SET body='{\"x\":1}'::jsonb WHERE idempotency_key=$1",
			[expired],
		],
		[
			"deleting a recent row",
			"DELETE FROM sentinel_private_outbox_archive WHERE idempotency_key=$1",
			[recent],
		],
		["truncating", "TRUNCATE sentinel_private_outbox_archive", []],
	] as const)
		await assert.rejects(
			pool.query(sql, [...params]),
			/append-only/,
			`${label} is refused`,
		);
	assert.equal(await purgeExpiredPrivateOutboxArchive(pool), 1);
	const left = await pool.query<{ idempotency_key: string }>(
		"SELECT idempotency_key FROM sentinel_private_outbox_archive WHERE idempotency_key = ANY($1)",
		[[expired, recent]],
	);
	assert.deepEqual(
		left.rows.map((row) => row.idempotency_key),
		[recent],
		"only the expired row was purged",
	);

	console.log(
		JSON.stringify({
			ok: true,
			database: verificationDatabase,
			runtimeRole: role.roleName,
			accountDeletion: true,
			archiveRetentionDays: PRIVATE_ARCHIVE_RETENTION_DAYS,
			archiveGuardKeptRecentRows: true,
		}),
	);
} finally {
	await pool.end();
}
