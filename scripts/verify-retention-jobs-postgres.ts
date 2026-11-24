/**
 * Checks on a real PostgreSQL database that the retention jobs delete what
 * they should and nothing else, that account deletion removes the Stripe
 * customer inside its transaction, and that an unconfirmed account can get a
 * fresh confirmation token.
 *
 * Run with npm run verify:retention-jobs-postgres against a FRESH throwaway
 * database whose name contains test, verify, verification or isolated, as a
 * NOSUPERUSER NOBYPASSRLS role: the purge counts assume no other rows.
 */

import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import { issueAuthSession } from "../src/auth-session-authority.js";
import { assertPostgresRuntimeRoleSafe, getPgPool } from "../src/pg-storage.js";
import {
	purgeClosedAccountTrails,
	purgeDeliveredOutbox,
	purgeExpiredAuthAudit,
	runRetention,
} from "../src/privacy/retention-jobs.js";
import {
	createEmailUserAuthoritative,
	deleteUserAuthoritative,
	emailVerificationForResendAuthoritative,
	getUserByEmailAuthoritative,
	getUserByIdAuthoritative,
	updateUserAuthoritative,
	verifyEmailAuthoritative,
} from "../src/user-authority.js";

if (!process.env.DATABASE_URL?.trim())
	throw new Error("DATABASE_URL is required for retention verification");
const verificationDatabase = decodeURIComponent(
	new URL(process.env.DATABASE_URL).pathname.replace(/^\//, ""),
);
if (!/(?:test|verify|verification|isolated)/i.test(verificationDatabase))
	throw new Error(
		"Retention verification refuses databases whose name does not contain test, verify, verification, or isolated",
	);

const suffix = randomUUID().slice(0, 8);
const pool = await getPgPool();
assert.ok(pool, "PostgreSQL pool must be available");

const count = async (sql: string, params: unknown[] = []) =>
	Number(
		(await pool.query<{ count: string }>(sql, params)).rows[0]?.count ?? "NaN",
	);
const email = (name: string) => `${name}-${suffix}@example.test`;

try {
	const role = await assertPostgresRuntimeRoleSafe(pool);

	// ── Stripe customer goes with the account, inside its transaction ─────────
	const payer = await createEmailUserAuthoritative(email("payer"));
	await updateUserAuthoritative(payer.apiKey, {
		stripeCustomerId: `cus_verify_${suffix}`,
	});
	await assert.rejects(
		deleteUserAuthoritative(payer.id),
		/deleteBillingCustomer is required/,
		"an account with a Stripe customer needs the Stripe step",
	);
	await assert.rejects(
		deleteUserAuthoritative(payer.id, {
			deleteBillingCustomer: async () => {
				throw new Error("Stripe unavailable");
			},
		}),
		/Stripe unavailable/,
	);
	assert.equal(
		(await getUserByIdAuthoritative(payer.id))?.id,
		payer.id,
		"a refused Stripe call deletes nothing",
	);
	const deletedCustomers: string[] = [];
	assert.deepEqual(
		await deleteUserAuthoritative(payer.id, {
			deleteBillingCustomer: async (id) => {
				deletedCustomers.push(id);
			},
		}),
		{ deleted: true },
	);
	assert.deepEqual(deletedCustomers, [`cus_verify_${suffix}`]);

	// ── A deleted account's trail goes 30 days after deletion ─────────────────
	const live = await createEmailUserAuthoritative(email("live"));
	const recent = await createEmailUserAuthoritative(email("recent"));
	assert.deepEqual(await deleteUserAuthoritative(recent.id), { deleted: true });
	const trail = (userId: string) =>
		count(
			"SELECT count(*)::text AS count FROM rep_user_audit WHERE user_id=$1",
			[userId],
		);
	assert.ok((await trail(payer.id)) > 0, "the trail exists after deletion");
	assert.equal(await purgeClosedAccountTrails(pool), 0, "not yet 30 days");
	await pool.query(
		`UPDATE rep_user_audit SET created_at = now() - interval '31 days'
		 WHERE user_id=$1 AND event_type='deleted'`,
		[payer.id],
	);
	const payerTrail = await trail(payer.id);
	assert.equal(await purgeClosedAccountTrails(pool), payerTrail);
	assert.equal(await trail(payer.id), 0, "the old deletion's trail is gone");
	assert.ok((await trail(recent.id)) > 0, "a recent deletion's trail stays");
	assert.ok((await trail(live.id)) > 0, "a live account's trail stays");

	// ── Delivered outbox rows go 30 days after delivery ───────────────────────
	const outboxIds = await pool.query<{ outbox_id: string }>(
		"SELECT outbox_id FROM rep_user_outbox WHERE aggregate_id=$1 ORDER BY created_at",
		[live.id],
	);
	await pool.query(
		`INSERT INTO rep_user_outbox (outbox_id,aggregate_id,topic,payload,idempotency_key,published_at,dead_lettered_at)
		 VALUES (gen_random_uuid(),$1,'user.verify','{}'::jsonb,$2, now() - interval '31 days', NULL),
		        (gen_random_uuid(),$1,'user.verify','{}'::jsonb,$3, now(), NULL),
		        (gen_random_uuid(),$1,'user.verify','{}'::jsonb,$4, NULL, now() - interval '40 days')`,
		[live.id, `old-${suffix}`, `new-${suffix}`, `dead-${suffix}`],
	);
	const session = await issueAuthSession({
		userId: live.id,
		authMethod: "api_key",
		ip: "203.0.113.30",
		userAgent: "Verifier Browser",
	});
	void session;
	const securityRows = await pool.query<{ outbox_id: string }>(
		"SELECT outbox_id FROM rep_security_outbox WHERE tenant_id=$1",
		[live.id],
	);
	assert.ok(securityRows.rows.length >= 1, "issuing a session queued an event");
	const [withReplay] = securityRows.rows;
	await pool.query(
		`UPDATE rep_security_outbox SET published_at = now() - interval '31 days'
		 WHERE tenant_id=$1`,
		[live.id],
	);
	await pool.query(
		`INSERT INTO rep_security_outbox_replays
		 (replay_id,outbox_id,actor_ref,reason,previous_attempts,previous_dead_lettered_at)
		 VALUES (gen_random_uuid(),$1,'verify','verify',1,now())`,
		[withReplay.outbox_id],
	);
	const pendingBefore = await count(
		"SELECT count(*)::text AS count FROM rep_user_outbox WHERE published_at IS NULL AND dead_lettered_at IS NULL",
	);
	assert.deepEqual(await purgeDeliveredOutbox(pool), {
		user: 1,
		security: securityRows.rows.length - 1,
	});
	assert.equal(
		await count(
			"SELECT count(*)::text AS count FROM rep_user_outbox WHERE published_at IS NULL AND dead_lettered_at IS NULL",
		),
		pendingBefore,
		"undelivered rows stay",
	);
	assert.equal(
		await count(
			"SELECT count(*)::text AS count FROM rep_user_outbox WHERE dead_lettered_at IS NOT NULL",
		),
		1,
		"dead-lettered rows stay",
	);
	assert.equal(
		await count(
			"SELECT count(*)::text AS count FROM rep_security_outbox WHERE outbox_id=$1",
			[withReplay.outbox_id],
		),
		1,
		"a row with replay evidence stays",
	);
	assert.ok(outboxIds.rows.length > 0, "the account's own events are queued");

	// ── Authentication audit: only rows past two years, never changed ─────────
	const expiredEvent = randomUUID();
	const monthsOldEvent = randomUUID();
	await pool.query(
		`INSERT INTO rep_auth_audit
		 (event_id,user_id,session_id,action,actor_ref,payload,previous_event_hash,event_hash,created_at)
		 VALUES ($1,$3,NULL,'session_issued','verify','{}'::jsonb,NULL,$4, now() - interval '731 days'),
		        ($2,$3,NULL,'session_issued','verify','{}'::jsonb,NULL,$5, now() - interval '100 days')`,
		[
			expiredEvent,
			monthsOldEvent,
			live.id,
			randomBytes(32).toString("hex"),
			randomBytes(32).toString("hex"),
		],
	);
	const recentAudit = await pool.query<{ event_id: string }>(
		"SELECT event_id FROM rep_auth_audit WHERE user_id=$1 AND event_id <> ALL($2) LIMIT 1",
		[live.id, [expiredEvent, monthsOldEvent]],
	);
	assert.ok(recentAudit.rows[0], "issuing a session was audited");
	await assert.rejects(
		pool.query("DELETE FROM rep_auth_audit WHERE event_id=$1", [
			recentAudit.rows[0].event_id,
		]),
		/append-only/,
		"a recent audit row cannot be deleted",
	);
	await assert.rejects(
		pool.query("UPDATE rep_auth_audit SET actor_ref='x' WHERE event_id=$1", [
			expiredEvent,
		]),
		/append-only/,
		"an old audit row cannot be changed",
	);
	await assert.rejects(
		purgeExpiredAuthAudit(pool, 30),
		/append-only/,
		"a shorter purge reaching a 100-day-old row is refused by the table itself",
	);
	assert.equal(await purgeExpiredAuthAudit(pool), 1);
	assert.equal(
		await count(
			"SELECT count(*)::text AS count FROM rep_auth_audit WHERE event_id = ANY($1)",
			[[recentAudit.rows[0].event_id, monthsOldEvent, expiredEvent]],
		),
		2,
		"only the two-year-old row went",
	);

	// ── Accounts nobody confirmed go after 7 days, if they hold nothing ───────
	const age = async (
		id: string,
		fields: { days: number; tokenExpiredDaysAgo?: number; credits?: number },
	) =>
		pool.query(
			`UPDATE rep_users SET
			 created_at = (now() - make_interval(days => $2))::text,
			 email_verify_token_expires_at = CASE WHEN $3::int IS NULL THEN email_verify_token_expires_at
			   ELSE (now() - make_interval(days => $3::int))::text END,
			 credits_cents = COALESCE($4::int, credits_cents)
			 WHERE id=$1`,
			[
				id,
				fields.days,
				fields.tokenExpiredDaysAgo ?? null,
				fields.credits ?? null,
			],
		);
	const abandoned = await createEmailUserAuthoritative(email("abandoned"));
	await age(abandoned.id, { days: 8, tokenExpiredDaysAgo: 5 });
	const young = await createEmailUserAuthoritative(email("young"));
	const withCredits = await createEmailUserAuthoritative(email("credits"));
	await age(withCredits.id, { days: 8, tokenExpiredDaysAgo: 5, credits: 100 });
	const linkOpen = await createEmailUserAuthoritative(email("link-open"));
	await age(linkOpen.id, { days: 8 });
	await pool.query(
		"UPDATE rep_users SET email_verify_token_expires_at=(now() + interval '1 day')::text WHERE id=$1",
		[linkOpen.id],
	);
	const confirmed = await createEmailUserAuthoritative(email("confirmed"));
	await pool.query("UPDATE rep_users SET email_verified=TRUE WHERE id=$1", [
		confirmed.id,
	]);
	await age(confirmed.id, { days: 8, tokenExpiredDaysAgo: 5 });

	const report = await runRetention(pool, {
		archive: false,
		deleteAccount: async (id) => (await deleteUserAuthoritative(id)).deleted,
	});
	assert.deepEqual(report.failed, []);
	assert.equal(report.unconfirmedAccounts, 1);
	assert.equal(await getUserByIdAuthoritative(abandoned.id), undefined);
	for (const kept of [young, withCredits, linkOpen, confirmed])
		assert.equal(
			(await getUserByIdAuthoritative(kept.id))?.id,
			kept.id,
			`${kept.email} stays`,
		);

	// ── An unconfirmed account can get a fresh confirmation token ─────────────
	const stored = await getUserByEmailAuthoritative(email("young"));
	assert.equal(
		stored?.emailVerifyToken,
		undefined,
		"the database returns no raw token, so sign-in must renew it",
	);
	const renewed = await emailVerificationForResendAuthoritative(email("young"));
	assert.ok(renewed?.token);
	assert.equal(
		(await verifyEmailAuthoritative(renewed.token))?.emailVerified,
		true,
	);

	console.log(
		JSON.stringify({
			ok: true,
			database: verificationDatabase,
			runtimeRole: role.roleName,
			stripeStepInsideTransaction: true,
			closedAccountTrailPurge: true,
			deliveredOutboxPurge: true,
			authAuditPurge: true,
			unconfirmedAccountPurge: true,
			confirmationRenewal: true,
		}),
	);
} finally {
	await pool.end();
}
