/**
 * Retention jobs: delete what the privacy inventory says is kept no longer.
 * index.ts runs them at start-up and then daily when PostgreSQL is the store.
 *
 * - Accounts never confirmed by email, UNCONFIRMED_ACCOUNT_DAYS after they
 *   were created, when they hold nothing (free plan, no credits, no Stripe
 *   customer, no API tokens) and no confirmation link is still open. They go
 *   through the normal account deletion, passed in as deleteAccount.
 * - A deleted account's own audit trail (rep_user_audit, chained per account)
 *   CLOSED_ACCOUNT_DAYS after its "deleted" event: the users dataset's
 *   account_lifecycle retention.
 * - Delivered outbox rows, DELIVERED_OUTBOX_DAYS after delivery. They are
 *   copies already handed to their consumer (a webhook, or private mode's
 *   archive). Undelivered and dead-lettered rows stay, and so do security rows
 *   that replay evidence (append-only) points at.
 * - Authentication audit rows past the security-records schedule. That chain
 *   is global, so it is cut only by age, oldest first; the table's trigger
 *   refuses any younger delete (pg-storage.ts).
 * - Private mode's archive, past the same schedule (private-outbox.ts).
 */

import { type Pool, SECURITY_RECORD_DAYS } from "../pg-storage.js";
import { purgeExpiredPrivateOutboxArchive } from "../private-outbox.js";
import { getPrivacyDataset } from "./data-inventory.js";

function accountPostClosureDays(): number {
	const retention = getPrivacyDataset("users").retention;
	if (retention.kind !== "account_lifecycle")
		throw new Error(
			"the users dataset must keep data for an account lifecycle",
		);
	return retention.postClosureDays;
}

/** A deleted account's own records last this long after deletion. */
export const CLOSED_ACCOUNT_DAYS = accountPostClosureDays();
/** Outbox copies of account events must not outlive the account's records. */
export const DELIVERED_OUTBOX_DAYS = CLOSED_ACCOUNT_DAYS;
/** An account nobody confirmed is removed this long after it was created. */
export const UNCONFIRMED_ACCOUNT_DAYS = 7;

function checkDays(days: number): number {
	if (!Number.isInteger(days) || days < 1)
		throw new Error("a retention period must be a whole number of days");
	return days;
}

async function purged(pool: Pool, sql: string, days: number): Promise<number> {
	const result = await pool.query<{ purged: number }>(
		`WITH gone AS (${sql} RETURNING 1) SELECT count(*)::int AS purged FROM gone`,
		[checkDays(days)],
	);
	return result.rows[0]?.purged ?? 0;
}

/** Ids of accounts nobody confirmed, older than `days`, that hold nothing. */
export async function listUnconfirmedAccounts(
	pool: Pool,
	days = UNCONFIRMED_ACCOUNT_DAYS,
	limit = 500,
): Promise<string[]> {
	const result = await pool.query<{ id: string }>(
		`SELECT u.id FROM rep_users u
		 WHERE u.email_verified = FALSE AND u.auth_method = 'email'
		   AND u.created_at::timestamptz < now() - make_interval(days => $1)
		   AND (u.email_verify_token_expires_at IS NULL
		        OR u.email_verify_token_expires_at::timestamptz < now())
		   AND u.plan = 'free' AND u.credits_cents = 0
		   AND u.stripe_customer_id IS NULL AND u.stripe_subscription_id IS NULL
		   AND NOT EXISTS (SELECT 1 FROM rep_proxy_tokens t WHERE t.owner_user_id = u.id)
		 ORDER BY u.created_at LIMIT $2`,
		[checkDays(days), limit],
	);
	return result.rows.map((row) => row.id);
}

/** Deletes the audit trail of accounts deleted more than `days` ago. */
export function purgeClosedAccountTrails(
	pool: Pool,
	days = CLOSED_ACCOUNT_DAYS,
): Promise<number> {
	return purged(
		pool,
		`DELETE FROM rep_user_audit WHERE user_id IN (
			SELECT d.user_id FROM rep_user_audit d
			WHERE d.event_type = 'deleted'
			  AND d.created_at < now() - make_interval(days => $1)
			  AND NOT EXISTS (SELECT 1 FROM rep_users u WHERE u.id = d.user_id)
		)`,
		days,
	);
}

/** Deletes outbox rows delivered more than `days` ago, from both queues. */
export async function purgeDeliveredOutbox(
	pool: Pool,
	days = DELIVERED_OUTBOX_DAYS,
): Promise<{ user: number; security: number }> {
	return {
		user: await purged(
			pool,
			`DELETE FROM rep_user_outbox
			 WHERE published_at < now() - make_interval(days => $1)`,
			days,
		),
		security: await purged(
			pool,
			`DELETE FROM rep_security_outbox o
			 WHERE o.published_at < now() - make_interval(days => $1)
			   AND NOT EXISTS (SELECT 1 FROM rep_security_outbox_replays r
			                   WHERE r.outbox_id = o.outbox_id)`,
			days,
		),
	};
}

/** Deletes authentication audit rows older than the security-records schedule. */
export function purgeExpiredAuthAudit(
	pool: Pool,
	days = SECURITY_RECORD_DAYS,
): Promise<number> {
	return purged(
		pool,
		"DELETE FROM rep_auth_audit WHERE created_at < now() - make_interval(days => $1)",
		days,
	);
}

export type RetentionReport = {
	unconfirmedAccounts: number;
	closedAccountTrailRows: number;
	userOutboxRows: number;
	securityOutboxRows: number;
	authAuditRows: number;
	/** Null when there is no private archive. */
	archiveRows: number | null;
	/** Steps that failed this run; the others still ran. */
	failed: { step: string; error: string }[];
};

/**
 * Runs every retention job once. A failing step is reported and the others
 * still run, so one stuck table cannot hold back the rest.
 */
export async function runRetention(
	pool: Pool,
	options: {
		/** The full account deletion; true when it deleted the account. */
		deleteAccount: (userId: string) => Promise<boolean>;
		/** Whether private mode's archive exists. */
		archive: boolean;
	},
): Promise<RetentionReport> {
	const report: RetentionReport = {
		unconfirmedAccounts: 0,
		closedAccountTrailRows: 0,
		userOutboxRows: 0,
		securityOutboxRows: 0,
		authAuditRows: 0,
		archiveRows: null,
		failed: [],
	};
	const step = async (name: string, run: () => Promise<void>) => {
		try {
			await run();
		} catch (error) {
			report.failed.push({
				step: name,
				error: error instanceof Error ? error.message : String(error),
			});
		}
	};
	await step("unconfirmed accounts", async () => {
		for (const id of await listUnconfirmedAccounts(pool))
			if (await options.deleteAccount(id)) report.unconfirmedAccounts += 1;
	});
	await step("closed account trails", async () => {
		report.closedAccountTrailRows = await purgeClosedAccountTrails(pool);
	});
	await step("delivered outbox", async () => {
		const outbox = await purgeDeliveredOutbox(pool);
		report.userOutboxRows = outbox.user;
		report.securityOutboxRows = outbox.security;
	});
	await step("authentication audit", async () => {
		report.authAuditRows = await purgeExpiredAuthAudit(pool);
	});
	if (options.archive)
		await step("private archive", async () => {
			report.archiveRows = await purgeExpiredPrivateOutboxArchive(pool);
		});
	return report;
}
