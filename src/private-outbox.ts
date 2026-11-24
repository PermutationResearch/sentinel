import type { Pool } from "./pg-storage.js";
import { RETENTION_SCHEDULES } from "./privacy/retention-policy.js";
import type { SecurityOutboxMessage } from "./security-outbox.js";
import type { UserOutboxMessage } from "./user-outbox.js";

type PrivateMessage = UserOutboxMessage | SecurityOutboxMessage;
type Source = "user" | "security";

/**
 * Archived events are security records in the privacy inventory
 * (trust_and_security_receipts), kept for that legal schedule and then purged.
 */
export const PRIVATE_ARCHIVE_RETENTION_DAYS =
	RETENTION_SCHEDULES.security_receipts.defaultDays;

function retentionDays(days: number): number {
	if (!Number.isInteger(days) || days < 1)
		throw new Error("archive retention must be a whole number of days");
	return days;
}

/**
 * A local, durable delivery target for private-mode outbox events. Rows never
 * change and cannot be truncated; a row can be deleted only once it is older
 * than the retention period, which is how purgeExpiredPrivateOutboxArchive
 * removes it.
 */
export async function preparePrivateOutboxArchive(
	pool: Pool,
	days = PRIVATE_ARCHIVE_RETENTION_DAYS,
): Promise<void> {
	// One query string runs as one transaction, so the table is never left
	// without its guard while the triggers are replaced.
	await pool.query(`
		CREATE TABLE IF NOT EXISTS sentinel_private_outbox_archive (
			source text NOT NULL CHECK (source IN ('user', 'security')),
			idempotency_key text NOT NULL,
			body jsonb NOT NULL,
			archived_at timestamptz NOT NULL DEFAULT clock_timestamp(),
			PRIMARY KEY (source, idempotency_key)
		);
		REVOKE ALL ON sentinel_private_outbox_archive FROM PUBLIC;
		CREATE OR REPLACE FUNCTION sentinel_private_archive_immutable() RETURNS trigger
		LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'private outbox archive is append-only'; END; $$;
		CREATE OR REPLACE FUNCTION sentinel_private_archive_guard() RETURNS trigger
		LANGUAGE plpgsql AS $$ BEGIN
			IF TG_OP = 'DELETE' AND OLD.archived_at < now() - make_interval(days => ${retentionDays(days)}) THEN
				RETURN OLD;
			END IF;
			RAISE EXCEPTION 'private outbox archive is append-only until its retention ends';
		END; $$;
		DROP TRIGGER IF EXISTS sentinel_private_archive_no_change ON sentinel_private_outbox_archive;
		DROP TRIGGER IF EXISTS sentinel_private_archive_guard ON sentinel_private_outbox_archive;
		CREATE TRIGGER sentinel_private_archive_guard BEFORE UPDATE OR DELETE
			ON sentinel_private_outbox_archive FOR EACH ROW
			EXECUTE FUNCTION sentinel_private_archive_guard();
		DROP TRIGGER IF EXISTS sentinel_private_archive_no_truncate ON sentinel_private_outbox_archive;
		CREATE TRIGGER sentinel_private_archive_no_truncate BEFORE TRUNCATE
			ON sentinel_private_outbox_archive FOR EACH STATEMENT
			EXECUTE FUNCTION sentinel_private_archive_immutable();
	`);
}

/** Deletes archived events older than the retention period; returns how many. */
export async function purgeExpiredPrivateOutboxArchive(
	pool: Pool,
	days = PRIVATE_ARCHIVE_RETENTION_DAYS,
): Promise<number> {
	const result = await pool.query<{ purged: number }>(
		`WITH gone AS (
			DELETE FROM sentinel_private_outbox_archive
			WHERE archived_at < now() - make_interval(days => $1)
			RETURNING 1
		) SELECT count(*)::int AS purged FROM gone`,
		[retentionDays(days)],
	);
	return result.rows[0]?.purged ?? 0;
}

/** Replays are idempotent; a reused key with different content is an error. */
export function privateOutboxPublisher(pool: Pool, source: Source) {
	return async (message: PrivateMessage): Promise<void> => {
		const { attempts: _attempts, ...stable } = message;
		void _attempts;
		const body = JSON.stringify(stable);
		const inserted = await pool.query<{ idempotency_key: string }>(
			`INSERT INTO sentinel_private_outbox_archive (source, idempotency_key, body)
			 VALUES ($1, $2, $3::jsonb) ON CONFLICT DO NOTHING RETURNING idempotency_key`,
			[source, message.idempotencyKey, body],
		);
		if (inserted.rows.length) return;
		const existing = await pool.query<{ matches: boolean }>(
			`SELECT body = $3::jsonb AS matches FROM sentinel_private_outbox_archive
			 WHERE source = $1 AND idempotency_key = $2`,
			[source, message.idempotencyKey, body],
		);
		if (existing.rows[0]?.matches !== true)
			throw new Error(
				"private outbox idempotency key was reused with different content",
			);
	};
}
