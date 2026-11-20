import type { Pool } from "./pg-storage.js";
import type { SecurityOutboxMessage } from "./security-outbox.js";
import type { UserOutboxMessage } from "./user-outbox.js";

type PrivateMessage = UserOutboxMessage | SecurityOutboxMessage;
type Source = "user" | "security";

/** A local, durable delivery target for private-mode outbox events. */
export async function preparePrivateOutboxArchive(pool: Pool): Promise<void> {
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
		DO $$ BEGIN
			IF NOT EXISTS (SELECT 1 FROM pg_trigger WHERE tgname = 'sentinel_private_archive_no_change'
				AND tgrelid = 'sentinel_private_outbox_archive'::regclass) THEN
				CREATE TRIGGER sentinel_private_archive_no_change BEFORE UPDATE OR DELETE OR TRUNCATE
				ON sentinel_private_outbox_archive FOR EACH STATEMENT
				EXECUTE FUNCTION sentinel_private_archive_immutable();
			END IF;
		END; $$;
	`);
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
