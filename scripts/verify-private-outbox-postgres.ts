/** Run against a disposable PostgreSQL database whose name contains `test`. */
import assert from "node:assert/strict";
import pg from "pg";
import type { Pool } from "../src/pg-storage.js";
import {
	preparePrivateOutboxArchive,
	privateOutboxPublisher,
} from "../src/private-outbox.js";

const url = process.env.DATABASE_URL;
if (!url || !new URL(url).pathname.slice(1).includes("test")) {
	throw new Error("DATABASE_URL must name a disposable test database");
}
const client = new pg.Pool({ connectionString: url });
const pool = client as unknown as Pool;
try {
	await preparePrivateOutboxArchive(pool);
	await preparePrivateOutboxArchive(pool);
	const publish = privateOutboxPublisher(pool, "user");
	const event = {
		outboxId: "synthetic-private-archive",
		aggregateId: "synthetic-user",
		topic: "test",
		payload: { value: 1 },
		idempotencyKey: `synthetic-${crypto.randomUUID()}`,
		attempts: 1,
		createdAt: "2026-01-01T00:00:00Z",
	};
	await publish(event);
	await publish({ ...event, attempts: 2 });
	await assert.rejects(
		publish({ ...event, payload: { value: 2 } }),
		/idempotency/,
	);
	const rows = await pool.query<{ count: string }>(
		"SELECT count(*) AS count FROM sentinel_private_outbox_archive WHERE source = $1 AND idempotency_key = $2",
		["user", event.idempotencyKey],
	);
	assert.equal(Number(rows.rows[0]?.count), 1);
	for (const sql of [
		"UPDATE sentinel_private_outbox_archive SET body = body",
		"DELETE FROM sentinel_private_outbox_archive",
		"TRUNCATE sentinel_private_outbox_archive",
	])
		await assert.rejects(pool.query(sql), /append-only/);
	console.log("Private archive idempotence and mutation protection passed.");
} finally {
	await pool.end();
}
