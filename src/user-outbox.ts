import { randomUUID } from "node:crypto";
import { recordAlertableError, sendAlert } from "./alerting.js";
import {
	assertSafeWebhookTarget,
	fetchPinnedUrl,
} from "./helpers/dns-safety.js";
import { logger } from "./logger.js";
import type { Pool, PoolClient } from "./pg-storage.js";
import { getErrorMessage } from "./utils/errors.js";

export type UserOutboxMessage = {
	outboxId: string;
	aggregateId: string;
	topic: string;
	payload: Record<string, unknown>;
	idempotencyKey: string;
	attempts: number;
	createdAt: string;
};

export type UserOutboxStats = {
	total: number;
	ready: number;
	locked: number;
	published: number;
	deadLettered: number;
	oldestReadyAgeSeconds: number | null;
};

export type UserOutboxDispatcherSnapshot = {
	enabled: boolean;
	workerId: string | null;
	status: "disabled" | "starting" | "healthy" | "degraded";
	lastRunAt: string | null;
	lastSuccessAt: string | null;
	lastError: string | null;
	stats: UserOutboxStats | null;
};

export type UserOutboxPublish = (message: UserOutboxMessage) => Promise<void>;

const WEBHOOK_URL = (process.env.USER_OUTBOX_WEBHOOK_URL ?? "").trim();
const POLL_MS = boundedInt(process.env.USER_OUTBOX_POLL_MS, 5_000, 250, 60_000);
const BATCH_SIZE = boundedInt(process.env.USER_OUTBOX_BATCH_SIZE, 25, 1, 250);
const MAX_ATTEMPTS = boundedInt(
	process.env.USER_OUTBOX_MAX_ATTEMPTS,
	10,
	1,
	100,
);
const LOCK_TIMEOUT_MS = boundedInt(
	process.env.USER_OUTBOX_LOCK_TIMEOUT_MS,
	5 * 60_000,
	5_000,
	60 * 60_000,
);
const READY_ALERT_THRESHOLD = boundedInt(
	process.env.USER_OUTBOX_READY_ALERT_THRESHOLD,
	100,
	1,
	1_000_000,
);
const OLDEST_READY_ALERT_SECONDS = boundedInt(
	process.env.USER_OUTBOX_OLDEST_ALERT_SECONDS,
	300,
	10,
	86_400,
);

let dispatcherSnapshot: UserOutboxDispatcherSnapshot = {
	enabled: false,
	workerId: null,
	status: "disabled",
	lastRunAt: null,
	lastSuccessAt: null,
	lastError: null,
	stats: null,
};

function boundedInt(
	raw: string | undefined,
	fallback: number,
	min: number,
	max: number,
): number {
	const parsed = Number(raw ?? fallback);
	if (!Number.isFinite(parsed)) return fallback;
	return Math.max(min, Math.min(max, Math.trunc(parsed)));
}

async function inTransaction<T>(
	pool: Pool,
	fn: (client: PoolClient) => Promise<T>,
): Promise<T> {
	const client = await pool.connect();
	let began = false;
	try {
		await client.query("BEGIN");
		began = true;
		const result = await fn(client);
		await client.query("COMMIT");
		return result;
	} catch (error) {
		if (began) await client.query("ROLLBACK").catch(() => undefined);
		throw error;
	} finally {
		client.release();
	}
}

export async function claimUserOutbox(
	pool: Pool,
	workerId: string,
	limit = BATCH_SIZE,
): Promise<UserOutboxMessage[]> {
	const boundedLimit = boundedInt(String(limit), BATCH_SIZE, 1, 250);
	return inTransaction(pool, async (client) => {
		const result = await client.query<{
			outbox_id: string;
			aggregate_id: string;
			topic: string;
			payload: Record<string, unknown>;
			idempotency_key: string;
			attempts: number;
			created_at: string;
		}>(
			`SELECT outbox_id,aggregate_id,topic,payload,idempotency_key,attempts,created_at
			 FROM rep_user_outbox
			 WHERE published_at IS NULL AND dead_lettered_at IS NULL
			   AND available_at <= now()
			   AND (locked_at IS NULL OR locked_at < now() - ($2::int * interval '1 millisecond'))
			 ORDER BY created_at
			 FOR UPDATE SKIP LOCKED LIMIT $1`,
			[boundedLimit, LOCK_TIMEOUT_MS],
		);
		for (const row of result.rows) {
			await client.query(
				`UPDATE rep_user_outbox
				 SET locked_at=now(),locked_by=$1,attempts=attempts+1
				 WHERE outbox_id=$2`,
				[workerId, row.outbox_id],
			);
		}
		return result.rows.map((row) => ({
			outboxId: row.outbox_id,
			aggregateId: row.aggregate_id,
			topic: row.topic,
			payload: row.payload,
			idempotencyKey: row.idempotency_key,
			attempts: row.attempts + 1,
			createdAt: new Date(row.created_at).toISOString(),
		}));
	});
}

export async function markUserOutboxPublished(
	pool: Pool,
	outboxId: string,
	workerId: string,
): Promise<void> {
	const result = await pool.query<{ outbox_id: string }>(
		`UPDATE rep_user_outbox
		 SET published_at=now(),locked_at=NULL,locked_by=NULL,last_error=NULL
		 WHERE outbox_id=$1 AND locked_by=$2 AND published_at IS NULL
		 RETURNING outbox_id`,
		[outboxId, workerId],
	);
	if (result.rows.length !== 1)
		throw new Error("User outbox publication lock was lost");
}

export async function markUserOutboxFailed(
	pool: Pool,
	message: UserOutboxMessage,
	workerId: string,
	reason: string,
): Promise<{ deadLettered: boolean }> {
	const deadLettered = message.attempts >= MAX_ATTEMPTS;
	const backoffSeconds = Math.min(
		3_600,
		5 * 2 ** Math.max(0, message.attempts - 1),
	);
	const result = await pool.query<{ dead_lettered_at: string | null }>(
		`UPDATE rep_user_outbox
		 SET locked_at=NULL,locked_by=NULL,last_error=$3,
		     available_at=CASE WHEN $4::boolean THEN available_at
		                       ELSE now() + ($5::int * interval '1 second') END,
		     dead_lettered_at=CASE WHEN $4::boolean THEN now() ELSE NULL END
		 WHERE outbox_id=$1 AND locked_by=$2 AND published_at IS NULL
		 RETURNING dead_lettered_at`,
		[
			message.outboxId,
			workerId,
			reason.slice(0, 1_000),
			deadLettered,
			backoffSeconds,
		],
	);
	if (result.rows.length !== 1)
		throw new Error("User outbox failure lock was lost");
	return { deadLettered: Boolean(result.rows[0].dead_lettered_at) };
}

export async function getUserOutboxStats(pool: Pool): Promise<UserOutboxStats> {
	const result = await pool.query<{
		total: string;
		ready: string;
		locked: string;
		published: string;
		dead_lettered: string;
		oldest_ready_age_seconds: string | null;
	}>(
		`SELECT
		 count(*)::text AS total,
		 count(*) FILTER (
		   WHERE published_at IS NULL AND dead_lettered_at IS NULL
		     AND available_at <= now() AND locked_at IS NULL
		 )::text AS ready,
		 count(*) FILTER (
		   WHERE published_at IS NULL AND dead_lettered_at IS NULL AND locked_at IS NOT NULL
		 )::text AS locked,
		 count(*) FILTER (WHERE published_at IS NOT NULL)::text AS published,
		 count(*) FILTER (WHERE dead_lettered_at IS NOT NULL)::text AS dead_lettered,
		 EXTRACT(EPOCH FROM (now() - min(created_at) FILTER (
		   WHERE published_at IS NULL AND dead_lettered_at IS NULL
		 )))::text AS oldest_ready_age_seconds
		 FROM rep_user_outbox`,
	);
	const row = result.rows[0];
	return {
		total: Number(row.total),
		ready: Number(row.ready),
		locked: Number(row.locked),
		published: Number(row.published),
		deadLettered: Number(row.dead_lettered),
		oldestReadyAgeSeconds:
			row.oldest_ready_age_seconds === null
				? null
				: Math.max(0, Math.round(Number(row.oldest_ready_age_seconds))),
	};
}

export async function dispatchUserOutboxBatch(
	pool: Pool,
	workerId: string,
	publish: UserOutboxPublish,
	limit = BATCH_SIZE,
): Promise<{
	claimed: number;
	published: number;
	failed: number;
	deadLettered: number;
}> {
	const messages = await claimUserOutbox(pool, workerId, limit);
	let published = 0;
	let failed = 0;
	let deadLettered = 0;
	for (const message of messages) {
		try {
			await publish(message);
			await markUserOutboxPublished(pool, message.outboxId, workerId);
			published += 1;
		} catch (error) {
			failed += 1;
			const result = await markUserOutboxFailed(
				pool,
				message,
				workerId,
				getErrorMessage(error),
			);
			if (result.deadLettered) deadLettered += 1;
		}
	}
	return { claimed: messages.length, published, failed, deadLettered };
}

export function createUserOutboxWebhookPublisher(
	rawUrl: string,
): UserOutboxPublish {
	return async (message) => {
		const target = await assertSafeWebhookTarget(rawUrl);
		const response = await fetchPinnedUrl(target, {
			kind: "webhook",
			method: "POST",
			headers: {
				"content-type": "application/json",
				"idempotency-key": message.idempotencyKey,
				"x-sentinel-outbox-id": message.outboxId,
			},
			body: JSON.stringify({
				id: message.outboxId,
				topic: message.topic,
				aggregateId: message.aggregateId,
				createdAt: message.createdAt,
				payload: message.payload,
			}),
			timeoutMs: 5_000,
			maxBytes: 64 * 1024,
		});
		if (!response.ok)
			throw new Error(`User outbox webhook returned HTTP ${response.status}`);
	};
}

export function userOutboxDispatcherSnapshot(): UserOutboxDispatcherSnapshot {
	return structuredClone(dispatcherSnapshot);
}

export function startUserOutboxDispatcher(
	pool: Pool,
	localPublisher?: UserOutboxPublish,
): (() => void) | null {
	if (!WEBHOOK_URL && !localPublisher) {
		dispatcherSnapshot = {
			...dispatcherSnapshot,
			enabled: false,
			status: "disabled",
		};
		logger.warn(
			"User outbox dispatcher disabled: USER_OUTBOX_WEBHOOK_URL is unset",
		);
		return null;
	}

	const workerId = `user-outbox:${process.pid}:${randomUUID()}`;
	const publish =
		localPublisher ?? createUserOutboxWebhookPublisher(WEBHOOK_URL);
	let running = false;
	dispatcherSnapshot = {
		enabled: true,
		workerId,
		status: "starting",
		lastRunAt: null,
		lastSuccessAt: null,
		lastError: null,
		stats: null,
	};

	const run = async () => {
		if (running) return;
		running = true;
		dispatcherSnapshot.lastRunAt = new Date().toISOString();
		try {
			const batch = await dispatchUserOutboxBatch(pool, workerId, publish);
			const stats = await getUserOutboxStats(pool);
			const degraded =
				batch.failed > 0 ||
				stats.deadLettered > 0 ||
				stats.ready >= READY_ALERT_THRESHOLD ||
				(stats.oldestReadyAgeSeconds ?? 0) >= OLDEST_READY_ALERT_SECONDS;
			dispatcherSnapshot = {
				...dispatcherSnapshot,
				status: degraded ? "degraded" : "healthy",
				lastSuccessAt: new Date().toISOString(),
				lastError:
					batch.failed > 0 ? `${batch.failed} publication failures` : null,
				stats,
			};
			if (batch.failed > 0)
				recordAlertableError(
					"user-outbox-delivery",
					`${batch.failed} failed in current batch`,
				);
			if (batch.deadLettered > 0)
				sendAlert(
					"user-outbox-dead-letter",
					`${batch.deadLettered} user authority events moved to dead letter`,
				);
			if (
				stats.ready >= READY_ALERT_THRESHOLD ||
				(stats.oldestReadyAgeSeconds ?? 0) >= OLDEST_READY_ALERT_SECONDS
			)
				sendAlert(
					"user-outbox-backlog",
					`User outbox backlog ready=${stats.ready}, oldest=${stats.oldestReadyAgeSeconds ?? 0}s`,
				);
		} catch (error) {
			const message = getErrorMessage(error);
			dispatcherSnapshot = {
				...dispatcherSnapshot,
				status: "degraded",
				lastError: message,
			};
			recordAlertableError("user-outbox-worker", message);
			logger.error({ err: message, workerId }, "User outbox dispatch failed");
		} finally {
			running = false;
		}
	};

	void run();
	const timer = setInterval(() => void run(), POLL_MS);
	timer.unref();
	return () => clearInterval(timer);
}
