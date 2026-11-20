import { createHmac, randomUUID } from "node:crypto";
import { recordAlertableError, sendAlert } from "./alerting.js";
import {
	assertSafeWebhookTarget,
	fetchPinnedUrl,
} from "./helpers/dns-safety.js";
import { logger } from "./logger.js";
import type { Pool, PoolClient } from "./pg-storage.js";
import { getErrorMessage } from "./utils/errors.js";

export type SecurityOutboxMessage = {
	outboxId: string;
	tenantId: string;
	aggregateType: string;
	aggregateId: string;
	topic: string;
	payload: Record<string, unknown>;
	idempotencyKey: string;
	attempts: number;
	createdAt: string;
};

export type SecurityOutboxStats = {
	total: number;
	ready: number;
	locked: number;
	retryScheduled: number;
	published: number;
	deadLettered: number;
	oldestReadyAgeSeconds: number | null;
};

export type SecurityOutboxDispatcherSnapshot = {
	enabled: boolean;
	workerId: string | null;
	status: "disabled" | "starting" | "healthy" | "degraded";
	lastRunAt: string | null;
	lastSuccessAt: string | null;
	lastError: string | null;
	stats: SecurityOutboxStats | null;
};

export type SecurityOutboxPublish = (
	message: SecurityOutboxMessage,
) => Promise<void>;

const WEBHOOK_URL = (process.env.SECURITY_OUTBOX_WEBHOOK_URL ?? "").trim();
const WEBHOOK_SECRET = (
	process.env.SECURITY_OUTBOX_WEBHOOK_SECRET ?? ""
).trim();
const POLL_MS = boundedInt(
	process.env.SECURITY_OUTBOX_POLL_MS,
	5_000,
	250,
	60_000,
);
const BATCH_SIZE = boundedInt(
	process.env.SECURITY_OUTBOX_BATCH_SIZE,
	25,
	1,
	250,
);
const MAX_ATTEMPTS = boundedInt(
	process.env.SECURITY_OUTBOX_MAX_ATTEMPTS,
	10,
	1,
	100,
);
const LOCK_TIMEOUT_MS = boundedInt(
	process.env.SECURITY_OUTBOX_LOCK_TIMEOUT_MS,
	5 * 60_000,
	5_000,
	60 * 60_000,
);
const READY_ALERT_THRESHOLD = boundedInt(
	process.env.SECURITY_OUTBOX_READY_ALERT_THRESHOLD,
	100,
	1,
	1_000_000,
);
const OLDEST_READY_ALERT_SECONDS = boundedInt(
	process.env.SECURITY_OUTBOX_OLDEST_ALERT_SECONDS,
	300,
	10,
	86_400,
);

let dispatcherSnapshot: SecurityOutboxDispatcherSnapshot = {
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

export async function claimSecurityOutbox(
	pool: Pool,
	workerId: string,
	limit = BATCH_SIZE,
): Promise<SecurityOutboxMessage[]> {
	const boundedLimit = boundedInt(String(limit), BATCH_SIZE, 1, 250);
	return inTransaction(pool, async (client) => {
		const result = await client.query<{
			outbox_id: string;
			tenant_id: string;
			aggregate_type: string;
			aggregate_id: string;
			topic: string;
			payload: Record<string, unknown>;
			idempotency_key: string;
			attempts: number;
			created_at: string;
		}>(
			`SELECT outbox_id,tenant_id,aggregate_type,aggregate_id,topic,payload,
			        idempotency_key,attempts,created_at
			 FROM rep_security_outbox
			 WHERE published_at IS NULL AND dead_lettered_at IS NULL
			   AND available_at <= now()
			   AND (locked_at IS NULL OR locked_at < now() - ($2::int * interval '1 millisecond'))
			 ORDER BY created_at
			 FOR UPDATE SKIP LOCKED LIMIT $1`,
			[boundedLimit, LOCK_TIMEOUT_MS],
		);
		for (const row of result.rows) {
			await client.query(
				`UPDATE rep_security_outbox
				 SET locked_at=now(),locked_by=$1,attempts=attempts+1
				 WHERE outbox_id=$2`,
				[workerId, row.outbox_id],
			);
		}
		return result.rows.map((row) => ({
			outboxId: row.outbox_id,
			tenantId: row.tenant_id,
			aggregateType: row.aggregate_type,
			aggregateId: row.aggregate_id,
			topic: row.topic,
			payload: row.payload,
			idempotencyKey: row.idempotency_key,
			attempts: row.attempts + 1,
			createdAt: new Date(row.created_at).toISOString(),
		}));
	});
}

export async function markSecurityOutboxPublished(
	pool: Pool,
	outboxId: string,
	workerId: string,
): Promise<void> {
	const result = await pool.query<{ outbox_id: string }>(
		`UPDATE rep_security_outbox
		 SET published_at=now(),locked_at=NULL,locked_by=NULL,last_error=NULL
		 WHERE outbox_id=$1 AND locked_by=$2 AND published_at IS NULL
		 RETURNING outbox_id`,
		[outboxId, workerId],
	);
	if (result.rows.length !== 1)
		throw new Error("Security outbox publication lock was lost");
}

export async function markSecurityOutboxFailed(
	pool: Pool,
	message: SecurityOutboxMessage,
	workerId: string,
	reason: string,
): Promise<{ deadLettered: boolean; retryInSeconds: number | null }> {
	const deadLettered = message.attempts >= MAX_ATTEMPTS;
	const backoffSeconds = Math.min(
		3_600,
		5 * 2 ** Math.max(0, message.attempts - 1),
	);
	const result = await pool.query<{ dead_lettered_at: string | null }>(
		`UPDATE rep_security_outbox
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
		throw new Error("Security outbox failure lock was lost");
	const movedToDeadLetter = Boolean(result.rows[0].dead_lettered_at);
	return {
		deadLettered: movedToDeadLetter,
		retryInSeconds: movedToDeadLetter ? null : backoffSeconds,
	};
}

export async function requeueSecurityOutboxDeadLetter(
	pool: Pool,
	outboxId: string,
	input: { actorRef: string; reason: string },
): Promise<{ replayId: string } | null> {
	const actorRef = input.actorRef.trim();
	const normalizedReason = input.reason.trim();
	if (!actorRef || actorRef.length > 256)
		throw new Error(
			"Security outbox replay actorRef must contain 1 to 256 characters",
		);
	if (!normalizedReason)
		throw new Error("Security outbox replay reason is required");
	return inTransaction(pool, async (client) => {
		const prior = await client.query<{
			attempts: number;
			dead_lettered_at: string;
			last_error: string | null;
		}>(
			`SELECT attempts,dead_lettered_at,last_error
			 FROM rep_security_outbox
			 WHERE outbox_id=$1 AND published_at IS NULL AND dead_lettered_at IS NOT NULL
			 FOR UPDATE`,
			[outboxId],
		);
		const previous = prior.rows[0];
		if (!previous) return null;
		const replayId = randomUUID();
		await client.query(
			`UPDATE rep_security_outbox
			 SET attempts=0,available_at=now(),locked_at=NULL,locked_by=NULL,
			     dead_lettered_at=NULL,last_error=$2
			 WHERE outbox_id=$1`,
			[outboxId, `requeued: ${normalizedReason}`.slice(0, 1_000)],
		);
		await client.query(
			`INSERT INTO rep_security_outbox_replays
			 (replay_id,outbox_id,actor_ref,reason,previous_attempts,
			  previous_dead_lettered_at,previous_error)
			 VALUES ($1,$2,$3,$4,$5,$6,$7)`,
			[
				replayId,
				outboxId,
				actorRef,
				normalizedReason.slice(0, 1_000),
				previous.attempts,
				previous.dead_lettered_at,
				previous.last_error,
			],
		);
		return { replayId };
	});
}

export async function getSecurityOutboxStats(
	pool: Pool,
): Promise<SecurityOutboxStats> {
	const result = await pool.query<{
		total: string;
		ready: string;
		locked: string;
		retry_scheduled: string;
		published: string;
		dead_lettered: string;
		oldest_ready_age_seconds: string | null;
	}>(
		`SELECT
		 count(*)::text AS total,
		 count(*) FILTER (
		   WHERE published_at IS NULL AND dead_lettered_at IS NULL
		     AND available_at <= now()
		     AND (locked_at IS NULL OR locked_at < now() - ($1::int * interval '1 millisecond'))
		 )::text AS ready,
		 count(*) FILTER (
		   WHERE published_at IS NULL AND dead_lettered_at IS NULL
		     AND locked_at >= now() - ($1::int * interval '1 millisecond')
		 )::text AS locked,
		 count(*) FILTER (
		   WHERE published_at IS NULL AND dead_lettered_at IS NULL
		     AND available_at > now()
		 )::text AS retry_scheduled,
		 count(*) FILTER (WHERE published_at IS NOT NULL)::text AS published,
		 count(*) FILTER (WHERE dead_lettered_at IS NOT NULL)::text AS dead_lettered,
		 EXTRACT(EPOCH FROM (now() - min(created_at) FILTER (
		   WHERE published_at IS NULL AND dead_lettered_at IS NULL
		     AND available_at <= now()
		     AND (locked_at IS NULL OR locked_at < now() - ($1::int * interval '1 millisecond'))
		 )))::text AS oldest_ready_age_seconds
		 FROM rep_security_outbox`,
		[LOCK_TIMEOUT_MS],
	);
	const row = result.rows[0];
	return {
		total: Number(row.total),
		ready: Number(row.ready),
		locked: Number(row.locked),
		retryScheduled: Number(row.retry_scheduled),
		published: Number(row.published),
		deadLettered: Number(row.dead_lettered),
		oldestReadyAgeSeconds:
			row.oldest_ready_age_seconds === null
				? null
				: Math.max(0, Math.round(Number(row.oldest_ready_age_seconds))),
	};
}

export async function dispatchSecurityOutboxBatch(
	pool: Pool,
	workerId: string,
	publish: SecurityOutboxPublish,
	limit = BATCH_SIZE,
): Promise<{
	claimed: number;
	published: number;
	failed: number;
	deadLettered: number;
}> {
	const messages = await claimSecurityOutbox(pool, workerId, limit);
	let published = 0;
	let failed = 0;
	let deadLettered = 0;
	for (const message of messages) {
		try {
			await publish(message);
			await markSecurityOutboxPublished(pool, message.outboxId, workerId);
			published += 1;
		} catch (error) {
			failed += 1;
			const result = await markSecurityOutboxFailed(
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

export function signSecurityOutboxWebhook(
	body: string,
	timestamp: string,
	signingSecret: string,
): string {
	if (signingSecret.length < 32)
		throw new Error(
			"SECURITY_OUTBOX_WEBHOOK_SECRET must contain at least 32 characters",
		);
	if (!/^\d{10,13}$/.test(timestamp))
		throw new Error("Security outbox webhook timestamp is invalid");
	return `v1=${createHmac("sha256", signingSecret)
		.update(`${timestamp}.${body}`)
		.digest("hex")}`;
}

export function createSecurityOutboxWebhookPublisher(
	rawUrl: string,
	signingSecret: string,
): SecurityOutboxPublish {
	if (signingSecret.length < 32)
		throw new Error(
			"SECURITY_OUTBOX_WEBHOOK_SECRET must contain at least 32 characters",
		);
	return async (message) => {
		const target = await assertSafeWebhookTarget(rawUrl);
		const body = JSON.stringify({
			id: message.outboxId,
			tenantId: message.tenantId,
			aggregateType: message.aggregateType,
			aggregateId: message.aggregateId,
			topic: message.topic,
			createdAt: message.createdAt,
			payload: message.payload,
		});
		const timestamp = Math.floor(Date.now() / 1_000).toString();
		const signature = signSecurityOutboxWebhook(body, timestamp, signingSecret);
		const response = await fetchPinnedUrl(target, {
			kind: "webhook",
			method: "POST",
			headers: {
				"content-type": "application/json",
				"idempotency-key": message.idempotencyKey,
				"x-sentinel-outbox-id": message.outboxId,
				"x-sentinel-timestamp": timestamp,
				"x-sentinel-signature": signature,
			},
			body,
			timeoutMs: 5_000,
			maxBytes: 64 * 1024,
		});
		if (!response.ok)
			throw new Error(
				`Security outbox webhook returned HTTP ${response.status}`,
			);
	};
}

export function securityOutboxDispatcherSnapshot(): SecurityOutboxDispatcherSnapshot {
	return structuredClone(dispatcherSnapshot);
}

export function startSecurityOutboxDispatcher(
	pool: Pool,
	localPublisher?: SecurityOutboxPublish,
): (() => void) | null {
	if (!WEBHOOK_URL && !localPublisher) {
		dispatcherSnapshot = {
			...dispatcherSnapshot,
			enabled: false,
			status: "disabled",
		};
		logger.warn(
			"Security outbox dispatcher disabled: SECURITY_OUTBOX_WEBHOOK_URL is unset",
		);
		return null;
	}
	if (!localPublisher && WEBHOOK_SECRET.length < 32) {
		const message =
			"Security outbox dispatcher disabled: SECURITY_OUTBOX_WEBHOOK_SECRET must contain at least 32 characters";
		dispatcherSnapshot = {
			...dispatcherSnapshot,
			enabled: false,
			status: "degraded",
			lastError: message,
		};
		logger.error(message);
		return null;
	}

	const workerId = `security-outbox:${process.pid}:${randomUUID()}`;
	const publish =
		localPublisher ??
		createSecurityOutboxWebhookPublisher(WEBHOOK_URL, WEBHOOK_SECRET);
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
			const batch = await dispatchSecurityOutboxBatch(pool, workerId, publish);
			const stats = await getSecurityOutboxStats(pool);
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
					"security-outbox-delivery",
					`${batch.failed} failed in current batch`,
				);
			if (batch.deadLettered > 0)
				sendAlert(
					"security-outbox-dead-letter",
					`${batch.deadLettered} security events moved to dead letter`,
				);
			if (
				stats.ready >= READY_ALERT_THRESHOLD ||
				(stats.oldestReadyAgeSeconds ?? 0) >= OLDEST_READY_ALERT_SECONDS
			)
				sendAlert(
					"security-outbox-backlog",
					`Security outbox backlog ready=${stats.ready}, oldest=${stats.oldestReadyAgeSeconds ?? 0}s`,
				);
		} catch (error) {
			const message = getErrorMessage(error);
			dispatcherSnapshot = {
				...dispatcherSnapshot,
				status: "degraded",
				lastError: message,
			};
			recordAlertableError("security-outbox-worker", message);
			logger.error(
				{ err: message, workerId },
				"Security outbox dispatch failed",
			);
		} finally {
			running = false;
		}
	};

	void run();
	const timer = setInterval(() => void run(), POLL_MS);
	timer.unref();
	return () => clearInterval(timer);
}
