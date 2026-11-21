/**
 * In-process async job queue with:
 *   - Three priority lanes (high / normal / low)
 *   - Per-job retry with exponential back-off (max 3 attempts by default)
 *   - Dead-letter queue (DLQ) for permanently failed jobs
 *   - Configurable concurrency via JOB_QUEUE_CONCURRENCY
 */

import { logger } from "./logger.js";

export type JobPriority = "high" | "normal" | "low";

type Job = {
	id: string;
	name: string;
	priority: JobPriority;
	run: () => Promise<void>;
	attempts: number;
	maxRetries: number;
	createdAt: number;
};

type DlqEntry = {
	id: string;
	name: string;
	priority: JobPriority;
	attempts: number;
	lastError: string;
	failedAt: number;
};

// ─── State ────────────────────────────────────────────────────────────────────

const queues: Record<JobPriority, Job[]> = { high: [], normal: [], low: [] };
const dlq: DlqEntry[] = [];

let running = 0;
let completed = 0;
let failed = 0;
let dropped = 0;
let draining = false;

const MAX_CONCURRENCY = Math.max(
	1,
	Number(process.env.JOB_QUEUE_CONCURRENCY ?? 4),
);
const MAX_DLQ_SIZE = Math.max(50, Number(process.env.JOB_QUEUE_MAX_DLQ ?? 500));
const MAX_QUEUE_SIZE = Math.max(
	100,
	Number(process.env.JOB_QUEUE_MAX_PENDING ?? 10_000),
);

let _idSeq = 0;
function nextId() {
	return `job_${Date.now()}_${++_idSeq}`;
}

// ─── Retry delay ──────────────────────────────────────────────────────────────

function retryDelayMs(attempt: number): number {
	// 200ms, 800ms, 3200ms … capped at 30s
	return Math.min(200 * 4 ** (attempt - 1), 30_000);
}

// ─── Drain loop ───────────────────────────────────────────────────────────────

function nextJob(): Job | undefined {
	for (const lane of ["high", "normal", "low"] as JobPriority[]) {
		if (queues[lane].length > 0) return queues[lane].shift();
	}
	return undefined;
}

function totalQueued(): number {
	return queues.high.length + queues.normal.length + queues.low.length;
}

function drain() {
	if (draining) return;
	draining = true;

	queueMicrotask(async () => {
		try {
			while (running < MAX_CONCURRENCY && totalQueued() > 0) {
				const job = nextJob();
				if (!job) break;
				running++;

				executeJob(job).finally(() => {
					running--;
					draining = false;
					drain();
				});
			}
		} finally {
			draining = false;
		}
	});
}

async function executeJob(job: Job): Promise<void> {
	try {
		await job.run();
		completed++;
	} catch (err: unknown) {
		job.attempts++;
		const willRetry = job.attempts <= job.maxRetries;
		const errorMessage = err instanceof Error ? err.message : String(err);

		if (willRetry) {
			const delay = retryDelayMs(job.attempts);
			logger.warn(
				{
					err: errorMessage,
					job: job.name,
					attempt: job.attempts,
					maxAttempts: job.maxRetries + 1,
					retryMs: delay,
				},
				"Job failed, retrying",
			);
			setTimeout(() => {
				queues[job.priority].push(job);
				draining = false;
				drain();
			}, delay);
		} else {
			failed++;
			logger.error(
				{ err: errorMessage, job: job.name, attempts: job.attempts },
				"Job permanently failed",
			);
			dlq.push({
				id: job.id,
				name: job.name,
				priority: job.priority,
				attempts: job.attempts,
				lastError: errorMessage,
				failedAt: Date.now(),
			});
			// Keep DLQ bounded
			while (dlq.length > MAX_DLQ_SIZE) dlq.shift();
		}
	}
}

// ─── Public API ───────────────────────────────────────────────────────────────

export function enqueueJob(
	name: string,
	run: () => Promise<void>,
	options?: { priority?: JobPriority; maxRetries?: number },
): void {
	if (totalQueued() >= MAX_QUEUE_SIZE) {
		dropped++;
		logger.error(
			{ job: name, maxQueueSize: MAX_QUEUE_SIZE, queued: totalQueued() },
			"Job queue full, dropping job",
		);
		return;
	}
	const job: Job = {
		id: nextId(),
		name,
		priority: options?.priority ?? "normal",
		maxRetries: options?.maxRetries ?? 3,
		run,
		attempts: 0,
		createdAt: Date.now(),
	};
	queues[job.priority].push(job);
	drain();
}

export type QueueStats = {
	backend: "in-process";
	queued: { high: number; normal: number; low: number; total: number };
	running: number;
	completed: number;
	failed: number;
	dropped: number;
	maxQueueSize: number;
	dlq: { size: number; recent: DlqEntry[] };
};

export function queueStats(): QueueStats {
	return {
		backend: "in-process",
		queued: {
			high: queues.high.length,
			normal: queues.normal.length,
			low: queues.low.length,
			total: totalQueued(),
		},
		running,
		completed,
		failed,
		dropped,
		maxQueueSize: MAX_QUEUE_SIZE,
		dlq: {
			size: dlq.length,
			recent: dlq.slice(-10),
		},
	};
}

export type PublicQueueStats = Omit<QueueStats, "dlq"> & {
	dlq: { size: number };
};

/**
 * Queue counts that are safe to publish without authentication. Dead-letter
 * entries carry job names and error text, which can hold identifiers or
 * credentials, so only their count is included; admins read them from
 * `queueStats()`.
 */
export function publicQueueStats(): PublicQueueStats {
	const { dlq: deadLetters, ...counts } = queueStats();
	return { ...counts, dlq: { size: deadLetters.size } };
}

/** Drain and wait until the queue is empty (useful in tests). */
export async function drainQueue(timeoutMs = 5_000): Promise<void> {
	const deadline = Date.now() + timeoutMs;
	while ((totalQueued() > 0 || running > 0) && Date.now() < deadline) {
		await new Promise((r) => setTimeout(r, 10));
	}
}
