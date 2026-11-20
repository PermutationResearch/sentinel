/**
 * Reputation store — transparent Postgres / JSON-file backend.
 *
 * When DATABASE_URL is set the store uses the rep_reputation table already
 * defined in pg-storage.ts (schema is auto-created on first connect).
 * When only REDIS_URL is set, reads are served from Redis with a write-through
 * to the JSON file so the data survives cache evictions.
 * Without either, the original atomic-JSON-file implementation is used.
 *
 * All callers use getSummaryOffchain / writeFeedbackOffchain — the routing is
 * fully transparent.
 *
 * NOTE: Redis access uses the shared redis-cache.ts singleton (redisGet /
 * redisSet / redisDel) — there is no second private Redis connection here.
 */

import {
	fileMtimeMs,
	readJsonFile,
	tryPersist,
	withFileLock,
	writeJsonFileAtomic,
} from "./file-store.js";
import { logger } from "./logger.js";
import {
	getPgPool,
	pgGetDecayedScore,
	pgGetRepSummary,
	pgWriteRepEvent,
} from "./pg-storage.js";
import { redisDel, redisGet, redisSet } from "./redis-cache.js";
import { getErrorMessage } from "./utils/errors.js";

type Summary = {
	count: number;
	total: number;
};

type ReputationDb = Record<string, Summary>;

const DB_FILE = process.env.REPUTATION_DB_FILE ?? "./data/reputation.json";

// ── JSON-file store ───────────────────────────────────────────────────────────

let db: ReputationDb = {};
let lastMtime = 0;

function refresh(force = false) {
	const mtime = fileMtimeMs(DB_FILE);
	if (!force && mtime <= lastMtime) return;
	db = readJsonFile<ReputationDb>(DB_FILE, {});
	lastMtime = mtime;
}

async function persist(): Promise<void> {
	await withFileLock(DB_FILE, () => {
		const onDisk = readJsonFile<ReputationDb>(DB_FILE, {});
		const merged = { ...onDisk, ...db };
		writeJsonFileAtomic(DB_FILE, merged);
		db = merged;
		lastMtime = fileMtimeMs(DB_FILE);
	});
}

function fileSummary(agentId: bigint) {
	refresh();
	const key = agentId.toString();
	const entry = db[key] ?? { count: 0, total: 0 };
	return [BigInt(entry.count), BigInt(entry.total), 0] as const;
}

function fileWriteFeedback(agentId: number, value: number): string {
	refresh();
	const key = String(agentId);
	const entry = db[key] ?? { count: 0, total: 0 };
	db[key] = { count: entry.count + 1, total: entry.total + value };
	tryPersist(persist, `writeFeedback:${agentId}`);
	return `offchain_${agentId}_${Date.now()}`;
}

// ── Redis write-through cache (shared singleton from redis-cache.ts) ──────────

const REP_KEY = (agentId: bigint) => `rep:${agentId}`;
const REP_TTL_MS = 300_000; // 5 minutes

async function redisCacheSummary(
	agentId: bigint,
): Promise<readonly [bigint, bigint, number] | null> {
	const raw = await redisGet<{ count: string; total: string }>(
		REP_KEY(agentId),
	);
	if (!raw) return null;
	return [BigInt(raw.count), BigInt(raw.total), 0] as const;
}

async function redisCacheWrite(
	agentId: bigint,
	count: bigint,
	total: bigint,
): Promise<void> {
	await redisSet(
		REP_KEY(agentId),
		{ count: count.toString(), total: total.toString() },
		REP_TTL_MS,
	);
}

async function redisCacheInvalidate(agentId: bigint | number): Promise<void> {
	await redisDel(REP_KEY(BigInt(agentId)));
}

// ── Public API ─────────────────────────────────────────────────────────────────

refresh(true);

export async function getSummaryOffchain(
	agentId: bigint,
	decayLambda?: number,
) {
	// 1. Try Postgres — prefer events-based decayed score, fall back to legacy count/total
	const pool = await getPgPool();
	if (!pool && process.env.SENTINEL_PRIVATE_MODE === "true")
		throw new Error("Private reputation database unavailable");
	if (pool) {
		try {
			const { score, eventCount } = await pgGetDecayedScore(
				pool,
				agentId,
				Date.now(),
				decayLambda,
			);
			if (eventCount > 0) {
				return [BigInt(eventCount), BigInt(Math.round(score)), 0] as const;
			}
			return await pgGetRepSummary(pool, agentId);
		} catch (e) {
			if (process.env.SENTINEL_PRIVATE_MODE === "true") throw e;
			logger.warn(
				{ err: getErrorMessage(e) },
				"Postgres read error, falling back to file",
			);
		}
	}

	// 2. Try Redis cache
	const cached = await redisCacheSummary(agentId);
	if (cached) return cached;

	// 3. JSON file
	const result = fileSummary(agentId);

	// Populate Redis cache for next read
	await redisCacheWrite(agentId, result[0], result[1]);

	return result;
}

export async function writeFeedbackOffchain(
	agentId: number,
	value: number,
	source = "feedback",
	clientId?: string,
	metadata?: Record<string, unknown>,
): Promise<string> {
	// 1. Try Postgres — write to events table (decayed score) + invalidate cache
	const pool = await getPgPool();
	if (!pool && process.env.SENTINEL_PRIVATE_MODE === "true")
		throw new Error("Private reputation database unavailable");
	if (pool) {
		try {
			await pgWriteRepEvent(pool, agentId, value, source, clientId, metadata);
			await redisCacheInvalidate(agentId).catch(() => {});
			return `pg_event_${agentId}_${Date.now()}`;
		} catch (e) {
			if (process.env.SENTINEL_PRIVATE_MODE === "true") throw e;
			logger.warn(
				{ err: getErrorMessage(e) },
				"Postgres write error, falling back to file",
			);
		}
	}

	// 2. JSON file + Redis cache invalidation
	const txId = fileWriteFeedback(agentId, value);
	await redisCacheInvalidate(agentId).catch(() => {});

	return txId;
}
