/**
 * TTL cache for reputation scores.
 *
 * Backend is selected at runtime:
 *   REDIS_URL set   → Redis via ioredis (shared across instances)
 *   REDIS_URL unset → in-process Map (zero deps, dev-friendly)
 *
 * All public functions are async so callers transparently work with either
 * backend without code changes.
 */

import {
	redisCacheSize,
	redisDelPrefix,
	redisGet,
	redisSet,
} from "./redis-cache.js";

export interface CachedScore {
	directScore: number;
	networkScore: number;
	combinedScore: number;
	feedbackCount: number;
	confidence: number;
	evidenceStatus: "cold_start" | "thin_file" | "developing" | "established";
	modelVersion: "security-reputation-evidence-v2";
	method: "governed_evidence_weighted";
	reasonCodes: string[];
	contributions: { direct: number; network: number };
	range: { minimum: -100; maximum: 100; clamped: boolean };
	dimensions: Record<string, number>;
	cachedAt: number; // epoch ms
}

const TTL_MS = 5 * 60 * 1_000; // 5 minutes
const STALE_MS = 4 * 60 * 1_000; // serve stale after 4 min, refresh in background

let hits = 0;
let misses = 0;
let invalidations = 0;

function cacheKey(agentId: number, tag1: string, tag2: string): string {
	return `rep:${agentId}:${tag1}:${tag2}`;
}

export interface CacheGetResult {
	score: CachedScore;
	stale: boolean; // true → still valid but background refresh should fire
}

export async function cacheGet(
	agentId: number,
	tag1: string,
	tag2: string,
): Promise<CacheGetResult | null> {
	const result = await redisGet<CachedScore>(cacheKey(agentId, tag1, tag2));
	if (!result) {
		misses++;
		return null;
	}
	hits++;
	const stale = Date.now() - result.cachedAt > STALE_MS;
	return { score: result, stale };
}

export async function cacheSet(
	agentId: number,
	tag1: string,
	tag2: string,
	score: CachedScore,
): Promise<void> {
	await redisSet(cacheKey(agentId, tag1, tag2), score, TTL_MS);
}

/** Invalidate all tag variants for an agent (called after a feedback write). */
export async function cacheInvalidate(agentId: number): Promise<void> {
	await redisDelPrefix(`rep:${agentId}:`);
	invalidations++;
}

export function cacheStats() {
	const total = hits + misses;
	const hitPct = total > 0 ? ((hits / total) * 100).toFixed(1) : "0.0";
	return {
		hits,
		misses,
		invalidations,
		hitRate: `${hitPct}%`,
		cachedKeys: redisCacheSize(), // -1 when backed by Redis (size unknown cheaply)
		ttlSeconds: TTL_MS / 1_000,
	};
}
