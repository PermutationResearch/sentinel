/**
 * Generic runtime cache adapter (async).
 *
 * Used for prompt-fingerprint dedup and other short-lived caches.
 * Backed by the same Redis/memory backend as cache.ts.
 */

import { redisDelPrefix, redisGet, redisSet } from "./redis-cache.js";

export async function runtimeCacheGet<T>(key: string): Promise<T | null> {
	return redisGet<T>(key);
}

export async function runtimeCacheSet<T>(
	key: string,
	value: T,
	ttlMs: number,
): Promise<void> {
	return redisSet(key, value, ttlMs);
}

export async function runtimeCacheDeletePrefix(prefix: string): Promise<void> {
	return redisDelPrefix(prefix);
}
