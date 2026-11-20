/**
 * Redis-backed cache with transparent in-memory fallback.
 *
 * When REDIS_URL is set: uses ioredis with lazy connect + 2-second timeout.
 * When REDIS_URL is absent or Redis is unreachable: falls back to a Map-based
 * in-process cache so the rest of the server works identically in dev.
 *
 * All values are JSON-serialised strings in Redis.
 */

import { createHash } from "node:crypto";
import { logger } from "./logger.js";
import { getErrorMessage } from "./utils/errors.js";

// ─── Backend interface ────────────────────────────────────────────────────────

interface CacheBackend {
	get(key: string): Promise<string | null>;
	set(key: string, value: string, ttlMs: number): Promise<void>;
	/** Set if absent. Returns true when this call created the key. */
	setNx(key: string, value: string, ttlMs: number): Promise<boolean>;
	del(keys: string[]): Promise<void>;
	keys(pattern: string): Promise<string[]>;
	/** Atomic integer increment; sets TTL on first call (subsequent calls preserve existing TTL). */
	incr(key: string, ttlMs: number): Promise<number>;
	/**
	 * Atomic float increment; sets TTL only on key creation so a fixed window
	 * expiry is preserved across subsequent calls (unlike `set` which always resets TTL).
	 */
	incrByFloat(key: string, delta: number, ttlMs: number): Promise<number>;
	/** Add a scored member to a sorted set. */
	zadd(key: string, score: number, member: string): Promise<void>;
	/** Return members whose score is between min and max (inclusive). */
	zrangebyscore(key: string, min: number, max: number): Promise<string[]>;
	/** Remove exact members from a sorted set. */
	zrem(key: string, members: string[]): Promise<void>;
	/** Set a TTL on an existing key (no-op if key absent). */
	pexpire(key: string, ttlMs: number): Promise<void>;
	name: string;
}

// ─── In-memory backend ────────────────────────────────────────────────────────

const MAX_MEMORY_CACHE_SIZE = 50_000;
const MAX_MEMORY_ZSETS_SIZE = 10_000;

class MemoryBackend implements CacheBackend {
	readonly name = "memory";
	private store = new Map<string, { value: string; expiresAt: number }>();
	private zsets = new Map<string, Map<string, number>>(); // key → member → score

	private evictExpired(): void {
		if (this.store.size <= MAX_MEMORY_CACHE_SIZE) return;
		const now = Date.now();
		for (const [k, v] of this.store) {
			if (now > v.expiresAt) this.store.delete(k);
		}
		if (this.store.size <= MAX_MEMORY_CACHE_SIZE) return;
		const excess = this.store.size - MAX_MEMORY_CACHE_SIZE;
		const iter = this.store.keys();
		for (let i = 0; i < excess; i++) {
			const { value, done } = iter.next();
			if (done) break;
			this.store.delete(value);
		}
	}

	async get(key: string): Promise<string | null> {
		const e = this.store.get(key);
		if (!e || Date.now() > e.expiresAt) {
			if (e) this.store.delete(key);
			return null;
		}
		return e.value;
	}

	async set(key: string, value: string, ttlMs: number): Promise<void> {
		this.store.set(key, { value, expiresAt: Date.now() + ttlMs });
		this.evictExpired();
	}

	async setNx(key: string, value: string, ttlMs: number): Promise<boolean> {
		const e = this.store.get(key);
		const now = Date.now();
		if (e && now <= e.expiresAt) return false;
		this.store.set(key, { value, expiresAt: now + ttlMs });
		return true;
	}

	async del(keys: string[]): Promise<void> {
		for (const k of keys) {
			this.store.delete(k);
			this.zsets.delete(k);
		}
	}

	async keys(pattern: string): Promise<string[]> {
		const prefix = pattern.replace(/\*$/, "");
		return [...this.store.keys()].filter((k) => k.startsWith(prefix));
	}

	async incr(key: string, ttlMs: number): Promise<number> {
		const e = this.store.get(key);
		const now = Date.now();
		if (!e || now > e.expiresAt) {
			this.store.set(key, { value: "1", expiresAt: now + ttlMs });
			this.evictExpired();
			return 1;
		}
		const next = parseInt(e.value, 10) + 1;
		this.store.set(key, { value: String(next), expiresAt: e.expiresAt });
		return next;
	}

	async incrByFloat(
		key: string,
		delta: number,
		ttlMs: number,
	): Promise<number> {
		const e = this.store.get(key);
		const now = Date.now();
		const isNew = !e || now > e.expiresAt;
		const prev = isNew ? 0 : parseFloat(e.value);
		const next = prev + delta;
		// Preserve existing TTL on subsequent calls — only set TTL on key creation.
		this.store.set(key, {
			value: String(next),
			expiresAt: isNew ? now + ttlMs : e?.expiresAt,
		});
		return next;
	}

	async zadd(key: string, score: number, member: string): Promise<void> {
		if (!this.zsets.has(key)) {
			if (this.zsets.size >= MAX_MEMORY_ZSETS_SIZE) {
				const first = this.zsets.keys().next().value;
				if (first !== undefined) this.zsets.delete(first);
			}
			this.zsets.set(key, new Map());
		}
		this.zsets.get(key)?.set(member, score);
	}

	async zrangebyscore(
		key: string,
		min: number,
		max: number,
	): Promise<string[]> {
		const zset = this.zsets.get(key);
		if (!zset) return [];
		const result: string[] = [];
		for (const [member, score] of zset.entries()) {
			if (score >= min && score <= max) result.push(member);
		}
		return result;
	}

	async zrem(key: string, members: string[]): Promise<void> {
		const set = this.zsets.get(key);
		if (!set) return;
		for (const member of members) set.delete(member);
		if (set.size === 0) this.zsets.delete(key);
	}

	async pexpire(key: string, ttlMs: number): Promise<void> {
		// In-memory zsets don't carry their own TTL; schedule a delete.
		// Cheap and correct for dev/test — real expiry lives in Redis.
		if (this.zsets.has(key)) {
			setTimeout(() => this.zsets.delete(key), ttlMs).unref?.();
		}
		const e = this.store.get(key);
		if (e) {
			this.store.set(key, { value: e.value, expiresAt: Date.now() + ttlMs });
		}
	}

	size(): number {
		return this.store.size;
	}
}

// ─── Redis backend ────────────────────────────────────────────────────────────

async function buildRedisBackend(url: string): Promise<CacheBackend> {
	const { Redis } = await import("ioredis");
	const client = new Redis(url, {
		lazyConnect: true,
		connectTimeout: 2_000,
		maxRetriesPerRequest: 1,
		enableReadyCheck: false,
	});

	await client.connect();

	return {
		name: "redis",
		async get(key) {
			return client.get(key);
		},
		async set(key, value, ttlMs) {
			await client.set(key, value, "PX", ttlMs);
		},
		async setNx(key, value, ttlMs) {
			const r = await client.set(key, value, "PX", ttlMs, "NX");
			return r === "OK";
		},
		async del(keys) {
			if (keys.length > 0) await client.del(...keys);
		},
		async keys(pattern) {
			const out: string[] = [];
			let cursor = "0";
			do {
				const [nextCursor, batch] = await client.scan(
					cursor,
					"MATCH",
					pattern,
					"COUNT",
					"250",
				);
				cursor = nextCursor;
				out.push(...batch);
			} while (cursor !== "0");
			return out;
		},
		async incr(key, ttlMs) {
			const count = await client.incr(key);
			if (count === 1) await client.pexpire(key, ttlMs);
			return count;
		},
		async incrByFloat(key, delta, ttlMs) {
			// Check existence before incrementing so we set TTL only on first insertion.
			const existed = await client.exists(key);
			const raw = await client.incrbyfloat(key, delta);
			if (!existed) await client.pexpire(key, ttlMs);
			return parseFloat(raw);
		},
		async zadd(key, score, member) {
			await client.zadd(key, score, member);
		},
		async zrangebyscore(key, min, max) {
			return client.zrangebyscore(key, min, max);
		},
		async zrem(key, members) {
			if (members.length > 0) await client.zrem(key, ...members);
		},
		async pexpire(key, ttlMs) {
			await client.pexpire(key, ttlMs);
		},
	};
}

// ─── Singleton init ───────────────────────────────────────────────────────────

let _backend: CacheBackend | null = null;
const _memFallback = new MemoryBackend();
export const REDIS_REQUIRED =
	process.env.DEV_MODE !== "true" && !!process.env.REDIS_URL;

function redisLenientJson(): boolean {
	return (
		process.env.DEV_MODE === "true" || process.env.REDIS_LENIENT_JSON === "true"
	);
}

async function backend(): Promise<CacheBackend> {
	if (_backend) return _backend;

	const url = process.env.REDIS_URL;
	if (!url) {
		_backend = _memFallback;
		return _backend;
	}

	try {
		_backend = await buildRedisBackend(url);
		logger.info("Redis cache connected");
	} catch (e: unknown) {
		const msg = getErrorMessage(e);
		if (REDIS_REQUIRED) {
			throw new Error(`[redis-cache] Redis unavailable in production: ${msg}`);
		}
		logger.warn({ err: msg }, "Redis unavailable, using in-memory fallback");
		_backend = _memFallback;
	}
	return _backend;
}

// ─── Public API ───────────────────────────────────────────────────────────────

export async function redisGet<T>(key: string): Promise<T | null> {
	const raw = await (await backend()).get(key);
	if (!raw) return null;
	try {
		return JSON.parse(raw) as T;
	} catch (e) {
		const msg = getErrorMessage(e);
		if (redisLenientJson()) {
			logger.warn(
				{ err: msg, key },
				"Redis JSON parse failed, treating as miss",
			);
			return null;
		}
		logger.error({ err: msg, key }, "Redis JSON parse failed");
		throw new Error(`Invalid JSON in Redis at key: ${key}`);
	}
}

export async function redisSet<T>(
	key: string,
	value: T,
	ttlMs: number,
): Promise<void> {
	await (await backend()).set(key, JSON.stringify(value), ttlMs);
}

/** Plain string value; use for idempotency keys (not JSON-wrapped). */
export async function redisSetNx(
	key: string,
	value: string,
	ttlMs: number,
): Promise<boolean> {
	return (await backend()).setNx(key, value, ttlMs);
}

export async function redisDel(key: string): Promise<void> {
	await (await backend()).del([key]);
}

export async function redisDelPrefix(prefix: string): Promise<void> {
	const b = await backend();
	const keys = await b.keys(`${prefix}*`);
	if (keys.length > 0) await b.del(keys);
}

export async function redisCacheBackendName(): Promise<string> {
	return (await backend()).name;
}

export function redisCacheSize(): number {
	return _backend === _memFallback ? _memFallback.size() : -1; // -1 = unknown (Redis)
}

/** SHA-256 fingerprint for prompt deduplication (first 16 hex chars). */
export function promptFingerprint(prompt: string): string {
	return createHash("sha256").update(prompt).digest("hex").slice(0, 16);
}

/** Atomic integer increment. Sets TTL on first call; subsequent calls preserve the existing TTL. */
export async function redisIncr(key: string, ttlMs: number): Promise<number> {
	return (await backend()).incr(key, ttlMs);
}

/**
 * Atomic float increment (INCRBYFLOAT semantics).
 * TTL is set **only on key creation** — subsequent calls preserve the window expiry.
 * Use this instead of get+set pairs for rolling accumulators where resetting the
 * TTL on every call would extend the window indefinitely.
 */
export async function redisIncrByFloat(
	key: string,
	delta: number,
	ttlMs: number,
): Promise<number> {
	return (await backend()).incrByFloat(key, delta, ttlMs);
}

/** Add a scored member to a sorted set. */
export async function redisZadd(
	key: string,
	score: number,
	member: string,
): Promise<void> {
	return (await backend()).zadd(key, score, member);
}

/** Return members whose score is in [min, max]. */
export async function redisZrangebyscore(
	key: string,
	min: number,
	max: number,
): Promise<string[]> {
	return (await backend()).zrangebyscore(key, min, max);
}

/** Remove exact members from a sorted set. */
export async function redisZrem(key: string, members: string[]): Promise<void> {
	if (members.length === 0) return;
	return (await backend()).zrem(key, members);
}

/** Set a TTL on an existing key. No-op if the key doesn't exist. */
export async function redisPexpire(key: string, ttlMs: number): Promise<void> {
	return (await backend()).pexpire(key, ttlMs);
}
