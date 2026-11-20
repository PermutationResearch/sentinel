import { logger } from "./logger.js";
import { getErrorMessage } from "./utils/errors.js";

/**
 * Registration rate limiter.
 *
 * Prevents key-rotation abuse by capping how many new accounts can be created
 * from the same IP address within a rolling window.
 *
 * Defaults: 5 registrations per hour per IP (override via REGISTER_MAX_PER_HOUR).
 * Uses an in-memory store; switches to Redis when REDIS_URL is set so the limit
 * is enforced across multiple API instances.
 */

const MAX_PER_HOUR = Number(process.env.REGISTER_MAX_PER_HOUR ?? 5);
const WINDOW_MS = 60 * 60 * 1_000; // 1 hour
const REDIS_REQUIRED =
	process.env.DEV_MODE !== "true" && !!process.env.REDIS_URL;

interface Bucket {
	count: number;
	resetAt: number;
}

// ── In-memory store ───────────────────────────────────────────────────────────

const memStore = new Map<string, Bucket>();

function memCheck(ip: string): { allowed: boolean; retryAfterSecs: number } {
	const now = Date.now();
	let bucket = memStore.get(ip);

	if (!bucket || now >= bucket.resetAt) {
		bucket = { count: 0, resetAt: now + WINDOW_MS };
		memStore.set(ip, bucket);
	}

	if (bucket.count >= MAX_PER_HOUR) {
		return {
			allowed: false,
			retryAfterSecs: Math.ceil((bucket.resetAt - now) / 1_000),
		};
	}

	bucket.count += 1;
	return { allowed: true, retryAfterSecs: 0 };
}

// ── Redis store ───────────────────────────────────────────────────────────────

let _redis: import("ioredis").Redis | null = null;
let _redisChecked = false;

async function getRedis(): Promise<import("ioredis").Redis | null> {
	if (_redisChecked) return _redis;
	_redisChecked = true;
	const url = process.env.REDIS_URL;
	if (!url) return null;
	try {
		const { Redis } = await import("ioredis");
		_redis = new Redis(url);
	} catch (e: unknown) {
		if (REDIS_REQUIRED) {
			throw new Error(
				`[rate-limiter] Redis init failed in production: ${getErrorMessage(e)}`,
			);
		}
		_redis = null;
	}
	return _redis;
}

async function redisCheck(
	ip: string,
): Promise<{ allowed: boolean; retryAfterSecs: number }> {
	let redis: import("ioredis").Redis | null = null;
	try {
		redis = await getRedis();
	} catch (e: unknown) {
		if (REDIS_REQUIRED) {
			logger.error(
				{ err: getErrorMessage(e) },
				"Rate limiter Redis init failed in production",
			);
			return { allowed: false, retryAfterSecs: 60 };
		}
		redis = null;
	}
	if (!redis) return memCheck(ip);

	const key = `ratelimit:register:${ip}`;
	const window = Math.floor(WINDOW_MS / 1_000);
	try {
		// Atomic INCR + conditional EXPIRE via Lua script to prevent
		// orphaned keys if the process crashes between INCR and EXPIRE.
		const luaScript = `
			local count = redis.call('INCR', KEYS[1])
			if count == 1 then
				redis.call('EXPIRE', KEYS[1], ARGV[1])
			end
			local ttl = redis.call('TTL', KEYS[1])
			return {count, ttl}
		`;
		const [count, ttl] = (await redis.eval(luaScript, 1, key, window)) as [
			number,
			number,
		];

		if (count > MAX_PER_HOUR) {
			return { allowed: false, retryAfterSecs: ttl > 0 ? ttl : window };
		}

		return { allowed: true, retryAfterSecs: 0 };
	} catch (e: unknown) {
		if (REDIS_REQUIRED) {
			logger.error(
				{ err: getErrorMessage(e) },
				"Rate limiter Redis check failed in production",
			);
			// Fail closed: never bypass registration rate limiting when Redis is required.
			return { allowed: false, retryAfterSecs: 60 };
		}
		return memCheck(ip);
	}
}

// ── Public API ────────────────────────────────────────────────────────────────

export interface RateLimitResult {
	allowed: boolean;
	retryAfterSecs: number;
}

export async function checkRegistrationLimit(
	ip: string,
): Promise<RateLimitResult> {
	if (process.env.DEV_MODE === "true")
		return { allowed: true, retryAfterSecs: 0 };
	return redisCheck(ip);
}
