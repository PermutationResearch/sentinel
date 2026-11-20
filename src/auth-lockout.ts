/**
 * Progressive lockout for unauthenticated auth endpoints (verify token, Privy, bad registrations).
 * Redis-backed when REDIS_URL is set; otherwise in-memory backend (per-process).
 *
 * Env is read lazily so tests and CI can tune thresholds without module load order issues.
 */

import type { Context } from "hono";
import { logger } from "./logger.js";
import {
	bumpAuthBlockedByLockout,
	bumpAuthFailureRecorded,
	bumpAuthLockoutCreated,
} from "./observability.js";
import { redisDel, redisGet, redisIncr, redisSet } from "./redis-cache.js";
import type { HonoEnv } from "./types.js";

function lockoutEnabled(): boolean {
	return (process.env.AUTH_LOCKOUT_ENABLED ?? "true") !== "false";
}

function windowMs(): number {
	return Number(process.env.AUTH_FAILURE_WINDOW_MS ?? 900_000);
}

function maxFailures(): number {
	return Math.max(3, Number(process.env.AUTH_FAILURE_MAX ?? 20));
}

function lockoutMs(): number {
	return Number(process.env.AUTH_LOCKOUT_MS ?? 1_800_000);
}

/** Cap for escalating lockout (default 24h). */
function lockoutMaxMs(): number {
	return Number(process.env.AUTH_LOCKOUT_MAX_MS ?? 86_400_000);
}

const failKey = (ip: string) => `sentinel:authfail:${ip}`;
const lockKey = (ip: string) => `sentinel:authlock:${ip}`;
const streakKey = (ip: string) => `sentinel:authlockstreak:${ip}`;
const STREAK_TTL_MS = 7 * 86_400_000;

export function authLockoutConfig() {
	return {
		enabled: lockoutEnabled(),
		windowMs: windowMs(),
		maxFailures: maxFailures(),
		lockoutMs: lockoutMs(),
		lockoutMaxMs: lockoutMaxMs(),
	};
}

/** Upper bound for Retry-After hints (escalating lockouts may run up to lockoutMaxMs). */
export function authLockoutRetryAfterSecs(): number {
	return Math.ceil(lockoutMaxMs() / 1000);
}

async function isLocked(ip: string): Promise<boolean> {
	const v = await redisGet<boolean>(lockKey(ip));
	return v === true;
}

export async function authLockoutRejectIfLocked(
	c: Context<HonoEnv>,
	getIp: () => string,
): Promise<Response | null> {
	if (!lockoutEnabled()) return null;
	const ip = getIp();
	if (ip === "unknown") return null;
	if (!(await isLocked(ip))) return null;
	bumpAuthBlockedByLockout();
	return c.json(
		{
			error:
				"Too many failed authentication attempts from this address — try again later",
			retryAfterSecs: authLockoutRetryAfterSecs(),
		},
		429,
	);
}

export async function authLockoutRecordFailure(ip: string): Promise<void> {
	if (!lockoutEnabled() || ip === "unknown") return;
	if (await isLocked(ip)) return;
	const n = await redisIncr(failKey(ip), windowMs());
	bumpAuthFailureRecorded();
	const cap = maxFailures();
	if (n >= cap) {
		const streak = await redisIncr(streakKey(ip), STREAK_TTL_MS);
		const mult = Math.min(2 ** Math.max(0, streak - 1), 64);
		const lockTtl = Math.min(Math.floor(lockoutMs() * mult), lockoutMaxMs());
		await redisSet(lockKey(ip), true, lockTtl);
		await redisDel(failKey(ip));
		bumpAuthLockoutCreated();
		logger.warn(
			{
				eventType: "sentinel.security.auth_lockout",
				ip: ip.replace(/\.\d+$/, ".x"),
				failures: n,
				lockoutMs: lockTtl,
				lockoutStreak: streak,
			},
			"Auth lockout created",
		);
	}
}

export async function authLockoutClear(ip: string): Promise<void> {
	if (ip === "unknown") return;
	await redisDel(failKey(ip));
	await redisDel(lockKey(ip));
	await redisDel(streakKey(ip));
}
