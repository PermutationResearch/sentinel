/**
 * actor-velocity.ts — Cross-tenant block velocity counter.
 *
 * Records every block decision keyed by actor reference (numeric agentId).
 * Exposes window queries (1h, 24h, 7d) used by the public reputation endpoint
 * to surface the network-effect line — "blocked at N tenants in the last 24h."
 *
 * Storage:
 *   - One Redis sorted set per actor: `vel:{actorId}` — score=ts(ms), member=`${tenantId}:${requestId}`.
 *   - TTL refreshed to 8 days on every write (sliding window — entries older than 7d are read-filtered).
 *
 * Read path:
 *   - getBlockVelocity → ZRANGEBYSCORE for each window, then dedupe tenants.
 *   - Capped at MAX_READ entries per window to bound query cost on hot actors.
 */

import { redisPexpire, redisZadd, redisZrangebyscore } from "./redis-cache.js";

const KEY_PREFIX = "vel:";
const TTL_MS = 8 * 24 * 60 * 60 * 1000; // 8 days — read window is 7d, extra day for safety
const MAX_READ = 5_000; // soft cap to bound ZRANGEBYSCORE result size

function keyFor(actorId: number): string {
	return `${KEY_PREFIX}${actorId}`;
}

/** Record a block decision for an actor. Cheap; non-fatal if Redis is unavailable. */
export async function recordBlock(
	actorId: number,
	tenantId: string,
	requestId: string,
	atMs: number = Date.now(),
): Promise<void> {
	if (!Number.isFinite(actorId) || actorId < 0) return;
	const key = keyFor(actorId);
	const safeTenant = tenantId.replace(/[:\s]/g, "_").slice(0, 64);
	const safeReq = requestId.replace(/[:\s]/g, "_").slice(0, 64);
	const member = `${safeTenant}:${safeReq}:${atMs}`;
	try {
		await redisZadd(key, atMs, member);
		await redisPexpire(key, TTL_MS);
	} catch {
		/* non-fatal — observability/abuse-mitigation surface, not a request path */
	}
}

export type BlockVelocity = {
	last_1h: number;
	last_24h: number;
	last_7d: number;
	distinct_tenants_24h: number;
	last_seen_at: string | null;
};

/** Zeroed velocity reading — safe default when Redis is down or actor is unknown. */
export const EMPTY_BLOCK_VELOCITY: BlockVelocity = {
	last_1h: 0,
	last_24h: 0,
	last_7d: 0,
	distinct_tenants_24h: 0,
	last_seen_at: null,
};

function parseTenant(member: string): string | null {
	// Format: tenant:request:ts — tenant is everything before first colon
	const idx = member.indexOf(":");
	return idx > 0 ? member.slice(0, idx) : null;
}

/** Read block velocity windows for an actor. Returns zeros when no data or Redis unavailable. */
export async function getBlockVelocity(
	actorId: number,
	nowMs: number = Date.now(),
): Promise<BlockVelocity> {
	if (!Number.isFinite(actorId) || actorId < 0) return EMPTY_BLOCK_VELOCITY;
	const key = keyFor(actorId);

	const oneHourAgo = nowMs - 60 * 60 * 1000;
	const oneDayAgo = nowMs - 24 * 60 * 60 * 1000;
	const sevenDaysAgo = nowMs - 7 * 24 * 60 * 60 * 1000;

	let entries: string[];
	try {
		entries = await redisZrangebyscore(key, sevenDaysAgo, nowMs);
	} catch {
		return EMPTY_BLOCK_VELOCITY;
	}
	if (entries.length === 0) return EMPTY_BLOCK_VELOCITY;

	const capped = entries.length > MAX_READ ? entries.slice(-MAX_READ) : entries;

	let last1h = 0;
	let last24h = 0;
	const tenants24h = new Set<string>();
	let lastSeenMs = 0;

	for (const m of capped) {
		// member = "${tenant}:${request}:${ts}"
		const lastColon = m.lastIndexOf(":");
		const ts =
			lastColon > 0 ? Number.parseInt(m.slice(lastColon + 1), 10) : NaN;
		if (!Number.isFinite(ts)) continue;
		if (ts >= oneHourAgo) last1h++;
		if (ts >= oneDayAgo) {
			last24h++;
			const tenant = parseTenant(m);
			if (tenant) tenants24h.add(tenant);
		}
		if (ts > lastSeenMs) lastSeenMs = ts;
	}

	return {
		last_1h: last1h,
		last_24h: last24h,
		last_7d: capped.length,
		distinct_tenants_24h: tenants24h.size,
		last_seen_at: lastSeenMs > 0 ? new Date(lastSeenMs).toISOString() : null,
	};
}
