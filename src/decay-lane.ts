/**
 * Two-speed decay lane management.
 *
 * Closes the whitewashing window proven by Jøsang (2009): with a fixed 7-day
 * half-life an attacker can calculate exactly when their −50 penalty drops below
 * the block threshold (~4 days) and reactivate.
 *
 * When an injection or burst signal fires we switch the agent to a fast lane
 * (6-hour half-life).  That collapses the same −50→−20 recovery window from
 * ~4 days to ~5 hours.  After 48 consecutive hours with no new bad events the
 * agent automatically reverts to the slow lane.
 *
 * Pessimistic blend
 * ─────────────────
 * While in the fast lane the caller should compute BOTH the fast-lambda score
 * and the slow-lambda score and use Math.min() — so the score can only recover
 * as slowly as whichever lambda permits.  This prevents the adversary from
 * gaming the revert window by staying just below the trigger threshold.
 */

import { redisCacheBackendName, redisGet, redisSet } from "./redis-cache.js";

/** 7-day half-life  λ = ln2 / (7 × 24 × 3600 × 1000 ms) */
export const SLOW_DECAY_LAMBDA = 1.14622e-9;

/** 6-hour half-life  λ = ln2 / (6 × 3600 × 1000 ms) */
export const FAST_DECAY_LAMBDA = 3.21502e-8;

interface LaneState {
	/** Epoch ms of the most recent injection or burst signal. */
	lastBadEventAt: number;
}

/** TTL long enough to survive the 48-hour clean window plus a buffer. */
const LANE_KEY_TTL_MS = 72 * 60 * 60 * 1000; // 72 h
const CLEAN_WINDOW_MS = 48 * 60 * 60 * 1000; // 48 h of no bad events → exit fast lane

function laneKey(agentId: number): string {
	return `decay-lane:${agentId}`;
}

/**
 * Enter (or refresh) the fast lane for this agent.
 * Call on every confirmed injection or burst-60s signal.
 */
export async function enterFastLane(agentId: number): Promise<void> {
	const state: LaneState = { lastBadEventAt: Date.now() };
	await redisSet(laneKey(agentId), state, LANE_KEY_TTL_MS);
}

/**
 * Return the decay lambda to use when computing this agent's score.
 *
 * Also auto-reverts to the slow lane when 48 h have elapsed since the last bad
 * event (the Redis key simply goes stale; no active deletion needed).
 */
export async function getDecayLambda(agentId: number): Promise<{
	lambda: number;
	inFastLane: boolean;
}> {
	const state = await redisGet<LaneState>(laneKey(agentId));

	// Pessimistic fallback: when Redis is unavailable (memory backend) we cannot
	// distinguish "agent not in fast lane" from "Redis state lost after restart".
	// Return FAST_DECAY_LAMBDA so a previously flagged agent cannot whitewash
	// scores during a Redis outage.
	if (!state) {
		const backend = await redisCacheBackendName();
		if (backend === "memory") {
			// Redis was configured but fell back — treat as potentially in fast lane.
			// This only triggers when REDIS_URL is set but unreachable; pure dev runs
			// (no REDIS_URL) will never have stale fast-lane state to worry about.
			if (process.env.REDIS_URL) {
				return { lambda: FAST_DECAY_LAMBDA, inFastLane: true };
			}
		}
		return { lambda: SLOW_DECAY_LAMBDA, inFastLane: false };
	}

	const elapsed = Date.now() - state.lastBadEventAt;
	if (elapsed >= CLEAN_WINDOW_MS) {
		return { lambda: SLOW_DECAY_LAMBDA, inFastLane: false };
	}

	return { lambda: FAST_DECAY_LAMBDA, inFastLane: true };
}
