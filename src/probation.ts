/**
 * Agent probation tier — rehabilitation path.
 *
 * Reference: arXiv:2509.05764 (DRF, ICONIP 2025) — systems without a
 * rehabilitation path permanently block falsely-penalised agents.
 *
 * When an agent is reputation-blocked we enter them into probation rather than
 * silently dropping every request.  Probation allows 1-in-10 requests through
 * under full monitoring (no cache, mandatory fresh scan).  Five consecutive
 * clean passes graduate the agent out of probation with a small score bonus
 * (+10) that begins their recovery arc.  Any bad event during probation resets
 * the clean-pass counter.
 *
 * State stored in Redis (7-day TTL):
 *   prob:{agentId} → { startedAt, cleanPasses, totalSeen }
 */

import { randomInt } from "node:crypto";
import { redisDel, redisGet, redisSet } from "./redis-cache.js";

export const PROBATION_ALLOW_RATE = 0.1; // 10 % of requests allowed through
export const PROBATION_PASS_THRESHOLD = 5; // clean passes needed to graduate
export const PROBATION_GRAD_BONUS = 10; // score points awarded on graduation

const PROB_TTL_MS = 7 * 24 * 60 * 60 * 1000; // 7 days max

export interface ProbationState {
	startedAt: number;
	cleanPasses: number;
	totalSeen: number;
}

function probKey(agentId: number): string {
	return `prob:${agentId}`;
}

/** Begin probation for an agent that has just been blocked.  No-op if already in probation. */
export async function enterProbation(agentId: number): Promise<void> {
	const existing = await redisGet<ProbationState>(probKey(agentId));
	if (existing) return;
	await redisSet(
		probKey(agentId),
		{
			startedAt: Date.now(),
			cleanPasses: 0,
			totalSeen: 0,
		} satisfies ProbationState,
		PROB_TTL_MS,
	);
}

/**
 * Check whether this agent is currently in probation and whether this specific
 * request should be allowed through.
 *
 * Increments `totalSeen` as a side-effect so call exactly once per request.
 *
 * Returns:
 *   { inProbation: false }                — not in probation, apply normal gate
 *   { inProbation: true, allow: false }   — blocked by probation throttle
 *   { inProbation: true, allow: true }    — let through with extra monitoring
 */
export async function checkProbation(agentId: number): Promise<{
	inProbation: boolean;
	allow: boolean;
	state: ProbationState | null;
}> {
	const state = await redisGet<ProbationState>(probKey(agentId));
	if (!state) return { inProbation: false, allow: false, state: null };

	const updated: ProbationState = { ...state, totalSeen: state.totalSeen + 1 };
	await redisSet(probKey(agentId), updated, PROB_TTL_MS);

	// Use CSPRNG so adversaries can't predict which requests pass through probation
	// by observing the deterministic V8 PRNG seed.
	const allow =
		randomInt(0, 1_000_000) < Math.round(PROBATION_ALLOW_RATE * 1_000_000);
	return { inProbation: true, allow, state: updated };
}

/**
 * Record the outcome of a probation request.
 *
 * `clean` = no injection detected and no burst rate signal.
 *
 * Returns `{ graduated: true, bonus: PROBATION_GRAD_BONUS }` when the agent
 * has accumulated enough clean passes; the caller should write a +bonus feedback
 * event and remove the probation entry.
 */
export async function recordProbationOutcome(
	agentId: number,
	clean: boolean,
): Promise<{ graduated: boolean; bonus: number }> {
	const state = await redisGet<ProbationState>(probKey(agentId));
	if (!state) return { graduated: false, bonus: 0 };

	if (!clean) {
		// Bad event — reset clean-pass counter
		await redisSet(probKey(agentId), { ...state, cleanPasses: 0 }, PROB_TTL_MS);
		return { graduated: false, bonus: 0 };
	}

	const newPasses = state.cleanPasses + 1;

	if (newPasses >= PROBATION_PASS_THRESHOLD) {
		// Graduate — remove probation entry
		await redisDel(probKey(agentId));
		return { graduated: true, bonus: PROBATION_GRAD_BONUS };
	}

	await redisSet(
		probKey(agentId),
		{ ...state, cleanPasses: newPasses },
		PROB_TTL_MS,
	);
	return { graduated: false, bonus: 0 };
}
