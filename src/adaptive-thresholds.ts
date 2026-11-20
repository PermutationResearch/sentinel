/**
 * adaptive-thresholds.ts — Retrain consumer for the velocity store.
 *
 * Reads cross-tenant block velocity (from actor-velocity.ts) and tightens
 * inspection thresholds + amplifies score penalties on a per-actor basis.
 *
 * Two outputs, both pure functions:
 *   - adaptBlockThreshold(base, factor)  → lower confidence required to block repeat offenders
 *   - adaptScorePenalty(base, factor)    → bigger reputation hit per offense as evidence accumulates
 *
 * Count side of the velocity factor uses the **Wilson score interval upper bound**
 * (95%, z=1.96) on a binomial proxy: successes = blocks in 7d, trials = blocks +
 * pseudo-failures. That inflates the factor for sparse-but-real evidence compared to
 * a raw hit rate, then caps at the same reference as ~12 blocks in 7d.
 *
 * Why this is the moat made concrete: a solo customer's classifier never sees an
 * actor's history at other customers. Here, every block at any tenant tightens the
 * net for that actor at every other tenant — within seconds, no human in the loop.
 */

import { type BlockVelocity, getBlockVelocity } from "./actor-velocity.js";

/** Wilson interval z for ~95% two-sided coverage (upper endpoint used only). */
const WILSON_Z = 1.96;
/** Unobserved "non-block" pseudo-trials so sparse k does not underestimate risk. */
const WILSON_PRIOR_FAILURES = 6;
/** Normalize so that ~12 blocks in 7d maps to count_factor ≈ 1 (matches prior COUNT_SCALE). */
const COUNT_UB_REFERENCE_K = 12;

const TENANT_WEIGHT = 0.5; // cross-tenant evidence weighted half of count
const TENANT_FLOOR = 1; // tenants above this contribute to the factor
const TENANT_DELTA_PER_TENANT = 0.25; // each extra tenant adds 25% before clamp
const THRESHOLD_TIGHTEN_MAX = 0.4; // up to 40% lower confidence needed to block
const PENALTY_AMPLIFY_MAX = 1.0; // up to 2× score penalty

/**
 * Wilson score **upper** bound for a binomial proportion (pure math).
 *
 * @param successes — k (floored, clamped to [0, trials])
 * @param trials — n (must be positive; otherwise returns 0)
 * @param z — normal quantile; default 1.96 ≈ 95% two-sided
 */
export function wilsonScoreUpperBound(
	successes: number,
	trials: number,
	z: number = WILSON_Z,
): number {
	if (!Number.isFinite(trials) || trials <= 0) return 0;
	const k = Math.min(
		Math.max(0, Math.floor(Number.isFinite(successes) ? successes : 0)),
		Math.floor(trials),
	);
	const p = k / trials;
	const z2 = z * z;
	const denom = 1 + z2 / trials;
	const center = (p + z2 / (2 * trials)) / denom;
	const halfWidth =
		(z * Math.sqrt((p * (1 - p) + z2 / (4 * trials * trials)) / trials)) /
		denom;
	return Math.min(1, Math.max(0, center + halfWidth));
}

const UB_REF = Math.max(
	1e-9,
	wilsonScoreUpperBound(
		COUNT_UB_REFERENCE_K,
		COUNT_UB_REFERENCE_K + WILSON_PRIOR_FAILURES,
		WILSON_Z,
	),
);

/**
 * Combine block count + cross-tenant breadth into a single factor in [0, 1].
 *
 *   count_factor   = min(1, WilsonUB(last_7d, last_7d + 6) / WilsonUB(12, 18))
 *   tenant_factor  = min(1, (distinct_tenants_24h - 1) * 0.25)
 *   factor         = min(1, count_factor + 0.5 * tenant_factor)
 *
 * Examples (tenant_factor=0):
 *   0 blocks                          → 0.00 (no adjustment)
 *   1 block                           → ~0.55
 *   4 blocks                          → ~0.80
 *   12 blocks                         → 1.00 (count arm saturated)
 */
export function computeVelocityFactor(velocity: BlockVelocity): number {
	if (!velocity || velocity.last_7d === 0) return 0;
	const k = velocity.last_7d;
	const n = k + WILSON_PRIOR_FAILURES;
	const countFactor = Math.min(
		1,
		wilsonScoreUpperBound(k, n, WILSON_Z) / UB_REF,
	);
	const tenantOver = Math.max(0, velocity.distinct_tenants_24h - TENANT_FLOOR);
	const tenantFactor = Math.min(1, tenantOver * TENANT_DELTA_PER_TENANT);
	return Math.min(1, countFactor + TENANT_WEIGHT * tenantFactor);
}

/**
 * Tighten the inspection block threshold. Lower threshold ⇒ blocks at lower
 * confidence, i.e. the classifier becomes more aggressive for known-bad actors.
 *
 *   base 0.80, factor 0   → 0.80   (no change)
 *   base 0.80, factor 0.5 → 0.64
 *   base 0.80, factor 1.0 → 0.48   (40% tighter)
 *
 * Returns the same base when factor is 0 — zero performance cost on cold actors.
 */
export function adaptBlockThreshold(base: number, factor: number): number {
	if (factor <= 0) return base;
	const clamped = Math.max(0, Math.min(1, factor));
	return base * (1 - THRESHOLD_TIGHTEN_MAX * clamped);
}

/**
 * Amplify the reputation score penalty. basePenalty is negative; we return a
 * value that is at least as negative (i.e. worse) when the factor is high.
 *
 *   base -50, factor 0   → -50
 *   base -50, factor 0.5 → -75
 *   base -50, factor 1.0 → -100   (2× penalty)
 */
export function adaptScorePenalty(basePenalty: number, factor: number): number {
	if (factor <= 0) return basePenalty;
	const clamped = Math.max(0, Math.min(1, factor));
	const amplifier = 1 + PENALTY_AMPLIFY_MAX * clamped;
	return Math.round(basePenalty * amplifier);
}

/**
 * Convenience: derive both adapted values + the factor from a velocity reading.
 * Returns base values unchanged when there's no signal — keeps callers branch-free.
 */
export function deriveAdaptive(
	velocity: BlockVelocity,
	baseThreshold: number,
	basePenalty: number,
): {
	factor: number;
	threshold: number;
	penalty: number;
} {
	const factor = computeVelocityFactor(velocity);
	return {
		factor,
		threshold: adaptBlockThreshold(baseThreshold, factor),
		penalty: adaptScorePenalty(basePenalty, factor),
	};
}

/** Snake_case fields for trust receipts and decision `details` (cross-surface audit). */
export type InjectionAdaptiveReceiptFields = {
	base_min_confidence_to_block: number;
	effective_min_confidence_to_block: number;
	velocity_factor: number;
	auto_flag_penalty: number;
	blocks_last_7d: number;
	distinct_tenants_24h: number;
};

export function injectionAdaptiveReceiptFields(
	velocity: BlockVelocity,
	derived: { factor: number; threshold: number; penalty: number },
	baseMinConfidenceToBlock: number,
): InjectionAdaptiveReceiptFields {
	return {
		base_min_confidence_to_block: baseMinConfidenceToBlock,
		effective_min_confidence_to_block: derived.threshold,
		velocity_factor: derived.factor,
		auto_flag_penalty: derived.penalty,
		blocks_last_7d: velocity.last_7d,
		distinct_tenants_24h: velocity.distinct_tenants_24h,
	};
}

/**
 * Fresh Redis velocity read + receipt slice — for early proxy block paths that run
 * before the main parallel injection gate (IOC, intent, fingerprint, behavioral).
 */
export async function injectionAdaptiveReceiptForActor(
	actorId: number,
	baseMinConfidenceToBlock: number,
	baseAutoFlagPenalty: number,
): Promise<InjectionAdaptiveReceiptFields> {
	const velocity = await getBlockVelocity(actorId);
	const derived = deriveAdaptive(
		velocity,
		baseMinConfidenceToBlock,
		baseAutoFlagPenalty,
	);
	return injectionAdaptiveReceiptFields(
		velocity,
		derived,
		baseMinConfidenceToBlock,
	);
}
