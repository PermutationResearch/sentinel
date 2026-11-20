/**
 * UCB1 multi-armed bandit for surcharge multiplier optimisation.
 *
 * Models per-tenant surcharge tuning as a bandit problem:
 *   - Each reputation tier has K candidate multiplier "arms".
 *   - Reward = 1 when the surcharge deterred an agent (request rate fell
 *     in the next observation window), 0 when they absorbed the cost.
 *   - UCB1 balances exploitation (use the multiplier that has deterred most)
 *     with exploration (try under-sampled arms to avoid local optima).
 *
 * After ~50–100 observations per tier the bandit converges; until then it
 * starts from the same defaults as DEFAULT_POLICY so existing behaviour is
 * unchanged.
 *
 * Trimmed-mean reward estimate (arXiv:1910.05625 / UAI 2020)
 * ───────────────────────────────────────────────────────────
 * Adversaries can contaminate UCB reward observations to train the bandit
 * toward low surcharges.  Switching from sample mean to a 10 %-trimmed mean
 * (drop highest and lowest decile of recorded rewards) makes this poisoning
 * attack require 5× more manipulated observations to achieve the same bias.
 *
 * Each arm stores up to 20 recent reward observations in `rewardHistory`.
 * Trimming is applied once the history reaches 10 entries; below that the
 * standard mean is used (not enough data to trim reliably).
 */

export type TierKey =
	| "trusted"
	| "questionable"
	| "risky"
	| "flagged"
	| "trapFlagged";

/** Candidate multipliers per tier (includes DEFAULT_POLICY values). */
export const TIER_ARMS = {
	trusted: [1.0],
	questionable: [1.0, 1.25, 1.5],
	risky: [1.25, 1.5, 1.75, 2.0],
	flagged: [1.5, 2.0, 2.5, 3.0],
	trapFlagged: [2.0, 2.5, 3.0, 4.0, 5.0],
} as const satisfies Record<TierKey, readonly number[]>;

/**
 * Default arm index per tier.  Matches DEFAULT_POLICY.surchargeMultipliers,
 * so an untrained bandit produces identical multipliers to the static policy.
 */
export const TIER_DEFAULT_ARM = {
	trusted: 0, // 1.0
	questionable: 1, // 1.25
	risky: 1, // 1.5
	flagged: 1, // 2.0
	trapFlagged: 1, // 2.5
} as const satisfies Record<TierKey, number>;

const HISTORY_CAP = 20; // keep last N reward observations per arm
const TRIM_MIN_N = 10; // minimum observations before trimming is applied

export interface BanditArm {
	multiplier: number;
	count: number; // times selected
	reward: number; // cumulative ∈ [0, count]
	rewardHistory: number[]; // last HISTORY_CAP individual rewards
}

export interface BanditState {
	clientId: string;
	/**
	 * Surcharge bandits use a TierKey here; domain bandits (credit-bandit.ts)
	 * use an arbitrary domain string (e.g. "credit-repw:moderate").  The value
	 * doubles as the `tier` column in rep_bandit_state.
	 */
	tier: string;
	arms: BanditArm[];
	totalPulls: number;
	updatedAt: number;
	/** Arm returned before any observations. Defaults to TIER_DEFAULT_ARM. */
	defaultArm?: number;
}

export function initialState(clientId: string, tier: TierKey): BanditState {
	return {
		clientId,
		tier,
		arms: TIER_ARMS[tier].map((m) => ({
			multiplier: m,
			count: 0,
			reward: 0,
			rewardHistory: [],
		})),
		totalPulls: 0,
		updatedAt: Date.now(),
	};
}

/**
 * Bandit state over an arbitrary arm value set, for domains other than
 * surcharge tiers.  `defaultArm` is served until the first observation so an
 * untrained bandit reproduces the static policy exactly.
 */
export function customState(
	clientId: string,
	domain: string,
	values: readonly number[],
	defaultArm = 0,
): BanditState {
	return {
		clientId,
		tier: domain,
		arms: values.map((m) => ({
			multiplier: m,
			count: 0,
			reward: 0,
			rewardHistory: [],
		})),
		totalPulls: 0,
		updatedAt: Date.now(),
		defaultArm: Math.max(0, Math.min(values.length - 1, defaultArm)),
	};
}

// ── Trimmed mean ──────────────────────────────────────────────────────────────

export function trimmedMean(history: number[]): number {
	if (history.length === 0) return 0;
	if (history.length < TRIM_MIN_N) {
		return history.reduce((s, v) => s + v, 0) / history.length;
	}
	const sorted = [...history].sort((a, b) => a - b);
	const trim = Math.floor(history.length * 0.1); // drop bottom and top 10 %
	const inner = sorted.slice(trim, sorted.length - trim);
	return inner.reduce((s, v) => s + v, 0) / inner.length;
}

// ─────────────────────────────────────────────────────────────────────────────

/**
 * UCB1 arm selection using trimmed-mean reward estimates.
 *
 * Before any observations (totalPulls === 0) returns TIER_DEFAULT_ARM so the
 * first request uses the same multiplier as the static policy.  Once all arms
 * have been tried at least once, pure UCB1 takes over.
 */
export function selectArm(state: BanditState): number {
	if (state.totalPulls === 0)
		return state.defaultArm ?? TIER_DEFAULT_ARM[state.tier as TierKey] ?? 0;

	const N = state.totalPulls;
	let best = 0;
	let bestScore = -Infinity;

	for (let i = 0; i < state.arms.length; i++) {
		const { count, reward, rewardHistory } = state.arms[i];
		const mean =
			rewardHistory.length > 0
				? trimmedMean(rewardHistory)
				: count > 0
					? reward / count
					: 0;
		const score =
			count === 0 ? Infinity : mean + Math.sqrt((2 * Math.log(N)) / count);
		if (score > bestScore) {
			bestScore = score;
			best = i;
		}
	}
	return best;
}

/** Record an outcome.  reward ∈ [0, 1] (1 = deterred, 0 = absorbed). */
export function recordOutcome(
	state: BanditState,
	armIdx: number,
	reward: number,
): BanditState {
	const r = Math.max(0, Math.min(1, reward));
	return {
		...state,
		arms: state.arms.map((a, i) => {
			if (i !== armIdx) return a;
			const newHistory = [...a.rewardHistory, r].slice(-HISTORY_CAP);
			return {
				...a,
				count: a.count + 1,
				reward: a.reward + r,
				rewardHistory: newHistory,
			};
		}),
		totalPulls: state.totalPulls + 1,
		updatedAt: Date.now(),
	};
}

/**
 * Compute the variance of trimmed-mean rewards across active arms.
 *
 * "Active" = arm has been pulled at least once.  Returns 0 when fewer
 * than 2 arms are active (nothing to oscillate between).
 *
 * Used by the bandit-store to detect when the UCB1 is oscillating rather
 * than converging so it can emit a bandit_status event to HSM-II.
 */
export function computeArmVariance(state: BanditState): number {
	const means = state.arms
		.filter((a) => a.count > 0)
		.map((a) =>
			a.rewardHistory.length > 0
				? trimmedMean(a.rewardHistory)
				: a.reward / a.count,
		);

	if (means.length < 2) return 0;

	const avg = means.reduce((s, v) => s + v, 0) / means.length;
	const variance = means.reduce((s, v) => s + (v - avg) ** 2, 0) / means.length;
	return variance;
}

/** Map proxy tier label → TierKey. */
export function tierKeyFromLabel(tier: string): TierKey {
	switch (tier) {
		case "questionable":
			return "questionable";
		case "risky":
			return "risky";
		case "flagged":
			return "flagged";
		case "trap-flagged":
			return "trapFlagged";
		default:
			return "trusted";
	}
}
