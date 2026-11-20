/**
 * Off-policy evaluation (OPE) over the credit shadow log.
 *
 * The shadow log records, per final outcome, the context, the policy-approved
 * candidate offers, the offer the behavior policy actually chose, that
 * policy's propensity (behaviorProbability), and the realized reward.  A
 * candidate policy assigns its own probabilities over the same candidates;
 * importance weighting then estimates the reward the candidate policy *would*
 * have earned without ever funding a loan under it:
 *
 *   IPS   = mean( w_i · r_i )            w_i = π(a_i|x_i) / b(a_i|x_i)
 *   SNIPS = Σ w_i · r_i / Σ w_i          (lower variance, slight bias)
 *
 * Weights are clipped at MAX_WEIGHT (matches evaluateShadowPolicy) and the
 * effective sample size flags when estimates are propensity-dominated.
 */

import type {
	ShadowCandidateOffer,
	ShadowContextSnapshot,
	ShadowObservation,
} from "./credit-shadow.js";

/**
 * A candidate policy: probabilities over the candidate offers for a context.
 * Must return one probability per candidate, each > 0, summing to ~1 —
 * full support keeps importance weights defined.
 */
export type CandidatePolicy = (
	context: ShadowContextSnapshot,
	candidates: readonly ShadowCandidateOffer[],
) => readonly number[];

const MAX_WEIGHT = 20;

export type OpeEstimate = {
	observationCount: number;
	invalidObservationCount: number;
	actualMeanReward: number | null;
	ips: number | null;
	snips: number | null;
	ipsStandardError: number | null;
	ipsConfidenceInterval95: [number, number] | null;
	effectiveSampleSize: number;
	clippedWeightShare: number;
	supportCoverage: number;
	actionSupport: Array<{
		armKey: string;
		targetMass: number;
		observedCount: number;
		supported: boolean;
	}>;
	readyForControlledTrial: boolean;
	caveats: string[];
};

function round(value: number, digits = 6): number {
	const scale = 10 ** digits;
	return Math.round(value * scale) / scale;
}

export function evaluateCandidatePolicy(
	policy: CandidatePolicy,
	observations: readonly ShadowObservation[],
): OpeEstimate {
	let weightSum = 0;
	let weightSquares = 0;
	let weightedReward = 0;
	let rewardSum = 0;
	let clipped = 0;
	let usable = 0;
	let invalid = 0;
	const weightedSamples: number[] = [];
	const targetMass = new Map<string, number>();
	const observedCounts = new Map<string, number>();

	for (const observation of observations) {
		const probabilities = policy(observation.context, observation.candidates);
		const probabilitySum = probabilities.reduce((sum, value) => sum + value, 0);
		if (
			probabilities.length !== observation.candidates.length ||
			probabilities.some(
				(probability) =>
					!Number.isFinite(probability) || probability < 0 || probability > 1,
			) ||
			!Number.isFinite(probabilitySum) ||
			Math.abs(probabilitySum - 1) > 1e-6 ||
			!Number.isFinite(observation.behaviorProbability) ||
			observation.behaviorProbability <= 0 ||
			observation.behaviorProbability > 1 ||
			!Number.isFinite(observation.reward) ||
			observation.reward < 0 ||
			observation.reward > 1
		) {
			invalid++;
			continue;
		}
		for (const [index, candidate] of observation.candidates.entries())
			targetMass.set(
				candidate.armKey,
				(targetMass.get(candidate.armKey) ?? 0) + probabilities[index],
			);
		const chosenIdx = observation.candidates.findIndex(
			(candidate) => candidate.offerId === observation.chosen.offerId,
		);
		if (chosenIdx < 0) {
			invalid++;
			continue;
		}
		const target = probabilities[chosenIdx];
		observedCounts.set(
			observation.chosen.armKey,
			(observedCounts.get(observation.chosen.armKey) ?? 0) + 1,
		);

		const rawWeight = target / observation.behaviorProbability;
		const weight = Math.min(MAX_WEIGHT, rawWeight);
		if (rawWeight > MAX_WEIGHT) clipped++;
		usable++;
		weightSum += weight;
		weightSquares += weight * weight;
		weightedReward += weight * observation.reward;
		weightedSamples.push(weight * observation.reward);
		rewardSum += observation.reward;
	}

	const effectiveSampleSize =
		weightSquares === 0 ? 0 : (weightSum * weightSum) / weightSquares;
	const ips = usable === 0 ? null : weightedReward / usable;
	const ipsVariance =
		usable <= 1 || ips === null
			? null
			: weightedSamples.reduce((sum, sample) => sum + (sample - ips) ** 2, 0) /
				(usable - 1);
	const ipsStandardError =
		ipsVariance === null ? null : Math.sqrt(ipsVariance / usable);
	const ipsConfidenceInterval95: [number, number] | null =
		ips === null || ipsStandardError === null
			? null
			: [
					round(ips - 1.96 * ipsStandardError),
					round(ips + 1.96 * ipsStandardError),
				];
	const actionSupport = [...targetMass.entries()]
		.map(([armKey, mass]) => ({
			armKey,
			targetMass: round(mass),
			observedCount: observedCounts.get(armKey) ?? 0,
			supported: (observedCounts.get(armKey) ?? 0) >= 10,
		}))
		.sort((a, b) => a.armKey.localeCompare(b.armKey));
	const totalTargetMass = actionSupport.reduce(
		(sum, action) => sum + action.targetMass,
		0,
	);
	const supportedTargetMass = actionSupport
		.filter((action) => action.supported)
		.reduce((sum, action) => sum + action.targetMass, 0);
	const supportCoverage =
		totalTargetMass === 0 ? 0 : supportedTargetMass / totalTargetMass;
	const caveats = [
		"Off-policy estimate — advisory only, cannot authorize funding",
		"Validity requires correct behavior propensities and candidate overlap",
	];
	if (usable < 200) caveats.push("Fewer than 200 terminal comparable outcomes");
	if (usable > 0 && clipped / usable > 0.05)
		caveats.push("More than 5% of importance weights were clipped");
	if (invalid > 0)
		caveats.push("Invalid observations or policy distributions were excluded");
	if (supportCoverage < 0.9)
		caveats.push(
			"Target policy lacks sufficient logged support for material actions",
		);

	return {
		observationCount: usable,
		invalidObservationCount: invalid,
		actualMeanReward: usable === 0 ? null : round(rewardSum / usable),
		ips: ips === null ? null : round(ips),
		snips: weightSum === 0 ? null : round(weightedReward / weightSum),
		ipsStandardError:
			ipsStandardError === null ? null : round(ipsStandardError),
		ipsConfidenceInterval95,
		effectiveSampleSize: round(effectiveSampleSize, 2),
		clippedWeightShare: usable === 0 ? 0 : round(clipped / usable),
		supportCoverage: round(supportCoverage),
		actionSupport,
		readyForControlledTrial:
			usable >= 200 &&
			effectiveSampleSize >= 100 &&
			invalid === 0 &&
			clipped / Math.max(1, usable) <= 0.05 &&
			supportCoverage >= 0.9 &&
			ipsConfidenceInterval95 !== null,
		caveats,
	};
}
