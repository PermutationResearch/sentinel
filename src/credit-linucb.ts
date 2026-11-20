/**
 * LinUCB candidate policy over the credit shadow log.
 *
 * Shared-θ LinUCB: one ridge-regression model over joint (context, offer)
 * feature vectors rather than per-arm models, because the candidate offer set
 * varies per context.  Trained offline from logged shadow observations:
 *
 *   A = λI + Σ x xᵀ      b = Σ r x      θ = A⁻¹ b
 *   ucb(x) = θᵀx + α √(xᵀ A⁻¹ x)
 *
 * The policy converts UCB scores to selection probabilities with the same
 * softmax temperature the shadow behavior policy uses, so propensities stay
 * strictly positive (full support for importance weighting).
 *
 * Evaluation is chronological: train on the earliest fraction of the log,
 * estimate value on the held-out remainder via IPS/SNIPS (credit-ope.ts).
 * Everything here is advisory — the promotion path to a live model goes
 * through the existing shadow model registry and its three-authority gate.
 */

import {
	type CandidatePolicy,
	evaluateCandidatePolicy,
	type OpeEstimate,
} from "./credit-ope.js";
import {
	getShadowObservations,
	type ShadowCandidateOffer,
	type ShadowContextSnapshot,
	type ShadowObservation,
} from "./credit-shadow.js";

export const LINUCB_FEATURE_SCHEMA_VERSION = "credit-linucb-features-v1";

const RISK_ORDINAL: Record<ShadowContextSnapshot["financialRiskTier"], number> =
	{
		low: 0,
		moderate: 0.25,
		elevated: 0.5,
		high: 0.75,
		unrated: 1,
	};

const SECURITY_ORDINAL: Record<
	ShadowContextSnapshot["securityDecision"],
	number
> = {
	pass: 1,
	not_applicable: 0.75,
	review: 0.5,
	block: 0,
};

function clamp(value: number, min: number, max: number): number {
	return Math.max(min, Math.min(max, value));
}

/**
 * Joint (context, offer) feature vector.  Fairness cohorts are deliberately
 * excluded, matching the shadow model's decision-feature contract.
 */
export function featureVector(
	context: ShadowContextSnapshot,
	offer: ShadowCandidateOffer,
): number[] {
	return [
		1,
		context.financialScore === null ? 0.5 : context.financialScore / 100,
		context.financialScore === null ? 0 : 1,
		context.creditConfidence,
		RISK_ORDINAL[context.financialRiskTier],
		SECURITY_ORDINAL[context.securityDecision],
		context.evidenceComplete ? 1 : 0,
		clamp(
			offer.principalCents / Math.max(1, context.maximumPrincipalCents),
			0,
			2,
		),
		clamp(offer.durationDays / 60, 0, 2),
		offer.aprBps / 10_000,
		clamp(offer.ltvBps / 10_000, 0, 2),
		offer.supplementalEvidence === "enhanced" ? 1 : 0,
		offer.manualReview ? 1 : 0,
	];
}

const DIMENSION = 13;

export type LinUcbModel = {
	featureSchemaVersion: typeof LINUCB_FEATURE_SCHEMA_VERSION;
	alpha: number;
	lambda: number;
	trainedOn: number;
	theta: readonly number[];
	aInverse: ReadonlyArray<readonly number[]>;
};

function identity(scale: number): number[][] {
	return Array.from({ length: DIMENSION }, (_, row) =>
		Array.from({ length: DIMENSION }, (_, col) => (row === col ? scale : 0)),
	);
}

/** Gauss-Jordan inversion with partial pivoting; DIMENSION is small (13). */
function invert(matrix: ReadonlyArray<readonly number[]>): number[][] {
	const n = matrix.length;
	const work = matrix.map((row, index) => [
		...row,
		...identity(1)[index].slice(0, n),
	]);
	for (let col = 0; col < n; col++) {
		let pivot = col;
		for (let row = col + 1; row < n; row++) {
			if (Math.abs(work[row][col]) > Math.abs(work[pivot][col])) pivot = row;
		}
		[work[col], work[pivot]] = [work[pivot], work[col]];
		const head = work[col][col];
		if (Math.abs(head) < 1e-12)
			throw new Error("LinUCB design matrix is singular");
		for (let k = col; k < 2 * n; k++) work[col][k] /= head;
		for (let row = 0; row < n; row++) {
			if (row === col) continue;
			const factor = work[row][col];
			if (factor === 0) continue;
			for (let k = col; k < 2 * n; k++) work[row][k] -= factor * work[col][k];
		}
	}
	return work.map((row) => row.slice(n));
}

function matVec(
	matrix: ReadonlyArray<readonly number[]>,
	vector: readonly number[],
): number[] {
	return matrix.map((row) =>
		row.reduce((sum, value, index) => sum + value * vector[index], 0),
	);
}

function dot(a: readonly number[], b: readonly number[]): number {
	return a.reduce((sum, value, index) => sum + value * b[index], 0);
}

export function trainLinUcb(
	observations: readonly ShadowObservation[],
	options?: { alpha?: number; lambda?: number },
): LinUcbModel {
	const alpha = options?.alpha ?? 0.5;
	const lambda = options?.lambda ?? 1;
	const a = identity(lambda);
	const b = new Array(DIMENSION).fill(0) as number[];

	for (const observation of observations) {
		const x = featureVector(observation.context, observation.chosen);
		for (let row = 0; row < DIMENSION; row++) {
			b[row] += observation.reward * x[row];
			for (let col = 0; col < DIMENSION; col++) a[row][col] += x[row] * x[col];
		}
	}

	const aInverse = invert(a);
	return {
		featureSchemaVersion: LINUCB_FEATURE_SCHEMA_VERSION,
		alpha,
		lambda,
		trainedOn: observations.length,
		theta: matVec(aInverse, b),
		aInverse,
	};
}

export function linUcbScore(model: LinUcbModel, x: readonly number[]): number {
	const exploration = Math.sqrt(Math.max(0, dot(x, matVec(model.aInverse, x))));
	return dot(model.theta, x) + model.alpha * exploration;
}

/** Softmax over UCB scores; same temperature as the shadow behavior policy. */
export function linUcbPolicy(
	model: LinUcbModel,
	temperature = 0.12,
): CandidatePolicy {
	return (context, candidates) => {
		const scores = candidates.map((offer) =>
			linUcbScore(model, featureVector(context, offer)),
		);
		const maxScore = Math.max(...scores);
		const weights = scores.map((score) =>
			Math.exp((score - maxScore) / temperature),
		);
		const total = weights.reduce((sum, weight) => sum + weight, 0);
		return weights.map((weight) => weight / total);
	};
}

export type LinUcbShadowReport = {
	featureSchemaVersion: typeof LINUCB_FEATURE_SCHEMA_VERSION;
	totalObservations: number;
	trainObservations: number;
	evaluationObservations: number;
	evaluation: OpeEstimate | null;
	status: "insufficient-data" | "evaluated";
	caveats: string[];
};

const MIN_OBSERVATIONS = 10;

/**
 * Chronological train/holdout evaluation of a LinUCB policy against the
 * behavior policy's logged outcomes.  Training and evaluating on disjoint
 * time slices avoids scoring the model on its own training data.
 */
export function evaluateLinUcbOnShadowLog(options?: {
	trainFraction?: number;
	alpha?: number;
	lambda?: number;
	organizationId?: string;
}): LinUcbShadowReport {
	const trainFraction = clamp(options?.trainFraction ?? 0.7, 0.1, 0.9);
	const observations = getShadowObservations(options?.organizationId);
	if (observations.length < MIN_OBSERVATIONS) {
		return {
			featureSchemaVersion: LINUCB_FEATURE_SCHEMA_VERSION,
			totalObservations: observations.length,
			trainObservations: 0,
			evaluationObservations: 0,
			evaluation: null,
			status: "insufficient-data",
			caveats: [
				`LinUCB evaluation requires at least ${MIN_OBSERVATIONS} terminal outcomes`,
				"Keep accumulating shadow outcomes; the segmented UCB baseline remains active",
			],
		};
	}
	const splitIndex = Math.max(
		1,
		Math.min(
			observations.length - 1,
			Math.floor(observations.length * trainFraction),
		),
	);
	const trainSlice = observations.slice(0, splitIndex);
	const evalSlice = observations.slice(splitIndex);
	const model = trainLinUcb(trainSlice, options);
	const evaluation = evaluateCandidatePolicy(linUcbPolicy(model), evalSlice);
	return {
		featureSchemaVersion: LINUCB_FEATURE_SCHEMA_VERSION,
		totalObservations: observations.length,
		trainObservations: trainSlice.length,
		evaluationObservations: evalSlice.length,
		evaluation,
		status: "evaluated",
		caveats: [
			"Chronological split: trained on earliest outcomes, evaluated on the rest",
			"Promotion to live shadow model requires the three-authority registry gate",
			...evaluation.caveats,
		],
	};
}
