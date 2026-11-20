/**
 * Off-policy evaluation harness (IPS/SNIPS) and the LinUCB candidate policy
 * over synthetic shadow observations.
 */

import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
	evaluateLinUcbOnShadowLog,
	featureVector,
	linUcbPolicy,
	trainLinUcb,
} from "../src/credit-linucb.js";
import { evaluateCandidatePolicy } from "../src/credit-ope.js";
import type {
	ShadowCandidateOffer,
	ShadowContextSnapshot,
	ShadowObservation,
} from "../src/credit-shadow.js";

function makeContext(
	overrides: Partial<ShadowContextSnapshot> = {},
): ShadowContextSnapshot {
	const { organizationId = "org_ope_test", ...rest } = overrides;
	return {
		snapshotId: `ctx_${Math.random().toString(16).slice(2)}`,
		proposalId: "proposal-1",
		assetId: "asset-1",
		borrowerRefHash: "hash",
		borrowerType: "agent",
		assetClass: "business_inventory",
		jurisdiction: "US-TX",
		assetState: "custodied",
		policyId: "policy-1",
		policyVersion: "v1",
		requestedPrincipalCents: 100_000,
		requestedDurationDays: 30,
		marketValueCents: 250_000,
		netLiquidationValueCents: 200_000,
		maximumPrincipalCents: 100_000,
		financialScore: 70,
		financialRiskTier: "moderate",
		creditConfidence: 0.6,
		securityDecision: "pass",
		securityScore: 80,
		unresolvedSecurityBlocks: 0,
		evidenceComplete: true,
		fairnessCohorts: [],
		capturedAt: new Date().toISOString(),
		previousSnapshotHash: null,
		snapshotHash: "hash",
		...rest,
		organizationId,
	};
}

function makeOffer(
	overrides: Partial<ShadowCandidateOffer> = {},
): ShadowCandidateOffer {
	return {
		offerId: `offer_${Math.random().toString(16).slice(2)}`,
		armKey: "p100:d30:e0",
		principalCents: 100_000,
		durationDays: 30,
		aprBps: 1_500,
		ltvBps: 5_000,
		supplementalEvidence: "standard",
		manualReview: false,
		predictedUtility: 0.5,
		selectionProbability: 0.5,
		policyAssertions: [],
		...overrides,
	};
}

test("OPE: uniform single-candidate log reduces to the behavior mean", () => {
	const offer = makeOffer();
	const observations: ShadowObservation[] = [0.2, 0.8, 0.5].map((reward) => ({
		context: makeContext(),
		candidates: [offer],
		chosen: offer,
		behaviorProbability: 1,
		reward,
		observedAt: new Date().toISOString(),
	}));
	const estimate = evaluateCandidatePolicy(() => [1], observations);
	assert.equal(estimate.observationCount, 3);
	assert.equal(estimate.actualMeanReward, 0.5);
	assert.equal(estimate.ips, 0.5);
	assert.equal(estimate.snips, 0.5);
	assert.equal(estimate.effectiveSampleSize, 3);
});

test("OPE: importance weights reprice the logged choices", () => {
	const offerA = makeOffer({ armKey: "A" });
	const offerB = makeOffer({ armKey: "B" });
	const observations: ShadowObservation[] = [
		{
			context: makeContext(),
			candidates: [offerA, offerB],
			chosen: offerA,
			behaviorProbability: 0.5,
			reward: 1,
			observedAt: new Date().toISOString(),
		},
		{
			context: makeContext(),
			candidates: [offerA, offerB],
			chosen: offerB,
			behaviorProbability: 0.5,
			reward: 0,
			observedAt: new Date().toISOString(),
		},
	];
	// Candidate policy strongly prefers A (the winning offer in the log).
	const estimate = evaluateCandidatePolicy(
		(_, candidates) => candidates.map((c) => (c.armKey === "A" ? 0.8 : 0.2)),
		observations,
	);
	// IPS = (1.6·1 + 0.4·0) / 2 = 0.8 > behavior mean 0.5.
	assert.equal(estimate.ips, 0.8);
	assert.equal(estimate.actualMeanReward, 0.5);
	assert.ok((estimate.snips ?? 0) > 0.5);
});

test("OPE: zero-probability choices are excluded from the estimate", () => {
	const offer = makeOffer();
	const observations: ShadowObservation[] = [
		{
			context: makeContext(),
			candidates: [offer],
			chosen: offer,
			behaviorProbability: 1,
			reward: 1,
			observedAt: new Date().toISOString(),
		},
	];
	const estimate = evaluateCandidatePolicy(() => [0], observations);
	assert.equal(estimate.observationCount, 0);
	assert.equal(estimate.ips, null);
	assert.equal(estimate.snips, null);
});

test("OPE: malformed probability vectors fail statistical readiness", () => {
	const offerA = makeOffer({ armKey: "A" });
	const offerB = makeOffer({ armKey: "B" });
	const observation: ShadowObservation = {
		context: makeContext(),
		candidates: [offerA, offerB],
		chosen: offerA,
		behaviorProbability: 0.5,
		reward: 0.7,
		observedAt: new Date().toISOString(),
	};
	const estimate = evaluateCandidatePolicy(() => [0.8, 0.8], [observation]);
	assert.equal(estimate.observationCount, 0);
	assert.equal(estimate.invalidObservationCount, 1);
	assert.equal(estimate.readyForControlledTrial, false);
});

test("LinUCB: learns a reward-separable offer preference", () => {
	// Short-duration offers repay (reward 1); long-duration ones default.
	const observations: ShadowObservation[] = [];
	for (let index = 0; index < 40; index++) {
		const short = index % 2 === 0;
		const offer = makeOffer({
			durationDays: short ? 30 : 60,
			aprBps: short ? 1_400 : 2_000,
		});
		observations.push({
			context: makeContext(),
			candidates: [offer],
			chosen: offer,
			behaviorProbability: 0.5,
			reward: short ? 1 : 0,
			observedAt: new Date().toISOString(),
		});
	}
	const model = trainLinUcb(observations, { alpha: 0.1 });
	const context = makeContext();
	const shortOffer = makeOffer({ durationDays: 30, aprBps: 1_400 });
	const longOffer = makeOffer({ durationDays: 60, aprBps: 2_000 });
	const probabilities = linUcbPolicy(model)(context, [shortOffer, longOffer]);
	assert.equal(probabilities.length, 2);
	assert.ok(Math.abs(probabilities[0] + probabilities[1] - 1) < 1e-9);
	assert.ok(
		probabilities[0] > probabilities[1],
		`expected short-duration preference, got ${probabilities.join(", ")}`,
	);

	// Evaluating the learned policy off-policy beats the behavior mean: the
	// policy upweights the short-duration choices that carried reward 1.
	const estimate = evaluateCandidatePolicy(
		linUcbPolicy(model),
		observations.map((observation) => ({
			...observation,
			candidates: [
				observation.chosen,
				observation.chosen.durationDays === 30
					? makeOffer({ durationDays: 60, aprBps: 2_000 })
					: makeOffer({ durationDays: 30, aprBps: 1_400 }),
			],
		})),
	);
	assert.ok((estimate.snips ?? 0) > (estimate.actualMeanReward ?? 1));
});

test("LinUCB: feature vector excludes fairness cohorts by construction", () => {
	const withCohorts = makeContext({
		fairnessCohorts: [{ dimension: "geo", cohortHash: "a".repeat(16) }],
	});
	const withoutCohorts = makeContext({
		snapshotId: withCohorts.snapshotId,
		fairnessCohorts: [],
	});
	const offer = makeOffer();
	assert.deepEqual(
		featureVector(withCohorts, offer),
		featureVector(withoutCohorts, offer),
	);
});

test("LinUCB shadow report degrades gracefully on an empty log", () => {
	const dir = mkdtempSync(join(tmpdir(), "rep-credit-ope-"));
	const shadowFile = join(dir, "credit-shadow.json");
	writeFileSync(shadowFile, JSON.stringify({}));
	process.env.CREDIT_SHADOW_FILE = shadowFile;
	try {
		const report = evaluateLinUcbOnShadowLog();
		assert.equal(report.status, "insufficient-data");
		assert.equal(report.evaluation, null);
		assert.equal(report.totalObservations, 0);
	} finally {
		rmSync(dir, { recursive: true, force: true });
		delete process.env.CREDIT_SHADOW_FILE;
	}
});
