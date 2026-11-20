/**
 * Reputation-backed credit: behavioral reputation as intangible collateral in
 * makeCreditDecision, plus the /credit/decisions wiring.
 */

import assert from "node:assert/strict";
import test from "node:test";

import {
	buildCreditProfile,
	type CreditEvent,
	DEFAULT_REPUTATION_WEIGHT,
	defaultPolicyForTier,
	makeCreditDecision,
	reputationCollateralCents,
} from "../src/credit-engine.js";
import {
	createAppHarness,
	registerUser,
} from "./helpers/credit-app-harness.js";

function makeEvent(overrides: Partial<CreditEvent>): CreditEvent {
	return {
		version: "agent-credit-event-v1",
		eventId: `ce_${Math.random().toString(16).slice(2)}`,
		idempotencyKey: `key-${Math.random().toString(16).slice(2)}`,
		payloadHash: "hash",
		agentId: 1,
		reporterRef: "reporter:test",
		type: "repayment-on-time",
		amountCents: 100_000,
		currency: "USD",
		occurredAt: new Date().toISOString(),
		verification: {
			status: "verified",
			source: "lender",
			validatorRef: "validator:test",
			verifiedAt: new Date().toISOString(),
		},
		createdAt: new Date().toISOString(),
		...overrides,
	};
}

const CLEAN_UNRATED = buildCreditProfile(1, []);

test("reputationCollateralCents: no signal, zero weight, or thin feedback yields nothing", () => {
	assert.equal(reputationCollateralCents(undefined, CLEAN_UNRATED, 0.25), 0);
	assert.equal(
		reputationCollateralCents(
			{ combinedScore: 80, feedbackCount: 30 },
			CLEAN_UNRATED,
			0,
		),
		0,
	);
	assert.equal(
		reputationCollateralCents(
			{ combinedScore: 80, feedbackCount: 2 },
			CLEAN_UNRATED,
			0.25,
		),
		0,
	);
	assert.equal(
		reputationCollateralCents(
			{ combinedScore: -40, feedbackCount: 30 },
			CLEAN_UNRATED,
			0.25,
		),
		0,
	);
});

test("reputationCollateralCents: scales with score, weight, and sample size", () => {
	const full = reputationCollateralCents(
		{ combinedScore: 100, feedbackCount: 25 },
		CLEAN_UNRATED,
		1,
	);
	assert.equal(full, 100_000); // hard cap: base × weight at perfect score

	const conservative = reputationCollateralCents(
		{ combinedScore: 56, feedbackCount: 30 },
		CLEAN_UNRATED,
		DEFAULT_REPUTATION_WEIGHT,
	);
	assert.equal(conservative, Math.floor(100_000 * 0.25 * 0.56));

	const thin = reputationCollateralCents(
		{ combinedScore: 56, feedbackCount: 5 },
		CLEAN_UNRATED,
		DEFAULT_REPUTATION_WEIGHT,
	);
	assert.ok(thin < conservative);
});

test("reputationCollateralCents: withheld after a recent verified default", () => {
	const defaulted = buildCreditProfile(7, [
		makeEvent({ agentId: 7, type: "default", facilityId: "f-1" }),
	]);
	assert.ok(defaulted.metrics.recentDefault);
	assert.equal(
		reputationCollateralCents(
			{ combinedScore: 90, feedbackCount: 50 },
			defaulted,
			0.5,
		),
		0,
	);
});

test("makeCreditDecision: reputation extends the advisory limit for an unrated agent", () => {
	const request = { requestedPrincipalCents: 10_000, durationDays: 7 };

	const without = makeCreditDecision(CLEAN_UNRATED, request);
	assert.equal(without.recommendedTerms.maxPrincipalCents, 0);
	assert.equal(without.reputationBacked.applied, false);
	assert.equal(without.reputationBacked.combinedScore, null);

	const withRep = makeCreditDecision(CLEAN_UNRATED, request, new Date(), {
		reputation: { combinedScore: 56, feedbackCount: 30 },
	});
	assert.equal(withRep.reputationBacked.applied, true);
	assert.equal(withRep.reputationBacked.weight, DEFAULT_REPUTATION_WEIGHT);
	assert.equal(
		withRep.recommendedTerms.maxPrincipalCents,
		Math.floor(100_000 * 0.25 * 0.56),
	);
	assert.ok(withRep.reasonCodes.includes("CREDIT_REPUTATION_BACKED"));
	// Advisory posture unchanged: unrated still needs manual review.
	assert.equal(withRep.decision, "review");
	assert.ok(withRep.reasonCodes.includes("CREDIT_MANUAL_REVIEW_REQUIRED"));
	assert.equal(withRep.advisoryOnly, true);
});

test("makeCreditDecision: tier-policy override and learning metadata flow through", () => {
	const base = defaultPolicyForTier("unrated");
	const variant = { ...base, pricingMultiplier: 3.5 };
	const decision = makeCreditDecision(
		CLEAN_UNRATED,
		{ requestedPrincipalCents: 10_000, durationDays: 7 },
		new Date(),
		{
			tierPolicy: variant,
			learning: {
				algorithm: "ucb1-trimmed",
				reputationWeightArmIdx: 2,
				policyArmIdx: 1,
			},
		},
	);
	assert.equal(decision.recommendedTerms.pricingMultiplier, 3.5);
	assert.equal(decision.learning?.policyArmIdx, 1);
	assert.equal(decision.learning?.reputationWeightArmIdx, 2);
});

test("POST /credit/decisions applies the behavioral reputation signal end to end", async () => {
	const harness = await createAppHarness("rep-credit-rep-");
	// Imported after the harness so config.ts evaluates with the harness env
	// (a static import would freeze DEV_MODE=false at file load).
	const { devChain } = await import("../src/helpers/evm-utils.js");
	try {
		const user = await registerUser(harness.app, "rep-backed@test.local");

		// Seed a strong behavioral reputation on the dev mock chain:
		// direct = 80 → combinedScore = 80 × 0.7 = 56.
		devChain.set(user.agentId, { count: 30, total: 80 });

		const decisionRes = await harness.app.request(
			"http://localhost:8000/credit/decisions",
			{
				method: "POST",
				headers: {
					"x-api-key": user.apiKey,
					"Content-Type": "application/json",
				},
				body: JSON.stringify({
					requestedPrincipalCents: 10_000,
					durationDays: 7,
				}),
			},
		);
		assert.equal(decisionRes.status, 200);
		const decision = await decisionRes.json();
		assert.equal(decision.reputationBacked.applied, true);
		assert.equal(decision.reputationBacked.combinedScore, 56);
		assert.equal(decision.reputationBacked.weight, 0.25);
		assert.equal(
			decision.recommendedTerms.maxPrincipalCents,
			Math.floor(100_000 * 0.25 * 0.56),
		);
		assert.ok(decision.reasonCodes.includes("CREDIT_REPUTATION_BACKED"));
		assert.equal(decision.advisoryOnly, true);
		assert.equal(decision.optimizationMode, "rules_with_shadow_only");
		assert.equal(decision.learning, undefined);
	} finally {
		devChain.clear();
		harness.cleanup();
	}
});
