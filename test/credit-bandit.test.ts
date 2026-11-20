/**
 * Credit-domain bandits: reputation-weight and tier-policy arms, delayed
 * reward attribution keyed by facilityId, and the /credit/learning surface.
 */

import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import {
	backfillNetworkBanditFromHistory,
	computeOutcomeReward,
	getCreditBanditSnapshot,
	listCreditArmAttributions,
	NETWORK_SCOPE,
	observeVerifiedCreditEvent,
	REPUTATION_WEIGHT_ARMS,
	REPUTATION_WEIGHT_DEFAULT_ARM,
	recordCreditArmAttribution,
	selectCreditArms,
	tierPolicyArms,
} from "../src/credit-bandit.js";
import {
	type CreditEvent,
	DEFAULT_REPUTATION_WEIGHT,
	defaultPolicyForTier,
	type FinancialRiskTier,
	recordCreditEvent,
} from "../src/credit-engine.js";
import {
	createAppHarness,
	registerUser,
} from "./helpers/credit-app-harness.js";

function verifiedEvent(overrides: Partial<CreditEvent>): CreditEvent {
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

test("credit bandit: default arm reproduces the static reputation weight", () => {
	assert.equal(
		REPUTATION_WEIGHT_ARMS[REPUTATION_WEIGHT_DEFAULT_ARM],
		DEFAULT_REPUTATION_WEIGHT,
	);
});

test("credit bandit: policy arm 0 equals the static tier policy", () => {
	const tiers: FinancialRiskTier[] = [
		"unrated",
		"low",
		"moderate",
		"elevated",
		"high",
	];
	for (const tier of tiers) {
		const arms = tierPolicyArms(tier);
		assert.equal(arms.length, 3);
		assert.deepEqual(arms[0], defaultPolicyForTier(tier));
		// Variants never touch the compliance-flavored duration cap.
		for (const arm of arms) {
			assert.equal(arm.maxDurationDays, arms[0].maxDurationDays);
		}
	}
});

test("credit bandit: untrained selection returns static defaults", async () => {
	const selection = await selectCreditArms("tenant-untrained", "moderate");
	assert.equal(selection.reputationWeight, DEFAULT_REPUTATION_WEIGHT);
	assert.equal(selection.reputationWeightArmIdx, REPUTATION_WEIGHT_DEFAULT_ARM);
	assert.equal(selection.policyArmIdx, 0);
	assert.deepEqual(selection.tierPolicy, defaultPolicyForTier("moderate"));
});

test("credit bandit: verified repayment rewards the attributed arms (profit-weighted)", async () => {
	const dir = mkdtempSync(join(tmpdir(), "rep-credit-bandit-"));
	process.env.CREDIT_BANDIT_ATTRIBUTIONS_FILE = join(dir, "attributions.json");
	try {
		const clientId = "tenant-attribution";
		const selection = await selectCreditArms(clientId, "unrated");
		await recordCreditArmAttribution({
			clientId,
			agentId: 42,
			facilityId: "facility-42",
			riskTier: "unrated",
			reputationWeightArmIdx: selection.reputationWeightArmIdx,
			policyArmIdx: selection.policyArmIdx,
			requestedPrincipalCents: 100_000,
			pricingMultiplier: 2.25,
		});
		assert.equal(listCreditArmAttributions(42).length, 1);

		// Lifecycle events carry no reward (facility-opened only binds).
		assert.equal(
			await observeVerifiedCreditEvent(
				verifiedEvent({
					agentId: 42,
					type: "facility-opened",
					facilityId: "facility-42",
				}),
			),
			false,
		);
		// Unknown agent: no attribution, no reward.
		assert.equal(
			await observeVerifiedCreditEvent(
				verifiedEvent({ agentId: 999, facilityId: "facility-42" }),
			),
			false,
		);
		// Pending events never reach the bandit.
		assert.equal(
			await observeVerifiedCreditEvent(
				verifiedEvent({
					agentId: 42,
					facilityId: "facility-42",
					verification: { status: "pending", source: "lender" },
				}),
			),
			false,
		);

		// Full on-time repayment: margin gain over exposure.
		// reward = 0.5 + (100000 × 0.08 × 2.25) / 100000 / 2 = 0.59
		assert.equal(
			await observeVerifiedCreditEvent(
				verifiedEvent({ agentId: 42, facilityId: "facility-42" }),
			),
			true,
		);
		const expectedOnTime = 0.5 + (0.08 * 2.25) / 2;
		const snapshot = await getCreditBanditSnapshot(clientId);
		const weightState = snapshot.reputationWeight.find(
			(state) => state.tier === "credit-repw:unrated",
		);
		const policyState = snapshot.policy.find(
			(state) => state.tier === "credit-policy:unrated",
		);
		assert.equal(weightState?.totalPulls, 1);
		assert.ok(
			Math.abs(
				(weightState?.arms[selection.reputationWeightArmIdx].reward ?? 0) -
					expectedOnTime,
			) < 1e-9,
		);
		assert.equal(policyState?.totalPulls, 1);
		assert.ok(
			Math.abs(
				(policyState?.arms[selection.policyArmIdx].reward ?? 0) -
					expectedOnTime,
			) < 1e-9,
		);

		// A full default wipes the exposure: reward 0.
		assert.equal(
			await observeVerifiedCreditEvent(
				verifiedEvent({
					agentId: 42,
					type: "default",
					facilityId: "facility-42",
				}),
			),
			true,
		);
		const after = await getCreditBanditSnapshot(clientId);
		const weightAfter = after.reputationWeight.find(
			(state) => state.tier === "credit-repw:unrated",
		);
		assert.equal(weightAfter?.totalPulls, 2);
		assert.equal(weightAfter?.arms[selection.reputationWeightArmIdx].count, 2);
		assert.ok(
			Math.abs(
				(weightAfter?.arms[selection.reputationWeightArmIdx].reward ?? 0) -
					expectedOnTime,
			) < 1e-9,
		);

		// Every observation also lands on the pooled network scope.
		const network = await getCreditBanditSnapshot(NETWORK_SCOPE);
		const networkWeight = network.reputationWeight.find(
			(state) => state.tier === "credit-repw:unrated",
		);
		assert.ok(
			(networkWeight?.arms[selection.reputationWeightArmIdx].count ?? 0) >= 2,
		);
	} finally {
		rmSync(dir, { recursive: true, force: true });
		delete process.env.CREDIT_BANDIT_ATTRIBUTIONS_FILE;
	}
});

test("credit bandit: partial losses scale the reward with exposure", () => {
	// $500 default on $10,000 exposure barely moves the arm…
	const partial = computeOutcomeReward("default", 50_000, 1_000_000, 1);
	assert.ok(Math.abs((partial ?? 0) - 0.475) < 1e-9);
	// …a full default zeroes it.
	assert.equal(computeOutcomeReward("default", 1_000_000, 1_000_000, 1), 0);
	// Late repayment earns half the margin.
	const late = computeOutcomeReward("repayment-late", 100_000, 100_000, 1);
	assert.ok(Math.abs((late ?? 0) - (0.5 + (0.08 * 0.5) / 2)) < 1e-9);
	// Non-outcome types carry no signal.
	assert.equal(computeOutcomeReward("facility-opened", 1, 1, 1), null);
});

test("credit bandit: events never credit another facility's attribution", async () => {
	const dir = mkdtempSync(join(tmpdir(), "rep-credit-bandit-xfac-"));
	process.env.CREDIT_BANDIT_ATTRIBUTIONS_FILE = join(dir, "attributions.json");
	try {
		const selection = await selectCreditArms("tenant-xfac", "unrated");
		await recordCreditArmAttribution({
			clientId: "tenant-xfac",
			agentId: 43,
			facilityId: "facility-A",
			riskTier: "unrated",
			reputationWeightArmIdx: selection.reputationWeightArmIdx,
			policyArmIdx: selection.policyArmIdx,
			requestedPrincipalCents: 100_000,
			pricingMultiplier: 2.25,
		});
		// Same agent, different facility: no fallback across facilities.
		assert.equal(
			await observeVerifiedCreditEvent(
				verifiedEvent({ agentId: 43, facilityId: "facility-B" }),
			),
			false,
		);
	} finally {
		rmSync(dir, { recursive: true, force: true });
		delete process.env.CREDIT_BANDIT_ATTRIBUTIONS_FILE;
	}
});

test("credit bandit: facility-opened binds an unbound attribution", async () => {
	const dir = mkdtempSync(join(tmpdir(), "rep-credit-bandit-bind-"));
	process.env.CREDIT_BANDIT_ATTRIBUTIONS_FILE = join(dir, "attributions.json");
	try {
		const selection = await selectCreditArms("tenant-bind", "unrated");
		await recordCreditArmAttribution({
			clientId: "tenant-bind",
			agentId: 44,
			facilityId: null,
			riskTier: "unrated",
			reputationWeightArmIdx: selection.reputationWeightArmIdx,
			policyArmIdx: selection.policyArmIdx,
			requestedPrincipalCents: 100_000,
			pricingMultiplier: 2.25,
		});
		// The verified facility-opened event binds, without rewarding.
		assert.equal(
			await observeVerifiedCreditEvent(
				verifiedEvent({
					agentId: 44,
					type: "facility-opened",
					facilityId: "facility-C",
				}),
			),
			false,
		);
		const [bound] = listCreditArmAttributions(44);
		assert.equal(bound.facilityId, "facility-C");
		// Later repayment on the bound facility now matches exactly.
		assert.equal(
			await observeVerifiedCreditEvent(
				verifiedEvent({ agentId: 44, facilityId: "facility-C" }),
			),
			true,
		);
	} finally {
		rmSync(dir, { recursive: true, force: true });
		delete process.env.CREDIT_BANDIT_ATTRIBUTIONS_FILE;
	}
});

test("credit bandit: backfill seeds the network baseline idempotently", async () => {
	const dir = mkdtempSync(join(tmpdir(), "rep-credit-bandit-backfill-"));
	process.env.CREDIT_BANDIT_ATTRIBUTIONS_FILE = join(dir, "attributions.json");
	process.env.CREDIT_EVENTS_FILE = join(dir, "credit-events.json");
	try {
		// Historical verified outcomes for an agent with no attributions.
		await recordCreditEvent({
			idempotencyKey: "hist-1",
			agentId: 77,
			reporterRef: "reporter:hist",
			type: "repayment-on-time",
			amountCents: 50_000,
			currency: "USD",
			facilityId: "hist-facility-1",
			occurredAt: "2026-01-15T00:00:00.000Z",
			verification: { status: "verified", source: "lender" },
		});
		await recordCreditEvent({
			idempotencyKey: "hist-2",
			agentId: 77,
			reporterRef: "reporter:hist",
			type: "default",
			amountCents: 20_000,
			currency: "USD",
			facilityId: "hist-facility-2",
			occurredAt: "2026-03-01T00:00:00.000Z",
			verification: { status: "verified", source: "lender" },
		});

		const before = await getCreditBanditSnapshot(NETWORK_SCOPE);
		const pullsBefore = before.reputationWeight.reduce(
			(sum, state) => sum + state.totalPulls,
			0,
		);
		const first = await backfillNetworkBanditFromHistory();
		assert.equal(first.processed, 2);
		assert.ok(first.watermark);

		const afterSnapshot = await getCreditBanditSnapshot(NETWORK_SCOPE);
		const pullsAfter = afterSnapshot.reputationWeight.reduce(
			(sum, state) => sum + state.totalPulls,
			0,
		);
		assert.equal(pullsAfter, pullsBefore + 2);
		// Historical outcomes credit the static-policy arms (arm 0).
		const unratedNetwork = afterSnapshot.reputationWeight.find(
			(state) => state.tier === "credit-repw:unrated",
		);
		assert.ok((unratedNetwork?.arms[0].count ?? 0) >= 1);

		// Second run: watermark makes it a no-op.
		const second = await backfillNetworkBanditFromHistory();
		assert.equal(second.processed, 0);
	} finally {
		rmSync(dir, { recursive: true, force: true });
		delete process.env.CREDIT_BANDIT_ATTRIBUTIONS_FILE;
		delete process.env.CREDIT_EVENTS_FILE;
	}
});

test("credit API keeps generic repayment events outside term-bandit learning", async () => {
	const harness = await createAppHarness("rep-credit-loop-");
	try {
		const user = await registerUser(harness.app, "bandit-loop@test.local");
		const auth = {
			"x-api-key": user.apiKey,
			"Content-Type": "application/json",
		};

		// 1. Advisory decision linked to a prospective facility.
		const decisionRes = await harness.app.request(
			"http://localhost:8000/credit/decisions",
			{
				method: "POST",
				headers: auth,
				body: JSON.stringify({
					requestedPrincipalCents: 10_000,
					durationDays: 7,
					facilityId: "facility-loop-1",
				}),
			},
		);
		assert.equal(decisionRes.status, 200);
		const decision = await decisionRes.json();
		assert.equal(decision.optimizationMode, "rules_with_shadow_only");
		assert.equal(decision.learning, undefined);

		// 2. Months later: the verifier confirms an on-time repayment.
		const eventRes = await harness.app.request(
			"http://localhost:8000/credit/events",
			{
				method: "POST",
				headers: {
					"x-api-key": "test-admin",
					"Content-Type": "application/json",
				},
				body: JSON.stringify({
					agentId: user.agentId,
					idempotencyKey: "loop-repayment-1",
					type: "repayment-on-time",
					facilityId: "facility-loop-1",
					amountCents: 10_000,
					verified: true,
					verificationSource: "lender",
					evidenceHash: "sha256:loop-repayment-1",
				}),
			},
		);
		assert.equal(eventRes.status, 201);

		// 3. Generic credit events do not update a term-selection bandit.
		const learningRes = await harness.app.request(
			"http://localhost:8000/credit/learning",
			{ headers: { "x-api-key": user.apiKey } },
		);
		assert.equal(learningRes.status, 200);
		const learning = await learningRes.json();
		assert.equal(learning.advisoryOnly, true);
		assert.equal(learning.retired, true);
		assert.equal(learning.optimizationMode, "rules_with_shadow_only");
		assert.equal(decision.learning, undefined);

		// Tenants cannot read another tenant's learning state.
		const foreignRes = await harness.app.request(
			"http://localhost:8000/credit/learning?clientId=someone-else",
			{ headers: { "x-api-key": user.apiKey } },
		);
		assert.equal(foreignRes.status, 403);
	} finally {
		harness.cleanup();
	}
});
