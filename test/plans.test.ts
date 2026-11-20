import assert from "node:assert/strict";
import test from "node:test";
import { getRepTier, PLANS, type PlanId } from "../src/plans.js";

// ─── Plan structure ──────────────────────────────────────────────────────────

test("plans: all plan IDs are present", () => {
	const ids: PlanId[] = [
		"free",
		"builder",
		"scale",
		"business",
		"platform",
		"enterprise",
	];
	for (const id of ids) {
		assert.ok(PLANS[id], `Plan '${id}' should exist`);
	}
});

test("plans: prices are monotonically increasing", () => {
	const ordered: PlanId[] = [
		"free",
		"builder",
		"scale",
		"business",
		"platform",
	];
	for (let i = 1; i < ordered.length; i++) {
		const prev = PLANS[ordered[i - 1]].monthlyPrice ?? 0;
		const curr = PLANS[ordered[i]].monthlyPrice ?? 0;
		assert.ok(
			curr > prev,
			`${ordered[i]} ($${curr}) should be more expensive than ${ordered[i - 1]} ($${prev})`,
		);
	}
});

test("plans: platform tier has SLA fields", () => {
	const platform = PLANS.platform;
	assert.equal(platform.monthlyPrice, 749);
	assert.ok("sla" in platform);
	const sla = platform.sla;
	assert.equal(sla.uptimePercent, 99.9);
	assert.equal(sla.dedicatedSlackChannel, true);
	assert.equal(sla.federationAccess, true);
	assert.equal(sla.networkDashboard, true);
	assert.equal(typeof sla.p95LatencyMs, "number");
	assert.equal(typeof sla.supportResponseHours, "number");
});

test("plans: platform reads/writes are between business and enterprise", () => {
	assert.ok(PLANS.platform.reads > PLANS.business.reads);
	assert.ok(PLANS.platform.writes > PLANS.business.writes);
});

test("plans: enterprise has SLA fields", () => {
	assert.ok("sla" in PLANS.enterprise);
	assert.ok(
		PLANS.enterprise.sla.uptimePercent >= PLANS.platform.sla.uptimePercent,
	);
});

test("plans: free tier has no Stripe price", () => {
	assert.equal(PLANS.free.stripePriceId, null);
	assert.equal(PLANS.free.cryptoDiscount, false);
});

// ─── Reputation tiers ────────────────────────────────────────────────────────

test("getRepTier: trusted agent (score ≥ 20)", () => {
	const tier = getRepTier(50, false);
	assert.equal(tier.tier, "standard");
	assert.equal(tier.multiplier, 1.0);
});

test("getRepTier: questionable agent (0 ≤ score < 20)", () => {
	const tier = getRepTier(10, false);
	assert.equal(tier.tier, "questionable");
	assert.equal(tier.multiplier, 1.25);
});

test("getRepTier: risky agent (-20 ≤ score < 0)", () => {
	const tier = getRepTier(-10, false);
	assert.equal(tier.tier, "risky");
	assert.equal(tier.multiplier, 1.5);
});

test("getRepTier: flagged agent (-50 ≤ score < -20)", () => {
	const tier = getRepTier(-30, false);
	assert.equal(tier.tier, "flagged");
	assert.equal(tier.multiplier, 2.0);
});

test("getRepTier: trap-flagged agent (score < -50)", () => {
	const tier = getRepTier(-60, false);
	assert.equal(tier.tier, "trap-flagged");
	assert.equal(tier.multiplier, 2.5);
});

test("getRepTier: trap flag overrides score", () => {
	const tier = getRepTier(80, true); // high score but flagged as trap
	assert.equal(tier.tier, "trap-flagged");
	assert.equal(tier.multiplier, 2.5);
});

test("getRepTier: boundary conditions", () => {
	assert.equal(getRepTier(20, false).tier, "standard");
	assert.equal(getRepTier(19, false).tier, "questionable");
	assert.equal(getRepTier(0, false).tier, "questionable");
	assert.equal(getRepTier(-1, false).tier, "risky");
	assert.equal(getRepTier(-20, false).tier, "risky");
	assert.equal(getRepTier(-21, false).tier, "flagged");
	assert.equal(getRepTier(-50, false).tier, "flagged");
	assert.equal(getRepTier(-51, false).tier, "trap-flagged");
});
