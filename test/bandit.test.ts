/**
 * Unit tests for the UCB1 bandit (pure logic — no I/O).
 */

import assert from "node:assert/strict";
import test from "node:test";

import {
	initialState,
	recordOutcome,
	selectArm,
	TIER_ARMS,
	TIER_DEFAULT_ARM,
	type TierKey,
	tierKeyFromLabel,
} from "../src/bandit.js";

// ── initialState ──────────────────────────────────────────────────────────────

test("bandit: initialState has correct arms for each tier", () => {
	const tiers: TierKey[] = [
		"trusted",
		"questionable",
		"risky",
		"flagged",
		"trapFlagged",
	];
	for (const tier of tiers) {
		const s = initialState("tenant-1", tier);
		assert.equal(s.clientId, "tenant-1");
		assert.equal(s.tier, tier);
		assert.equal(s.totalPulls, 0);
		assert.equal(s.arms.length, TIER_ARMS[tier].length);
		for (const arm of s.arms) {
			assert.equal(arm.count, 0);
			assert.equal(arm.reward, 0);
		}
	}
});

// ── selectArm — cold start ────────────────────────────────────────────────────

test("bandit: cold start returns the default arm (matches DEFAULT_POLICY)", () => {
	const tiers: TierKey[] = ["questionable", "risky", "flagged", "trapFlagged"];
	for (const tier of tiers) {
		const s = initialState("t", tier);
		const idx = selectArm(s);
		const defaultIdx = TIER_DEFAULT_ARM[tier];
		assert.equal(
			idx,
			defaultIdx,
			`tier ${tier}: expected default arm ${defaultIdx}, got ${idx}`,
		);
		// Confirm the multiplier matches DEFAULT_POLICY
		const expected = TIER_ARMS[tier][defaultIdx];
		assert.equal(s.arms[idx].multiplier, expected);
	}
});

// ── selectArm — exploration ────────────────────────────────────────────────────

test("bandit: UCB1 explores untried arms before repeating", () => {
	let s = initialState("t", "risky"); // 4 arms
	const seen = new Set<number>();

	// Pull once to move past totalPulls=0
	const first = selectArm(s);
	s = recordOutcome(s, first, 1);
	seen.add(first);

	// Subsequent pulls should eventually visit all arms
	for (let i = 0; i < 20; i++) {
		const arm = selectArm(s);
		s = recordOutcome(s, arm, 0);
		seen.add(arm);
	}

	assert.equal(seen.size, s.arms.length, "all arms should be explored");
});

// ── recordOutcome ─────────────────────────────────────────────────────────────

test("bandit: recordOutcome accumulates counts and rewards", () => {
	let s = initialState("t", "flagged");
	s = recordOutcome(s, 1, 1); // arm 1 deterred
	s = recordOutcome(s, 1, 0); // arm 1 not deterred
	s = recordOutcome(s, 2, 1); // arm 2 deterred

	assert.equal(s.totalPulls, 3);
	assert.equal(s.arms[1].count, 2);
	assert.equal(s.arms[1].reward, 1);
	assert.equal(s.arms[2].count, 1);
	assert.equal(s.arms[2].reward, 1);
});

test("bandit: recordOutcome clamps reward to [0, 1]", () => {
	let s = initialState("t", "risky");
	s = recordOutcome(s, 0, 5); // should be clamped to 1
	s = recordOutcome(s, 0, -2); // should be clamped to 0

	assert.equal(s.arms[0].count, 2);
	assert.equal(s.arms[0].reward, 1);
});

// ── selectArm — exploitation ──────────────────────────────────────────────────

test("bandit: converges to highest-reward arm after sufficient observations", () => {
	let s = initialState("t", "flagged"); // arms: [1.5, 2.0, 2.5, 3.0]

	// Force arm 2 (2.5×) to have very high deterrence, all others low
	// Simulate 40 observations: arm2 = 90% reward, others = 10%
	for (let i = 0; i < 40; i++) {
		const arm = selectArm(s);
		const reward = arm === 2 ? 1 : 0;
		s = recordOutcome(s, arm, reward);
	}

	// After convergence, most selections should be arm 2
	let arm2Count = 0;
	for (let i = 0; i < 20; i++) {
		const arm = selectArm(s);
		s = recordOutcome(s, arm, arm === 2 ? 1 : 0);
		if (arm === 2) arm2Count++;
	}

	assert.ok(arm2Count >= 14, `expected arm 2 to dominate, got ${arm2Count}/20`);
});

// ── tierKeyFromLabel ──────────────────────────────────────────────────────────

test("bandit: tierKeyFromLabel maps proxy labels correctly", () => {
	assert.equal(tierKeyFromLabel("standard"), "trusted");
	assert.equal(tierKeyFromLabel("questionable"), "questionable");
	assert.equal(tierKeyFromLabel("risky"), "risky");
	assert.equal(tierKeyFromLabel("flagged"), "flagged");
	assert.equal(tierKeyFromLabel("trap-flagged"), "trapFlagged");
	assert.equal(tierKeyFromLabel("unknown"), "trusted"); // safe default
});

// ── immutability ──────────────────────────────────────────────────────────────

test("bandit: recordOutcome does not mutate original state", () => {
	const original = initialState("t", "risky");
	const updated = recordOutcome(original, 0, 1);

	assert.equal(original.totalPulls, 0);
	assert.equal(original.arms[0].count, 0);
	assert.equal(updated.totalPulls, 1);
	assert.equal(updated.arms[0].count, 1);
});
