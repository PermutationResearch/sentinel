/**
 * Unit tests for adaptive velocity factors and Wilson upper bound (pure logic).
 */

import assert from "node:assert/strict";
import test from "node:test";
import type { BlockVelocity } from "../src/actor-velocity.js";
import {
	computeVelocityFactor,
	deriveAdaptive,
	injectionAdaptiveReceiptFields,
	injectionAdaptiveReceiptForActor,
	wilsonScoreUpperBound,
} from "../src/adaptive-thresholds.js";

function vel(partial: Partial<BlockVelocity>): BlockVelocity {
	return {
		last_1h: 0,
		last_24h: 0,
		last_7d: 0,
		distinct_tenants_24h: 0,
		last_seen_at: null,
		...partial,
	};
}

test("wilsonScoreUpperBound: trials <= 0 yields 0", () => {
	assert.equal(wilsonScoreUpperBound(5, 0), 0);
	assert.equal(wilsonScoreUpperBound(5, -1), 0);
});

test("wilsonScoreUpperBound: 0 successes still has positive UB (sparse data)", () => {
	const ub = wilsonScoreUpperBound(0, 20, 1.96);
	assert.ok(ub > 0 && ub < 0.3, `unexpected UB ${ub}`);
});

test("wilsonScoreUpperBound: saturated proportion is very high (never exactly 1)", () => {
	const ub = wilsonScoreUpperBound(50, 50, 1.96);
	assert.ok(ub >= 0.96 && ub < 1, `expected high UB below 1, got ${ub}`);
});

test("wilsonScoreUpperBound: increases with k for fixed n", () => {
	let prev = -1;
	for (let k = 0; k <= 8; k++) {
		const ub = wilsonScoreUpperBound(k, 20, 1.96);
		assert.ok(ub >= prev, `k=${k}: UB ${ub} should be >= ${prev}`);
		prev = ub;
	}
});

test("computeVelocityFactor: cold actor", () => {
	assert.equal(computeVelocityFactor(vel({ last_7d: 0 })), 0);
});

test("injectionAdaptiveReceiptForActor: invalid agentId yields cold velocity", async () => {
	const r = await injectionAdaptiveReceiptForActor(-1, 0.8, -50);
	assert.equal(r.blocks_last_7d, 0);
	assert.equal(r.base_min_confidence_to_block, 0.8);
	assert.equal(r.effective_min_confidence_to_block, 0.8);
	assert.equal(r.velocity_factor, 0);
	assert.equal(r.auto_flag_penalty, -50);
});

test("injectionAdaptiveReceiptFields: shape matches velocity + deriveAdaptive", () => {
	const velocity = vel({ last_7d: 4, distinct_tenants_24h: 2 });
	const d = deriveAdaptive(velocity, 0.8, -50);
	const r = injectionAdaptiveReceiptFields(velocity, d, 0.8);
	assert.equal(r.base_min_confidence_to_block, 0.8);
	assert.equal(r.blocks_last_7d, 4);
	assert.equal(r.distinct_tenants_24h, 2);
	assert.ok(r.effective_min_confidence_to_block <= 0.8);
	assert.ok(r.velocity_factor > 0);
	assert.ok(r.auto_flag_penalty <= -50);
});

test("computeVelocityFactor: Wilson-based count + tenant blend", () => {
	const f1 = computeVelocityFactor(
		vel({ last_7d: 1, distinct_tenants_24h: 1 }),
	);
	assert.ok(f1 > 0.5 && f1 < 0.58, `1 block 1 tenant: ${f1}`);

	const f4 = computeVelocityFactor(
		vel({ last_7d: 4, distinct_tenants_24h: 1 }),
	);
	assert.ok(f4 > 0.78 && f4 < 0.82, `4 blocks: ${f4}`);

	const f12 = computeVelocityFactor(
		vel({ last_7d: 12, distinct_tenants_24h: 1 }),
	);
	assert.equal(f12, 1);

	const cross = computeVelocityFactor(
		vel({ last_7d: 4, distinct_tenants_24h: 3 }),
	);
	assert.equal(cross, 1);
});
