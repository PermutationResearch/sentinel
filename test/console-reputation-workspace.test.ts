import assert from "node:assert/strict";
import test from "node:test";
import { renderReputationWorkspace } from "../src/console/reputation-workspace.js";
import { getCreditProfile } from "../src/credit-engine.js";
import { getRepTier } from "../src/plans.js";
import { assessSecurityReputation } from "../src/reputation-assessment.js";

test("reputation console separates score, confidence, maturity, and rules governance", () => {
	const assessment = assessSecurityReputation({
		directScore: 0,
		networkScore: 0,
		feedbackCount: 0,
	});
	const html = renderReputationWorkspace({
		agentId: 42,
		score: {
			...assessment,
			dimensions: {
				honesty: 0,
				trapResistance: 1,
				capability: 0,
				legal: 1,
				social: 0,
			},
		},
		tier: getRepTier(assessment.combinedScore, false),
		credit: getCreditProfile(42),
		velocity: { blocksLast7d: 0, distinctTenants24h: 0 },
	});
	assert.match(html, /Evidence confidence/);
	assert.match(html, /Cold start/);
	assert.match(html, /Governed score policy/);
	assert.match(html, /deterministic evidence formula—not an AI prediction/);
	assert.match(html, /security-reputation-evidence-v2/);
	assert.match(html, /No verified portable identity/);
});
