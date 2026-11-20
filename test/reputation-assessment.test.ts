import assert from "node:assert/strict";
import test from "node:test";
import {
	assessSecurityReputation,
	normalizeSecurityScore,
	SECURITY_REPUTATION_MODEL_ARTIFACT,
	SECURITY_REPUTATION_MODEL_VERSION,
} from "../src/reputation-assessment.js";

test("security reputation hard-clamps every public score to -100..100", () => {
	const assessment = assessSecurityReputation({
		directScore: -240,
		networkScore: -180,
		feedbackCount: 12,
	});
	assert.equal(assessment.directScore, -100);
	assert.equal(assessment.networkScore, -100);
	assert.equal(assessment.combinedScore, -100);
	assert.equal(assessment.range.clamped, true);
	assert.ok(assessment.reasonCodes.includes("REPUTATION_SCORE_RANGE_CLAMPED"));
	assert.equal(normalizeSecurityScore(Number.POSITIVE_INFINITY), 0);
});

test("security reputation governance explicitly prohibits AI-oracle and credit-authority framing", () => {
	assert.equal(
		SECURITY_REPUTATION_MODEL_ARTIFACT.automationClass,
		"deterministic_rules",
	);
	assert.equal(SECURITY_REPUTATION_MODEL_ARTIFACT.machineLearned, false);
	assert.equal(SECURITY_REPUTATION_MODEL_ARTIFACT.aiOracle, false);
	assert.equal(
		SECURITY_REPUTATION_MODEL_ARTIFACT.creditAuthority,
		"decision_support_only",
	);
	assert.match(
		SECURITY_REPUTATION_MODEL_ARTIFACT.formula,
		/clamp\(direct_score \* 0\.70 \+ network_score \* 0\.30, -100, 100\)/,
	);
});

test("new agents are explicit low-confidence cold starts, not trusted agents", () => {
	const assessment = assessSecurityReputation({
		directScore: 0,
		networkScore: 0,
		feedbackCount: 0,
	});
	assert.equal(assessment.combinedScore, 0);
	assert.equal(assessment.confidence, 0.05);
	assert.equal(assessment.evidenceStatus, "cold_start");
	assert.deepEqual(assessment.reasonCodes, ["REPUTATION_COLD_START"]);
	assert.equal(assessment.modelVersion, SECURITY_REPUTATION_MODEL_VERSION);
});

test("score and confidence remain separate for established neutral histories", () => {
	const assessment = assessSecurityReputation({
		directScore: 0,
		networkScore: 0,
		feedbackCount: 30,
	});
	assert.equal(assessment.combinedScore, 0);
	assert.equal(assessment.evidenceStatus, "established");
	assert.ok(assessment.confidence > 0.75);
});
