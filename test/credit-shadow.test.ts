import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import {
	approveShadowModel,
	assessRejectedBorrowerOutcomeAvailability,
	evaluateShadowPolicy,
	getCreditShadowDashboard,
	promoteShadowModel,
	registerShadowModel,
	type ShadowModelArtifact,
	shadowOutcomeObservability,
} from "../src/credit-shadow.js";

function stable(value: unknown): string {
	if (Array.isArray(value)) return `[${value.map(stable).join(",")}]`;
	if (value && typeof value === "object") {
		const record = value as Record<string, unknown>;
		return `{${Object.keys(record)
			.sort()
			.map((key) => `${JSON.stringify(key)}:${stable(record[key])}`)
			.join(",")}}`;
	}
	return JSON.stringify(value);
}

function sha256(value: unknown): string {
	return `sha256:${createHash("sha256").update(stable(value)).digest("hex")}`;
}

test("shadow models are executable, organization-scoped, segregated, and statistically gated", async () => {
	const directory = mkdtempSync(join(tmpdir(), "rep-credit-shadow-"));
	process.env.DEV_MODE = "true";
	process.env.CREDIT_SHADOW_FILE = join(directory, "shadow.json");
	try {
		const artifact: ShadowModelArtifact = {
			algorithm: "segmented-softmax-ucb-v1",
			featureSchemaVersion: "credit-shadow-context-v1",
			temperature: 0.12,
			explorationScale: 0.05,
			aprUtilityWeight: 0.08,
			riskPenaltyScale: 1,
			durationPenalty: 0.04,
			manualReviewPenalty: 0.025,
		};
		await assert.rejects(
			registerShadowModel({
				organizationId: "org_shadow_test",
				name: "Tampered shadow model",
				version: "tampered",
				artifact,
				artifactHash: `sha256:${"0".repeat(64)}`,
				trainingDataHash: `sha256:${"1".repeat(64)}`,
				evaluationReportHash: `sha256:${"2".repeat(64)}`,
				createdBy: "model-author:one",
			}),
			/artifact hash does not match/,
		);
		const model = await registerShadowModel({
			organizationId: "org_shadow_test",
			name: "Shadow offer challenger",
			version: "2.0.0",
			artifact,
			artifactHash: sha256(artifact),
			trainingDataHash: `sha256:${"1".repeat(64)}`,
			evaluationReportHash: `sha256:${"2".repeat(64)}`,
			createdBy: "model-author:one",
		});
		await assert.rejects(
			approveShadowModel(model.modelId, "model-author:one"),
			/creator cannot approve/,
		);
		const approved = await approveShadowModel(
			model.modelId,
			"risk-reviewer:one",
		);
		assert.equal(approved.status, "approved");
		await assert.rejects(
			promoteShadowModel(model.modelId, "risk-reviewer:one"),
			/third distinct authority/,
		);
		await assert.rejects(
			promoteShadowModel(model.modelId, "model-risk:one"),
			/OPE support.*readiness gates/i,
		);

		const evaluation = evaluateShadowPolicy("org_shadow_test");
		assert.equal(evaluation.readyForControlledTrial, false);
		assert.equal(evaluation.finalOutcomeCount, 0);
		const dashboard = getCreditShadowDashboard("org_shadow_test");
		assert.equal(dashboard.mode, "shadow");
		assert.equal(dashboard.fundingAuthority, "none");
		assert.equal(
			dashboard.models.some((item) => item.modelId === model.modelId),
			true,
		);
		assert.equal(dashboard.recommendationCount, 0);
	} finally {
		rmSync(directory, { recursive: true, force: true });
		delete process.env.DEV_MODE;
		delete process.env.CREDIT_SHADOW_FILE;
	}
});

test("rejected borrowers remain structurally unobserved and block selection-bias readiness", () => {
	assert.equal(
		shadowOutcomeObservability("approved"),
		"awaiting_facility_outcome",
	);
	assert.equal(
		shadowOutcomeObservability("rejected"),
		"structurally_unobserved",
	);
	assert.equal(shadowOutcomeObservability("review"), "not_applicable");

	const assessment = assessRejectedBorrowerOutcomeAvailability([
		{ decision: "approved" },
		{ decision: "rejected" },
		{ decision: "review" },
	]);
	assert.deepEqual(assessment, {
		approvedDecisionCount: 1,
		rejectedDecisionCount: 1,
		reviewDecisionCount: 1,
		rejectionSelectionBiasRate: 0.333333,
		structurallyUnobservedOutcomeCount: 1,
		rejectedOutcomeImputation: "prohibited",
		selectionBiasReady: false,
	});
});
