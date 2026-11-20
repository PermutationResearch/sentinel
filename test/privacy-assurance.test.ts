import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { LAUNCH_EVIDENCE_KINDS } from "../src/custody-pg.js";
import {
	evaluatePrivacyAssurance,
	PRIVACY_ASSURANCE_CONTROLS,
	PRIVACY_LAUNCH_EVIDENCE_KINDS,
} from "../src/privacy/assurance.js";
import { PRIVACY_DATASETS } from "../src/privacy/data-inventory.js";
import {
	RETENTION_SCHEDULES,
	resolveRetentionSchedule,
} from "../src/privacy/retention-policy.js";

test("every legal retention basis has a machine-readable schedule", () => {
	const legalBases = PRIVACY_DATASETS.map(
		(dataset) => dataset.retention,
	).filter((basis) => basis.kind === "legal_schedule");
	assert.ok(legalBases.length > 0);
	for (const basis of legalBases) {
		const schedule = resolveRetentionSchedule(basis);
		assert.ok(schedule);
		assert.equal(schedule.id, basis.scheduleId);
		assert.ok(schedule.defaultDays > 0);
		assert.equal(schedule.requiresJurisdictionalCounsel, true);
	}
	assert.deepEqual(
		new Set(legalBases.map((basis) => basis.scheduleId)),
		new Set(Object.keys(RETENTION_SCHEDULES)),
	);
});

test("privacy assurance is a signed launch-evidence gate and never funding authority", () => {
	assert.deepEqual(
		new Set(PRIVACY_ASSURANCE_CONTROLS.map((control) => control.kind)),
		new Set(PRIVACY_LAUNCH_EVIDENCE_KINDS),
	);
	for (const control of PRIVACY_ASSURANCE_CONTROLS) {
		assert.ok(LAUNCH_EVIDENCE_KINDS.includes(control.kind));
		assert.ok(control.providerRoles.length > 0);
		assert.ok(control.acceptance.length >= 2);
	}

	const missing = evaluatePrivacyAssurance([]);
	assert.equal(missing.privacyAssuranceReady, false);
	assert.deepEqual(missing.missing, [...PRIVACY_LAUNCH_EVIDENCE_KINDS]);
	assert.equal(missing.readyForRealCapital, false);

	const complete = evaluatePrivacyAssurance(PRIVACY_LAUNCH_EVIDENCE_KINDS);
	assert.equal(complete.privacyAssuranceReady, true);
	assert.deepEqual(complete.missing, []);
	assert.equal(complete.readyForRealCapital, false);
});

test("privacy assurance artifacts preserve the non-launch and no-raw-data boundaries", () => {
	const threatModel = readFileSync("docs/privacy/threat-model.md", "utf8");
	const dpia = readFileSync("docs/privacy/dpia.md", "utf8");
	const retention = readFileSync("docs/privacy/retention-schedule.md", "utf8");
	const incident = readFileSync(
		"docs/privacy/privacy-incident-response.md",
		"utf8",
	);
	assert.match(threatModel, /Real-capital funding remains disabled/);
	assert.match(threatModel, /Raw identity documents/);
	assert.match(dpia, /not a completed statutory DPIA/);
	assert.match(dpia, /Approval does not enable real-capital funding/);
	assert.match(retention, /legal hold/i);
	assert.match(retention, /backup/i);
	assert.match(incident, /Keep real-capital funding disabled/);
});
