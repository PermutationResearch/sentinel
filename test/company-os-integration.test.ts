import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

type AppModule = typeof import("../src/index.js");

async function harness() {
	const dir = mkdtempSync(join(tmpdir(), "rep-company-os-"));
	process.env.DEV_MODE = "true";
	process.env.REPUTATION_BACKEND = "offchain";
	process.env.ADMIN_API_KEY = "company-os-admin";
	process.env.REPORTS_ENABLED = "false";
	process.env.REPUTATION_DB_FILE = join(dir, "reputation.json");
	process.env.FEEDBACK_RECORDS_FILE = join(dir, "feedback.json");
	const mod = (await import(
		`../src/index.ts?company_os=${Date.now()}_${Math.random()}`
	)) as AppModule;
	return {
		app: mod.app,
		cleanup() {
			rmSync(dir, { recursive: true, force: true });
			delete process.env.DEV_MODE;
			delete process.env.REPUTATION_BACKEND;
			delete process.env.ADMIN_API_KEY;
			delete process.env.REPORTS_ENABLED;
			delete process.env.REPUTATION_DB_FILE;
			delete process.env.FEEDBACK_RECORDS_FILE;
		},
	};
}

test("sentinel reputation accepts an authenticated stable subject", async () => {
	const testHarness = await harness();
	try {
		const response = await testHarness.app.request(
			"http://localhost/api/sentinel/reputation?query=tool%3Ahsm%3Ashell%3A1",
			{ headers: { "x-api-key": "company-os-admin" } },
		);
		assert.equal(response.status, 200);
		const body = await response.json();
		assert.equal(body.query, "tool:hsm:shell:1");
		assert.equal(typeof body.combinedScore, "number");
		assert.equal(typeof body.confidence, "number");
		assert.ok(Array.isArray(body.reasonCodes));
		assert.equal(typeof body.modelVersion, "string");
	} finally {
		testHarness.cleanup();
	}
});

test("verified outcome refuses non-durable ingestion", async () => {
	const testHarness = await harness();
	try {
		const companyId = "11111111-1111-4111-8111-111111111111";
		const idempotencyKey = `company-os:${companyId}:${"a".repeat(64)}`;
		const response = await testHarness.app.request(
			"http://localhost/v1/verified-outcomes",
			{
				method: "POST",
				headers: {
					"content-type": "application/json",
					"x-api-key": "company-os-admin",
					"idempotency-key": idempotencyKey,
				},
				body: JSON.stringify({
					schema: "company_os.verified_reputation_outcome.v1",
					companyId,
					subject: `company:${companyId}:agent:22222222-2222-4222-8222-222222222222`,
					taskId: "33333333-3333-4333-8333-333333333333",
					runId: "44444444-4444-4444-8444-444444444444",
					terminalReceiptId: "55555555-5555-4555-8555-555555555555",
					terminalReceiptHash: "a".repeat(64),
					evidenceHash: "b".repeat(64),
					humanCorrectionIds: [],
					outcome: "verified_success",
					idempotencyKey,
				}),
			},
		);
		assert.equal(response.status, 503);
	} finally {
		testHarness.cleanup();
	}
});
