import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

type AppModule = typeof import("../src/index.js");

function freshImport(path: string) {
	return import(`${path}?t=${Date.now()}_${Math.random()}`);
}

async function createHarness() {
	const dir = mkdtempSync(join(tmpdir(), "rep-x402-"));
	process.env.DATA_DIR = dir;
	process.env.DEV_MODE = "true";
	process.env.REPUTATION_BACKEND = "offchain";
	process.env.PRIVY_ENABLED = "false";
	process.env.REPORTS_ENABLED = "false";
	process.env.ADMIN_API_KEY = "test-admin";
	process.env.PORT = "8000";
	process.env.BASE_URL = "http://localhost:8000";
	process.env.USER_DB_FILE = join(dir, "users.json");
	process.env.PROXY_DB_FILE = join(dir, "proxy-clients.json");
	process.env.PROXY_TOKEN_DB_FILE = join(dir, "proxy-tokens.json");
	process.env.REPORTING_DB_FILE = join(dir, "reporting.json");
	process.env.REPUTATION_DB_FILE = join(dir, "reputation.json");
	process.env.IDENTITY_RECORDS_FILE = join(dir, "identity-records.json");
	process.env.FEEDBACK_RECORDS_FILE = join(dir, "feedback-records.json");
	process.env.VALIDATION_RECORDS_FILE = join(dir, "validation-records.json");
	process.env.TRUST_RECEIPTS_FILE = join(dir, "trust-receipts.json");
	process.env.X402_ENABLED = "false";
	delete process.env.X402_PAY_TO;

	const mod = (await freshImport("../src/index.ts")) as AppModule;

	return {
		app: mod.app,
		cleanup() {
			rmSync(dir, { recursive: true, force: true });
			delete process.env.DATA_DIR;
			delete process.env.USER_DB_FILE;
			delete process.env.PROXY_TOKEN_DB_FILE;
			delete process.env.PROXY_DB_FILE;
			delete process.env.REPORTING_DB_FILE;
			delete process.env.REPUTATION_DB_FILE;
			delete process.env.IDENTITY_RECORDS_FILE;
			delete process.env.FEEDBACK_RECORDS_FILE;
			delete process.env.VALIDATION_RECORDS_FILE;
			delete process.env.TRUST_RECEIPTS_FILE;
			delete process.env.REPUTATION_BACKEND;
			delete process.env.PRIVY_ENABLED;
			delete process.env.REPORTS_ENABLED;
			delete process.env.ADMIN_API_KEY;
			delete process.env.PORT;
			delete process.env.BASE_URL;
			delete process.env.DEV_MODE;
			delete process.env.X402_ENABLED;
			delete process.env.X402_PAY_TO;
		},
	};
}

test("GET /paid/ping returns 503 when x402 dormant", async () => {
	const h = await createHarness();
	try {
		const res = await h.app.request("http://localhost:8000/paid/ping");
		// x402 is dormant (deferred 90 days) — returns 503 with reactivation hint
		assert.ok(
			res.status === 503 || res.status === 404,
			`Expected 503 or 404, got ${res.status}`,
		);
		const body = await res.json();
		assert.match(body.error, /disabled|dormant/i);
	} finally {
		h.cleanup();
	}
});

test("GET /integrations/erc8004/.../summary returns 404 when ERC8004 read off", async () => {
	const h = await createHarness();
	try {
		const res = await h.app.request(
			"http://localhost:8000/integrations/erc8004/agents/1/summary",
		);
		assert.equal(res.status, 404);
	} finally {
		h.cleanup();
	}
});
