/**
 * Shared app harness for credit API tests: isolates every file-backed store
 * in a temp dir (file-store rejects DB paths outside DATA_DIR) and boots a
 * fresh index.ts instance per harness.
 */

import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

type AppModule = typeof import("../../src/index.js");

function freshImport(path: string) {
	return import(`${path}?t=${Date.now()}_${Math.random()}`);
}

const FILE_ENV: Record<string, string> = {
	USER_DB_FILE: "users.json",
	PROXY_DB_FILE: "proxy-clients.json",
	PROXY_TOKEN_DB_FILE: "proxy-tokens.json",
	REPORTING_DB_FILE: "reporting.json",
	REPUTATION_DB_FILE: "reputation.json",
	IDENTITY_RECORDS_FILE: "identity-records.json",
	FEEDBACK_RECORDS_FILE: "feedback-records.json",
	VALIDATION_RECORDS_FILE: "validation-records.json",
	TRUST_RECEIPTS_FILE: "trust-receipts.json",
	CREDIT_EVENTS_FILE: "credit-events.json",
	CREDIT_BANDIT_ATTRIBUTIONS_FILE: "credit-bandit-attributions.json",
	COMPLIANCE_AUDIT_FILE: "compliance-audit.json",
	ASSET_PASSPORT_FILE: "asset-passports.json",
	CUSTODY_GOVERNANCE_FILE: "custody-governance.json",
	CUSTODY_COMPLIANCE_FILE: "custody-compliance.json",
	CUSTODY_POLICY_FILE: "custody-policies.json",
	CREDIT_SHADOW_FILE: "credit-shadow.json",
};

const FIXED_ENV: Record<string, string> = {
	DEV_MODE: "true",
	REPUTATION_BACKEND: "offchain",
	PRIVY_ENABLED: "false",
	REPORTS_ENABLED: "false",
	ADMIN_API_KEY: "test-admin",
	PORT: "8000",
	BASE_URL: "http://localhost:8000",
};

export async function createAppHarness(prefix = "rep-credit-") {
	const dir = mkdtempSync(join(tmpdir(), prefix));
	process.env.DATA_DIR = dir;
	for (const [name, value] of Object.entries(FIXED_ENV)) {
		process.env[name] = value;
	}
	for (const [name, file] of Object.entries(FILE_ENV)) {
		process.env[name] = join(dir, file);
	}

	const mod = (await freshImport("../../src/index.ts")) as AppModule;
	return {
		app: mod.app,
		cleanup() {
			rmSync(dir, { recursive: true, force: true });
			for (const name of [
				"DATA_DIR",
				...Object.keys(FIXED_ENV),
				...Object.keys(FILE_ENV),
			]) {
				delete process.env[name];
			}
		},
	};
}

export async function registerUser(
	app: AppModule["app"],
	email: string,
): Promise<{ apiKey: string; agentId: number }> {
	const registerRes = await app.request("http://localhost:8000/auth/register", {
		method: "POST",
		headers: { "Content-Type": "application/json" },
		body: JSON.stringify({ email }),
	});
	assert.equal(registerRes.status, 201);
	const user = await registerRes.json();
	const identityRes = await app.request("http://localhost:8000/identity", {
		headers: { "x-api-key": user.apiKey },
	});
	assert.equal(identityRes.status, 200);
	const identity = await identityRes.json();
	return { apiKey: user.apiKey as string, agentId: identity.agentId as number };
}
