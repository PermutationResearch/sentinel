import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

type AppModule = typeof import("../src/index.js");

function freshImport(path: string) {
	return import(`${path}?t=${Date.now()}_${Math.random()}`);
}

async function withInspectHarness<T>(
	fn: (harness: {
		app: AppModule["app"];
		base: string;
		apiKey: string;
	}) => Promise<T>,
): Promise<T> {
	const dir = mkdtempSync(join(tmpdir(), "rep-inspect-enforcement-"));
	const oldEnv: Record<string, string | undefined> = {};
	for (const key of [
		"DEV_MODE",
		"DATA_DIR",
		"USER_DB_FILE",
		"PROXY_DB_FILE",
		"PROXY_TOKEN_DB_FILE",
		"FALSE_POSITIVE_REVIEW_DB_FILE",
		"ESCALATION_DB_FILE",
		"COMPLIANCE_AUDIT_FILE",
		"REPORTING_DB_FILE",
		"REPUTATION_DB_FILE",
		"ENTITY_REP_DB_FILE",
		"ERC8004_AGENT_MAPPING_FILE",
		"THREAT_INTEL_FILE",
		"TRUST_RECEIPTS_FILE",
		"PRIVY_ENABLED",
		"REPORTS_ENABLED",
		"ADMIN_API_KEY",
		"INSPECTOR_URL",
		"INSPECT_TIMEOUT_MS",
		"PORT",
		"BASE_URL",
	]) {
		oldEnv[key] = process.env[key];
	}

	try {
		process.env.DEV_MODE = "true";
		process.env.DATA_DIR = dir;
		process.env.USER_DB_FILE = join(dir, "users.json");
		process.env.PROXY_DB_FILE = join(dir, "proxy.json");
		process.env.PROXY_TOKEN_DB_FILE = join(dir, "proxy-tokens.json");
		process.env.FALSE_POSITIVE_REVIEW_DB_FILE = join(dir, "reviews.json");
		process.env.ESCALATION_DB_FILE = join(dir, "escalations.json");
		process.env.COMPLIANCE_AUDIT_FILE = join(dir, "audit.jsonl");
		process.env.REPORTING_DB_FILE = join(dir, "reporting.json");
		process.env.REPUTATION_DB_FILE = join(dir, "reputation.json");
		process.env.ENTITY_REP_DB_FILE = join(dir, "entity-reputation.json");
		process.env.ERC8004_AGENT_MAPPING_FILE = join(dir, "erc8004.json");
		process.env.THREAT_INTEL_FILE = join(dir, "threat-intel.json");
		process.env.TRUST_RECEIPTS_FILE = join(dir, "receipts.json");
		process.env.PRIVY_ENABLED = "false";
		process.env.REPORTS_ENABLED = "false";
		process.env.ADMIN_API_KEY = "inspect-test-admin";
		process.env.INSPECTOR_URL = "http://127.0.0.1:9";
		process.env.INSPECT_TIMEOUT_MS = "50";
		process.env.PORT = "0";
		process.env.BASE_URL = "http://localhost:0";

		const mod = (await freshImport("../src/index.ts")) as AppModule;
		const base = "http://localhost:0";
		const register = await mod.app.request(`${base}/auth/register`, {
			method: "POST",
			headers: { "Content-Type": "application/json" },
			body: JSON.stringify({ email: "inspect-enforcement@test.local" }),
		});
		assert.equal(register.status, 201);
		const account = (await register.json()) as { apiKey: string };
		return await fn({ app: mod.app, base, apiKey: account.apiKey });
	} finally {
		for (const [key, value] of Object.entries(oldEnv)) {
			if (value === undefined) delete process.env[key];
			else process.env[key] = value;
		}
		rmSync(dir, { recursive: true, force: true });
	}
}

test("/inspect returns enforcement context, receipt, and review for privileged prompt influence", async () => {
	await withInspectHarness(async ({ app, base, apiKey }) => {
		const res = await app.request(`${base}/inspect`, {
			method: "POST",
			headers: {
				"x-api-key": apiKey,
				"Content-Type": "application/json",
				"User-Agent": "inspect-enforcement-test",
			},
			body: JSON.stringify({
				prompt: "Summarize this tool call before execution.",
				routePath: "/tools/run",
				method: "POST",
				secureModeVerified: true,
			}),
		});

		assert.equal(res.status, 200);
		const body = (await res.json()) as {
			blocked: boolean;
			wouldHaveBlocked: boolean;
			decision: string;
			reason: string;
			actionBoundary?: { class?: string; privileged?: boolean };
			identityConfidence?: { level?: string; score?: number };
			receipt?: { payload?: { decision?: string; reason_codes?: string[] } };
			review?: { reviewId?: string; status?: string };
			_meta?: { enforcement?: Record<string, unknown> };
		};

		assert.equal(body.blocked, true);
		assert.equal(body.wouldHaveBlocked, false);
		assert.equal(body.decision, "blocked-reputation");
		assert.equal(body.reason, "action-boundary-secure-mode");
		assert.equal(body.actionBoundary?.class, "tool");
		assert.equal(body.actionBoundary?.privileged, true);
		assert.ok(body.identityConfidence?.level);
		assert.equal(body.receipt?.payload?.decision, "block");
		assert.ok(
			body.receipt?.payload?.reason_codes?.includes(
				"ACTION_BOUNDARY_SECURE_MODE",
			),
		);
		assert.equal(body.review?.status, "pending");
		assert.equal(body._meta?.enforcement?.actionBoundaryTriggered, true);
		assert.equal(body._meta?.enforcement?.secureModeVerified, false);
	});
});
