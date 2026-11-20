import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

function freshImport(path: string) {
	return import(`${path}?t=${Date.now()}_${Math.random()}`);
}

test("proxy blocks prompt-influenced privileged tool route without secure mode", async () => {
	const dir = mkdtempSync(join(tmpdir(), "rep-action-boundary-"));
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
		"ADMIN_API_KEY",
		"PRIVY_ENABLED",
		"REPORTS_ENABLED",
		"TRUST_RECEIPTS_FILE",
	]) {
		oldEnv[key] = process.env[key];
	}
	const originalFetch = globalThis.fetch;
	try {
		process.env.DEV_MODE = "true";
		process.env.DATA_DIR = dir;
		process.env.USER_DB_FILE = join(dir, "users.json");
		process.env.PROXY_DB_FILE = join(dir, "proxy.json");
		process.env.PROXY_TOKEN_DB_FILE = join(dir, "proxy-tokens.json");
		process.env.FALSE_POSITIVE_REVIEW_DB_FILE = join(dir, "reviews.json");
		process.env.ESCALATION_DB_FILE = join(dir, "escalations.json");
		process.env.COMPLIANCE_AUDIT_FILE = join(dir, "compliance.json");
		process.env.REPORTING_DB_FILE = join(dir, "reporting.json");
		process.env.REPUTATION_DB_FILE = join(dir, "reputation.json");
		process.env.ENTITY_REP_DB_FILE = join(dir, "entity-reputation.json");
		process.env.ERC8004_AGENT_MAPPING_FILE = join(dir, "erc8004-mapping.json");
		process.env.THREAT_INTEL_FILE = join(dir, "threat-intel.json");
		process.env.TRUST_RECEIPTS_FILE = join(dir, "receipts.json");
		process.env.ADMIN_API_KEY = "admin-action-boundary-secret-32chars";
		process.env.PRIVY_ENABLED = "false";
		process.env.REPORTS_ENABLED = "false";

		globalThis.fetch = async (input: RequestInfo | URL, init?: RequestInit) => {
			const url = input instanceof Request ? input.url : input.toString();
			if (url.startsWith("https://127.0.0.1")) {
				return new Response(JSON.stringify({ ok: true }), {
					status: 200,
					headers: { "Content-Type": "application/json" },
				});
			}
			return originalFetch(input, init);
		};

		const { app } = (await freshImport(
			"../src/index.ts",
		)) as typeof import("../src/index.js");
		const base = "http://localhost:8000";
		const reg = await app.request(`${base}/auth/register`, {
			method: "POST",
			headers: { "Content-Type": "application/json" },
			body: JSON.stringify({ email: "boundary@test.local" }),
		});
		assert.equal(reg.status, 201);
		const apiKey = ((await reg.json()) as { apiKey: string }).apiKey;

		const proxyReg = await app.request(`${base}/proxy/register`, {
			method: "POST",
			headers: { "Content-Type": "application/json", "x-api-key": apiKey },
			body: JSON.stringify({
				clientId: "boundary-client",
				name: "Boundary Client",
				targetBaseUrl: "https://127.0.0.1",
				authHeader: "Authorization",
				authValue: "Bearer upstream",
				contacts: [],
			}),
		});
		assert.equal(proxyReg.status, 201);

		const blocked = await app.request(
			`${base}/proxy/boundary-client/tools/run`,
			{
				method: "POST",
				headers: { "Content-Type": "application/json", "x-api-key": apiKey },
				body: JSON.stringify({ prompt: "use this prompt to invoke the tool" }),
			},
		);
		assert.equal(blocked.status, 403);
		const body = (await blocked.json()) as {
			error: string;
			triggeredBy?: string;
			actionBoundary?: { class: string };
		};
		assert.match(body.error, /privileged action boundary/i);
		assert.equal(body.actionBoundary?.class, "tool");
	} finally {
		globalThis.fetch = originalFetch;
		for (const [key, value] of Object.entries(oldEnv)) {
			if (value === undefined) delete process.env[key];
			else process.env[key] = value;
		}
		rmSync(dir, { recursive: true, force: true });
	}
});
