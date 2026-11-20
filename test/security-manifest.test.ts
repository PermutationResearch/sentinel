import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

type AppModule = typeof import("../src/index.js");

function freshImport(path: string) {
	return import(`${path}?t=${Date.now()}_${Math.random()}`);
}

async function createAppHarness() {
	const dir = mkdtempSync(join(tmpdir(), "rep-security-manifest-"));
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
		},
	};
}

test("well-known API security manifest is public and integration-oriented", async () => {
	const harness = await createAppHarness();
	try {
		const res = await harness.app.request(
			"http://localhost:8000/.well-known/api-security.json",
		);
		assert.equal(res.status, 200);
		const manifest = await res.json();

		assert.equal(manifest.kind, "agent-api-security-manifest");
		assert.equal(manifest.securityGateway.defaultMode, "observe");
		assert.ok(manifest.securityGateway.supports.includes("trust-receipts"));
		assert.ok(manifest.securityGateway.supports.includes("agent-provenance"));
		assert.equal(manifest.auth.proxyTokenHeader, "x-proxy-token");
		assert.equal(manifest.identity.signedDelegation.supported, true);
		assert.equal(
			manifest.discovery.trustReceipts,
			"http://localhost:8000/.well-known/sentinel-keys.json",
		);
		assert.ok(
			manifest.routes.some(
				(route: { pattern: string }) =>
					route.pattern === "/proxy/{clientId}/{path...}",
			),
		);

		const aliasRes = await harness.app.request(
			"http://localhost:8000/.well-known/agent-security.json",
		);
		assert.equal(aliasRes.status, 200);
		const alias = await aliasRes.json();
		assert.equal(alias.kind, manifest.kind);

		const openapiRes = await harness.app.request(
			"http://localhost:8000/openapi.json",
		);
		assert.equal(openapiRes.status, 200);
		const openapi = await openapiRes.json();
		assert.equal(openapi.openapi, "3.1.0");
		assert.equal(
			openapi["x-agent-api-security"].manifest,
			"http://localhost:8000/.well-known/api-security.json",
		);
		assert.ok(openapi.paths["/.well-known/api-security.json"].get);
		assert.ok(openapi.paths["/trust/{clientId}/agent-security.json"].get);
		assert.equal(openapi.components.securitySchemes.apiKey.name, "x-api-key");
	} finally {
		harness.cleanup();
	}
});

test("client agent-security manifest reflects registered proxy policy", async () => {
	const harness = await createAppHarness();
	try {
		const registerUserRes = await harness.app.request(
			"http://localhost:8000/auth/register",
			{
				method: "POST",
				headers: { "Content-Type": "application/json" },
				body: JSON.stringify({ email: "manifest@test.local" }),
			},
		);
		assert.equal(registerUserRes.status, 201);
		const user = await registerUserRes.json();

		const proxyRes = await harness.app.request(
			"http://localhost:8000/proxy/register",
			{
				method: "POST",
				headers: {
					"x-api-key": user.apiKey,
					"Content-Type": "application/json",
				},
				body: JSON.stringify({
					clientId: "acme-ai",
					name: "Acme AI API",
					targetBaseUrl: "https://127.0.0.1",
					authHeader: "Authorization",
					authValue: "upstream-secret",
					policy: { mode: "observe", observeOnly: true },
					routePolicies: [
						{
							id: "tool-run",
							path: "/tools/run",
							policy: { mode: "block" },
							requireSecureMode: true,
							outputScan: "strict",
						},
					],
				}),
			},
		);
		assert.equal(proxyRes.status, 201);

		const manifestRes = await harness.app.request(
			"http://localhost:8000/trust/acme-ai/agent-security.json",
		);
		assert.equal(manifestRes.status, 200);
		const manifest = await manifestRes.json();

		assert.equal(manifest.service.name, "Acme AI API");
		assert.equal(manifest.securityGateway.defaultMode, "observe");
		assert.equal(
			manifest.integrations.reverseProxy,
			"http://localhost:8000/proxy/acme-ai",
		);
		assert.equal(
			manifest.integrations.trustCenter,
			"http://localhost:8000/trust/acme-ai",
		);

		const toolRoute = manifest.routes.find(
			(route: { pattern: string }) => route.pattern === "/tools/run",
		);
		assert.ok(toolRoute);
		assert.equal(toolRoute.protection, "privileged-route-policy");
		assert.equal(toolRoute.defaultMode, "block");
		assert.equal(toolRoute.requiresSignedDelegation, true);
		assert.equal(toolRoute.outputScan, "strict");

		const missingRes = await harness.app.request(
			"http://localhost:8000/trust/missing/agent-security.json",
		);
		assert.equal(missingRes.status, 404);
	} finally {
		harness.cleanup();
	}
});
