import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

type AppModule = typeof import("../src/index.js");

async function createHarness() {
	const dir = mkdtempSync(join(tmpdir(), "rep-tenant-ownership-"));
	process.env.DATA_DIR = dir;
	process.env.DEV_MODE = "true";
	process.env.REPUTATION_BACKEND = "offchain";
	process.env.PRIVY_ENABLED = "false";
	process.env.REPORTS_ENABLED = "false";
	process.env.ADMIN_API_KEY = "tenant-ownership-admin-secret";
	process.env.BASE_URL = "http://localhost:0";
	process.env.PORT = "0";
	process.env.USER_DB_FILE = join(dir, "users.json");
	process.env.PROXY_DB_FILE = join(dir, "proxy.json");
	process.env.PROXY_TOKEN_DB_FILE = join(dir, "proxy-tokens.json");
	process.env.REPORTING_DB_FILE = join(dir, "reporting.json");
	process.env.REPUTATION_DB_FILE = join(dir, "reputation.json");
	delete process.env.REDIS_URL;
	delete process.env.DATABASE_URL;

	const mod = (await import(
		`../src/index.ts?t=${Date.now()}_${Math.random()}`
	)) as AppModule;
	const base = "http://localhost:0";

	async function registerUser(email: string): Promise<string> {
		const res = await mod.app.request(`${base}/auth/register`, {
			method: "POST",
			headers: { "Content-Type": "application/json" },
			body: JSON.stringify({ email }),
		});
		assert.equal(res.status, 201);
		const body = await res.json();
		return body.apiKey as string;
	}

	async function registerProxy(
		apiKey: string,
		clientId: string,
	): Promise<void> {
		const res = await mod.app.request(`${base}/proxy/register`, {
			method: "POST",
			headers: { "x-api-key": apiKey, "Content-Type": "application/json" },
			body: JSON.stringify({
				clientId,
				name: `${clientId}-proxy`,
				targetBaseUrl: "https://127.0.0.1",
				authHeader: "Authorization",
				authValue: "Bearer upstream-token",
			}),
		});
		assert.equal(res.status, 201);
	}

	return {
		app: mod.app,
		base,
		async close() {
			rmSync(dir, { recursive: true, force: true });
		},
		registerProxy,
		registerUser,
	};
}

test("network and federation tenant reads reject foreign clientId", async (t) => {
	const h = await createHarness();
	t.after(h.close);
	const ownerKey = await h.registerUser("owner-tenant@test.local");
	const attackerKey = await h.registerUser("attacker-tenant@test.local");
	await h.registerProxy(ownerKey, "victim-client");
	await h.registerProxy(attackerKey, "attacker-client");

	const ownedOverview = await h.app.request(
		`${h.base}/network/overview?clientId=victim-client&format=json`,
		{ headers: { "x-api-key": ownerKey } },
	);
	assert.equal(ownedOverview.status, 200);

	const foreignOverview = await h.app.request(
		`${h.base}/network/overview?clientId=victim-client&format=json`,
		{ headers: { "x-api-key": attackerKey } },
	);
	assert.equal(foreignOverview.status, 403);

	const foreignMembership = await h.app.request(
		`${h.base}/federation/membership?clientId=victim-client`,
		{ headers: { "x-api-key": attackerKey } },
	);
	assert.equal(foreignMembership.status, 403);

	const noConsent = await h.app.request(
		`${h.base}/federation/join?clientId=victim-client`,
		{
			method: "POST",
			headers: { "x-api-key": ownerKey, "Content-Type": "application/json" },
			body: JSON.stringify({ tier: "contributor" }),
		},
	);
	assert.equal(noConsent.status, 422);

	const consented = await h.app.request(
		`${h.base}/federation/join?clientId=victim-client`,
		{
			method: "POST",
			headers: { "x-api-key": ownerKey, "Content-Type": "application/json" },
			body: JSON.stringify({
				tier: "contributor",
				dataShareConsent: true,
			}),
		},
	);
	assert.equal(consented.status, 200);
});

test("console ignores query clientId without API-key ownership", async (t) => {
	const h = await createHarness();
	t.after(h.close);
	const ownerKey = await h.registerUser("console-owner@test.local");
	await h.registerProxy(ownerKey, "console-victim");

	const res = await h.app.request(`${h.base}/console?clientId=console-victim`);
	assert.equal(res.status, 200);
	const html = await res.text();
	assert.ok(!html.includes("console-victim"));
	assert.ok(html.includes("Connect a client to see live posture"));
});
