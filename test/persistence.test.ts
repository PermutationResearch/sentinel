import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

type ProxyStoreModule = typeof import("../src/proxy-store.js");
type StoreModule = typeof import("../src/store.js");

function freshImport(path: string) {
	return import(`${path}?t=${Date.now()}_${Math.random()}`);
}

test("proxy store persists registered clients across reloads", async () => {
	const dir = mkdtempSync(join(tmpdir(), "rep-proxy-"));
	try {
		process.env.DATA_DIR = dir;
		process.env.PROXY_DB_FILE = join(dir, "proxy.json");
		const mod1 = (await freshImport(
			"../src/proxy-store.ts",
		)) as ProxyStoreModule;
		mod1.registerProxyClient({
			clientId: "client-a",
			name: "Client A",
			targetBaseUrl: "https://example.com",
			authHeader: "Authorization",
			authValue: "Bearer secret",
			promptFields: ["prompt"],
			blockOnFlag: true,
			contacts: [],
			registeredBy: "rep_key_a",
		});

		const mod2 = (await freshImport(
			"../src/proxy-store.ts",
		)) as ProxyStoreModule;
		const client = mod2.getProxyClient("client-a");
		assert.ok(client);
		assert.equal(client.clientId, "client-a");
	} finally {
		rmSync(dir, { recursive: true, force: true });
		delete process.env.DATA_DIR;
		delete process.env.PROXY_DB_FILE;
	}
});

test("user store persists users across reloads", async () => {
	const dir = mkdtempSync(join(tmpdir(), "rep-user-"));
	try {
		process.env.DATA_DIR = dir;
		process.env.USER_DB_FILE = join(dir, "users.json");
		process.env.USER_STORE_ENCRYPTION_KEY = "persistence-test-key";
		const store1 = (await freshImport("../src/store.ts")) as StoreModule;
		const created = store1.createEmailUser("client@example.com");
		const apiKey = created.apiKey;

		const store2 = (await freshImport("../src/store.ts")) as StoreModule;
		const loaded = store2.getUserByKey(apiKey);
		assert.ok(loaded);
		assert.equal(loaded.email, "client@example.com");

		// API keys must be encrypted at rest — the plaintext key never touches disk.
		const raw = readFileSync(join(dir, "users.json"), "utf8");
		assert.ok(!raw.includes(apiKey), "plaintext API key found in users.json");
		assert.ok(
			raw.includes("encv1:"),
			"expected encrypted secret fields on disk",
		);
	} finally {
		rmSync(dir, { recursive: true, force: true });
		delete process.env.DATA_DIR;
		delete process.env.USER_DB_FILE;
		delete process.env.USER_STORE_ENCRYPTION_KEY;
	}
});
