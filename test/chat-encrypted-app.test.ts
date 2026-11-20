import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

// Settings are read once per process, so the encrypted mode has its own file.

test("with Tinfoil as the provider the application only relays encrypted chats", async () => {
	const dir = mkdtempSync(join(tmpdir(), "chat-encrypted-"));
	const environment: Record<string, string> = {
		DATA_DIR: dir,
		DEV_MODE: "true",
		REPUTATION_BACKEND: "offchain",
		PRIVY_ENABLED: "false",
		REPORTS_ENABLED: "false",
		ADMIN_API_KEY: "test-admin",
		PORT: "8000",
		BASE_URL: "http://localhost:8000",
		USER_DB_FILE: join(dir, "users.json"),
		PROXY_DB_FILE: join(dir, "proxy-clients.json"),
		PROXY_TOKEN_DB_FILE: join(dir, "proxy-tokens.json"),
		REPORTING_DB_FILE: join(dir, "reporting.json"),
		REPUTATION_DB_FILE: join(dir, "reputation.json"),
		IDENTITY_RECORDS_FILE: join(dir, "identity-records.json"),
		FEEDBACK_RECORDS_FILE: join(dir, "feedback-records.json"),
		VALIDATION_RECORDS_FILE: join(dir, "validation-records.json"),
		TRUST_RECEIPTS_FILE: join(dir, "trust-receipts.json"),
		COMPLIANCE_AUDIT_FILE: join(dir, "compliance-audit.json"),
		CUSTODY_AUTHORITY_FILE: join(dir, "custody-authorities.json"),
		CUSTODY_GOVERNANCE_FILE: join(dir, "custody-governance.json"),
		FREE_CHAT_PROVIDER: "tinfoil",
		FREE_CHAT_MODEL: "",
		FREE_CHAT_UPSTREAM_API_KEY: "operator-key",
		FREE_CHAT_PROMPTS: "2",
	};
	Object.assign(process.env, environment);
	const outbound: { url: string; headers: Headers }[] = [];
	const realFetch = globalThis.fetch;
	globalThis.fetch = async (input, init) => {
		const url = String(input);
		if (!/^https:\/\/[^/]*tinfoil\.sh\//.test(url))
			return realFetch(input, init);
		outbound.push({ url, headers: new Headers(init?.headers) });
		return url === "https://atc.tinfoil.sh/attestation"
			? Response.json({ domain: "inference.tinfoil.sh" })
			: new Response(new Uint8Array([7, 7]), {
					headers: {
						"content-type": "text/event-stream",
						"ehbp-response-nonce": "cd".repeat(32),
					},
				});
	};
	try {
		const { app } = (await import(
			`../src/index.ts?t=${Date.now()}`
		)) as typeof import("../src/index.js");
		const request = (path: string, init: RequestInit = {}) =>
			app.request(`http://localhost:8000${path}`, init);
		const json = (body: unknown, headers: Record<string, string> = {}) => ({
			method: "POST",
			headers: { "Content-Type": "application/json", ...headers },
			body: JSON.stringify(body),
		});

		const page = await request("/chat");
		const html = await page.text();
		assert.match(
			html,
			/data-encrypted="true" data-model="deepseek-v4-1-flash"/,
		);
		assert.match(html, /<script src="\/chat\/secure\.js" defer>/);
		const policy = page.headers.get("content-security-policy") ?? "";
		assert.match(policy, /script-src 'self';/, "still no outside scripts");
		// Development only: without HTTPS the verifier fetches its evidence
		// from the provider, so that one address is allowed.
		assert.match(policy, /connect-src 'self' https:\/\/atc\.tinfoil\.sh;/);

		const bundle = await request("/chat/secure.js");
		assert.equal(bundle.status, 200);
		assert.match(bundle.headers.get("content-type") ?? "", /^text\/javascript/);
		const etag = bundle.headers.get("etag") ?? "";
		assert.match(etag, /^"[0-9a-f]{64}"$/);
		const cached = await request("/chat/secure.js", {
			headers: { "if-none-match": etag },
		});
		assert.equal(cached.status, 304, "an unchanged bundle is not re-sent");

		const evidence = await request("/chat/e2e/attestation");
		assert.equal(evidence.status, 200, "evidence is public");
		assert.deepEqual(await evidence.json(), { domain: "inference.tinfoil.sh" });

		const registered = await request(
			"/auth/register",
			json({ email: "sealed@test.local" }),
		);
		const apiKey = (await registered.json()).apiKey as string;
		const session = await request("/chat/session", json({ apiKey }));
		const cookie = (session.headers.get("set-cookie") ?? "").split(";")[0];
		const sealed = (headers: Record<string, string> = {}) =>
			request("/chat/e2e/v1/chat/completions", {
				method: "POST",
				headers: {
					"Content-Type": "application/json",
					// What the browser sends for a streamed reply.
					accept: "text/event-stream",
					"ehbp-encapsulated-key": "ab".repeat(32),
					"x-tinfoil-enclave-url": "https://inference.tinfoil.sh",
					...headers,
				},
				body: randomBytes(200),
			});

		assert.equal((await sealed()).status, 401, "no account, no relay");
		const relayed = await sealed({ cookie });
		assert.equal(relayed.status, 200, await relayed.clone().text());
		assert.equal(relayed.headers.get("ehbp-response-nonce"), "cd".repeat(32));
		assert.equal(relayed.headers.get("X-Free-Prompts-Remaining"), "1");
		const forwarded = outbound.at(-1);
		assert.equal(
			forwarded?.url,
			"https://inference.tinfoil.sh/v1/chat/completions",
		);
		assert.equal(
			forwarded?.headers.get("authorization"),
			"Bearer operator-key",
		);
		assert.equal(
			forwarded?.headers.get("x-tinfoil-model"),
			"deepseek-v4-1-flash",
		);
		assert.equal(forwarded?.headers.get("x-tinfoil-max-output-tokens"), "1024");

		// The route that would let this server read a prompt is switched off.
		const before = outbound.length;
		const plain = await request(
			"/chat/v1/chat/completions",
			json({ messages: [{ role: "user", content: "hi" }] }, { cookie }),
		);
		assert.equal(plain.status, 503);
		assert.match((await plain.json()).error, /only relays encrypted chats/);
		assert.equal(outbound.length, before, "nothing readable was forwarded");

		assert.equal((await sealed({ cookie })).status, 200);
		assert.equal(
			(await sealed({ cookie })).status,
			429,
			"one shared allowance",
		);
	} finally {
		globalThis.fetch = realFetch;
		for (const name of Object.keys(environment)) delete process.env[name];
		rmSync(dir, { recursive: true, force: true });
	}
});
