import assert from "node:assert/strict";
import { randomBytes, randomUUID } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";
import { Hono } from "hono";
import { createChatAllowance } from "../src/chat-allowance.js";
import { chatAppHtml } from "../src/chat-app/page.js";
import * as phalaBundle from "../src/chat-app/phala-bundle.generated.js";
import * as tinfoilBundle from "../src/chat-app/secure-bundle.generated.js";
import { freeChatRelayFromEnv } from "../src/chat-provider.js";
import {
	allowedEnclaveOrigin,
	createChatRelayRouter,
} from "../src/routes/chat-relay.js";
import type { HonoEnv } from "../src/types.js";
import type { User } from "../src/user-types.js";

// The enclave is a stand-in at the `fetch` boundary. These tests cover the
// relay's own rules; they do not decrypt anything, because the relay cannot.

const PROVIDER = {
	kind: "tinfoil" as const,
	apiKey: "operator-key",
	model: "deepseek-v4-1-flash",
	attestationUrl: "https://atc.provider.test/attestation",
	enclaveDomain: "provider.test",
};
const KEY = "ab".repeat(32);
const NONCE = "cd".repeat(32);

type Call = { url: string; headers: Headers; body: Uint8Array; method: string };

function harness(
	options: { limit?: number; provider?: typeof PROVIDER | null } = {},
) {
	const calls: Call[] = [];
	const state: { reply: () => Response | Promise<Response> } = {
		reply: () =>
			new Response(new Uint8Array([9, 8, 7]), {
				headers: {
					"content-type": "text/event-stream",
					"ehbp-response-nonce": NONCE,
				},
			}),
	};
	const router = createChatRelayRouter({
		allowance: createChatAllowance({
			limit: options.limit ?? 3,
			windowMs: 60_000,
		}),
		provider:
			options.provider === null ? undefined : (options.provider ?? PROVIDER),
		maxOutputTokens: 512,
		maxRequestBytes: 4000,
		fetchImpl: async (input, init) => {
			calls.push({
				url: String(input),
				method: init?.method ?? "GET",
				headers: new Headers(init?.headers),
				body: new Uint8Array((init?.body as Uint8Array | undefined) ?? []),
			});
			return state.reply();
		},
	});
	const app = new Hono<HonoEnv>();
	app.use("*", async (c, next) => {
		const id = c.req.header("x-test-user");
		if (id) c.set("user", { id } as User);
		await next();
	});
	app.route("/", router);
	const user = `user-${randomUUID()}`;
	const send = (
		body: BodyInit,
		headers: Record<string, string> = {},
		as: string | null = user,
	) =>
		app.request("/v1/chat/completions", {
			method: "POST",
			headers: {
				"content-type": "application/json",
				"ehbp-encapsulated-key": KEY,
				"x-tinfoil-enclave-url": "https://inference.provider.test",
				...(as ? { "x-test-user": as } : {}),
				...headers,
			},
			body,
		});
	return { app, calls, state, user, send };
}

test("the relay forwards the encrypted bytes untouched and sets the cost limits itself", async () => {
	const h = harness();
	const sealed = randomBytes(300);
	const response = await h.send(sealed, {
		accept: "text/event-stream",
		cookie: "session=secret",
		authorization: "Bearer callers-own-token",
		"x-tinfoil-model": "kimi-k3-1-pro",
		"x-tinfoil-max-output-tokens": "999999",
		"x-tinfoil-completion-count": "8",
	});
	assert.equal(response.status, 200);
	assert.deepEqual(
		new Uint8Array(await response.arrayBuffer()),
		new Uint8Array([9, 8, 7]),
		"the encrypted reply comes back as it arrived",
	);
	assert.equal(response.headers.get("ehbp-response-nonce"), NONCE);
	assert.equal(response.headers.get("content-type"), "text/event-stream");
	assert.equal(response.headers.get("cache-control"), "no-store");
	assert.equal(response.headers.get("X-Free-Prompts-Remaining"), "2");

	const [call] = h.calls;
	assert.equal(call.url, "https://inference.provider.test/v1/chat/completions");
	assert.equal(call.method, "POST");
	assert.deepEqual(call.body, new Uint8Array(sealed), "byte for byte");
	assert.equal(call.headers.get("ehbp-encapsulated-key"), KEY);
	assert.equal(call.headers.get("authorization"), "Bearer operator-key");
	assert.equal(call.headers.get("accept"), "text/event-stream");
	// The caller's wishes are replaced; the enclave enforces these.
	assert.equal(call.headers.get("x-tinfoil-model"), "deepseek-v4-1-flash");
	assert.equal(call.headers.get("x-tinfoil-max-output-tokens"), "512");
	assert.equal(call.headers.get("x-tinfoil-completion-count"), "1");
	assert.equal(call.headers.get("cookie"), null, "the session stays here");
});

test("the relay only calls enclaves on the provider's own domain", async () => {
	const origin = (header: string | undefined) =>
		allowedEnclaveOrigin(header, "provider.test");
	assert.equal(
		origin("https://inference.provider.test"),
		"https://inference.provider.test",
	);
	assert.equal(origin("https://provider.test/v1/x"), "https://provider.test");
	for (const refused of [
		undefined,
		"",
		"not a url",
		"http://inference.provider.test",
		"https://evil.test",
		"https://provider.test.evil.test",
		"https://evilprovider.test",
		"https://user:pass@inference.provider.test",
		"https://user@inference.provider.test",
		"https://:pass@inference.provider.test",
		"https://inference.provider.test:8443",
	])
		assert.equal(origin(refused), undefined, String(refused));

	const h = harness();
	const refused = await h.send(randomBytes(64), {
		"x-tinfoil-enclave-url": "https://evil.test",
	});
	assert.equal(refused.status, 400);
	assert.equal(h.calls.length, 0, "the operator's key went nowhere");
});

test("a request that is not encrypted is refused", async () => {
	const h = harness();
	const plain = JSON.stringify({ messages: [{ role: "user", content: "hi" }] });
	for (const headers of [
		{ "ehbp-encapsulated-key": "" },
		{ "ehbp-encapsulated-key": "abc" },
		{ "ehbp-encapsulated-key": "ZZ".repeat(32) },
	])
		assert.equal((await h.send(plain, headers)).status, 400);
	assert.equal((await h.send(new Uint8Array(0))).status, 400, "empty body");
	assert.equal((await h.send(randomBytes(5000))).status, 413);
	assert.equal((await h.send(randomBytes(64), {}, null)).status, 403);
	assert.equal(h.calls.length, 0);

	// A reply the enclave did not encrypt is not handed on either.
	h.state.reply = () => Response.json({ choices: [] });
	const unsealed = await h.send(randomBytes(64));
	assert.equal(unsealed.status, 502);
	assert.equal((await unsealed.json()).error.includes("not encrypted"), true);
});

test("the allowance counts answered prompts only, across refusals and failures", async () => {
	const h = harness({ limit: 2 });
	const remaining = async () =>
		(await h.send(randomBytes(64))).headers.get("X-Free-Prompts-Remaining");

	h.state.reply = () => {
		throw new Error("connect ECONNREFUSED");
	};
	assert.equal((await h.send(randomBytes(64))).status, 502);
	h.state.reply = () =>
		Response.json(
			{ error: "Spend limit reached for this API key" },
			{ status: 429 },
		);
	const failed = await h.send(randomBytes(64));
	assert.equal(failed.status, 502);
	assert.doesNotMatch(await failed.text(), /Spend limit/);

	h.state.reply = () =>
		new Response(new Uint8Array([1]), {
			headers: { "ehbp-response-nonce": NONCE },
		});
	assert.equal(await remaining(), "1", "the two failures cost nothing");
	assert.equal(await remaining(), "0");
	const refused = await h.send(randomBytes(64));
	assert.equal(refused.status, 429);
	assert.ok(Number(refused.headers.get("Retry-After")) > 0);
	assert.equal(h.calls.length, 4, "a refused prompt is never forwarded");
});

test("errors the browser must see are passed back, and nothing else", async () => {
	const h = harness();
	// Key rotation: the browser has to see this to verify again and retry.
	const problem = JSON.stringify({
		type: "urn:ietf:params:ehbp:error:key-config",
		title: "key configuration mismatch",
	});
	h.state.reply = () =>
		new Response(problem, {
			status: 422,
			headers: { "content-type": "application/problem+json" },
		});
	const rotated = await h.send(randomBytes(64));
	assert.equal(rotated.status, 422);
	assert.equal(rotated.headers.get("content-type"), "application/problem+json");
	assert.equal(await rotated.text(), problem);

	// An encrypted error is readable only by the person who asked.
	h.state.reply = () =>
		new Response(new Uint8Array([4, 4]), {
			status: 400,
			headers: { "ehbp-response-nonce": NONCE },
		});
	const sealedError = await h.send(randomBytes(64));
	assert.equal(sealedError.status, 400);
	assert.equal(sealedError.headers.get("ehbp-response-nonce"), NONCE);
	assert.deepEqual(
		new Uint8Array(await sealedError.arrayBuffer()),
		new Uint8Array([4, 4]),
	);

	h.state.reply = () =>
		new Response("x", { headers: { "ehbp-response-nonce": NONCE } });
	assert.equal(
		(await h.send(randomBytes(64))).headers.get("X-Free-Prompts-Remaining"),
		"2",
		"none of those errors used a prompt",
	);
});

test("the evidence route passes the public bundle through without credentials", async () => {
	const h = harness();
	h.state.reply = () => Response.json({ domain: "inference.provider.test" });
	const response = await h.app.request("/attestation", {
		headers: { cookie: "session=secret", "x-test-user": h.user },
	});
	assert.equal(response.status, 200);
	assert.equal(response.headers.get("cache-control"), "no-store");
	assert.deepEqual(await response.json(), {
		domain: "inference.provider.test",
	});
	const [call] = h.calls;
	assert.equal(call.url, "https://atc.provider.test/attestation");
	assert.equal(call.headers.get("authorization"), null, "no operator key");
	assert.equal(call.headers.get("cookie"), null, "no caller cookie");

	h.state.reply = () => new Response("down", { status: 503 });
	assert.equal((await h.app.request("/attestation")).status, 502);

	const off = harness({ provider: null });
	assert.equal((await off.app.request("/attestation")).status, 503);
	assert.equal((await off.send(randomBytes(64))).status, 503);
	assert.throws(
		() =>
			createChatRelayRouter({
				allowance: createChatAllowance({ limit: 1, windowMs: 1000 }),
				provider: {
					...PROVIDER,
					attestationUrl: "http://atc.provider.test/attestation",
				},
				maxOutputTokens: 1,
				maxRequestBytes: 1,
			}),
		/HTTPS/,
	);
});

test("encrypted chat is on for Tinfoil and Phala, and needs the operator's key", () => {
	const key = { FREE_CHAT_UPSTREAM_API_KEY: " operator-key " };
	assert.deepEqual(
		freeChatRelayFromEnv({ ...key, FREE_CHAT_PROVIDER: "Tinfoil" }),
		{
			kind: "tinfoil",
			apiKey: "operator-key",
			model: "deepseek-v4-1-flash",
			attestationUrl: "https://atc.tinfoil.sh/attestation",
			enclaveDomain: "tinfoil.sh",
		},
	);
	assert.deepEqual(
		freeChatRelayFromEnv({ ...key, FREE_CHAT_PROVIDER: "phala" }),
		{
			kind: "phala",
			apiKey: "operator-key",
			model: "phala/deepseek-v4.1-flash-1017-uncensored",
			baseUrl: "https://inference.phala.com/v1",
			pccsUrl: "https://pccs.phala.network",
		},
	);
	assert.equal(
		freeChatRelayFromEnv({
			...key,
			FREE_CHAT_PROVIDER: "tinfoil",
			FREE_CHAT_MODEL: "gemma4-31b",
		})?.model,
		"gemma4-31b",
	);
	for (const provider of ["tinfoil", "phala"])
		assert.equal(
			freeChatRelayFromEnv({ FREE_CHAT_PROVIDER: provider }),
			undefined,
			`${provider} without a key`,
		);
	// No documented way to relay chats unread, so these stay on the plain route.
	for (const provider of ["near", undefined])
		assert.equal(
			freeChatRelayFromEnv({ ...key, FREE_CHAT_PROVIDER: provider }),
			undefined,
			String(provider),
		);
});

test("the encrypted page loads the verification code and promises only what holds", () => {
	const base = { name: "Chat", prompts: 10, windowMs: 86_400_000 };
	const plain = chatAppHtml(base);
	const sealed = chatAppHtml({ ...base, encrypted: { model: 'deepseek"v4' } });
	const scripts = (html: string) =>
		[...html.matchAll(/<script\b[^>]*>/g)].map((tag) => tag[0]);
	assert.deepEqual(scripts(plain), ['<script src="/chat/app.js" defer>']);
	assert.deepEqual(scripts(sealed), [
		'<script src="/chat/secure.js" defer>',
		'<script src="/chat/app.js" defer>',
	]);
	assert.match(sealed, /data-encrypted="true" data-model="deepseek&quot;v4"/);
	assert.match(plain, /data-encrypted="false" data-model=""/);
	assert.doesNotMatch(
		plain,
		/without a key/,
		"not claimed when it is not true",
	);

	// The app (src/chat-app/ui) words its privacy claims from data-encrypted,
	// so each claim must sit behind that flag, in one place only.
	const app = readdirSync("src/chat-app/ui", {
		recursive: true,
		encoding: "utf8",
	})
		.filter((file) => /\.tsx?$/.test(file))
		.map((file) => readFileSync(join("src/chat-app/ui", file), "utf8"))
		.join("\n");
	for (const claim of ["without a key to read them", "stay encrypted"]) {
		assert.equal(
			app.split(claim).length - 1,
			1,
			`"${claim}" is said in one place`,
		);
		assert.match(
			app,
			new RegExp(`encrypted\\s*\\?\\s*"[^"]*${claim}`),
			`"${claim}" is said only when encryption is on`,
		);
	}
	assert.match(
		app,
		/privacy\.connection\.notChecked/,
		"the page shows what the hardware check left out",
	);
});

for (const [name, bundle] of [
	["tinfoil", tinfoilBundle],
	["phala", phalaBundle],
] as const) {
	test(`the committed ${name} bundle is a plain script that matches its recorded hash`, async () => {
		const { createHash } = await import("node:crypto");
		assert.equal(
			createHash("sha256").update(bundle.CHAT_SECURE_JS).digest("hex"),
			bundle.CHAT_SECURE_SHA256,
		);
		assert.doesNotThrow(() => new Function(bundle.CHAT_SECURE_JS));
		assert.doesNotMatch(
			bundle.CHAT_SECURE_JS,
			/WebAssembly|\beval\(|new Function\(/,
		);
		assert.match(bundle.CHAT_SECURE_JS, /ChatSecure/);
	});

	test(`the committed ${name} bundle is what the pinned packages build today`, async () => {
		const { readFileSync } = await import("node:fs");
		const { buildChatSecureModule, CHAT_SECURE_BUNDLES } = await import(
			"../scripts/build-chat-secure.js"
		);
		const committed = readFileSync(
			new URL(`../${CHAT_SECURE_BUNDLES[name].target}`, import.meta.url),
			"utf8",
		);
		assert.equal(
			await buildChatSecureModule(name),
			committed,
			"run: npx tsx scripts/build-chat-secure.ts",
		);
	});
}
