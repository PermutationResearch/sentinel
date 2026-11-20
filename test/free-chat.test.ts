import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { setTimeout as sleep } from "node:timers/promises";
import { Hono } from "hono";
import { createChatAllowance } from "../src/chat-allowance.js";
import {
	FREE_CHAT_PROVIDER_PRESETS,
	freeChatUpstreamFromEnv,
} from "../src/chat-provider.js";
import { createFreeChatRouter } from "../src/routes/free-chat.js";
import type { HonoEnv } from "../src/types.js";
import type { User } from "../src/user-types.js";

// The provider is a stand-in at the `fetch` boundary. Counters use the cache's
// in-process backend, so every test uses its own account ids.

const PROVIDER = {
	baseUrl: "https://provider.test/v1/",
	apiKey: "provider-test-key",
	model: "vendor/free-model",
};

type ProviderCall = {
	url: string;
	headers: Headers;
	body: Record<string, unknown>;
};

function harness(
	options: {
		limit?: number;
		windowMs?: number;
		provider?: typeof PROVIDER | null;
		reply?: () => Response | Promise<Response>;
	} = {},
) {
	const calls: ProviderCall[] = [];
	const state = {
		reply:
			options.reply ??
			(() =>
				Response.json({
					choices: [{ message: { role: "assistant", content: "Hello." } }],
				})),
	};
	const router = createFreeChatRouter({
		allowance: createChatAllowance({
			limit: options.limit ?? 3,
			windowMs: options.windowMs ?? 60_000,
		}),
		upstream:
			options.provider === null ? undefined : (options.provider ?? PROVIDER),
		maxOutputTokens: 64,
		maxRequestBytes: 2000,
		fetchImpl: async (input, init) => {
			calls.push({
				url: String(input),
				headers: new Headers(init?.headers),
				body: JSON.parse(String(init?.body)),
			});
			return state.reply();
		},
	});
	// Stands in for `requireApiKey`: the header names the signed-in account.
	const app = new Hono<HonoEnv>();
	app.use("*", async (c, next) => {
		const id = c.req.header("x-test-user");
		if (id) c.set("user", { id } as User);
		await next();
	});
	app.route("/", router);
	const user = `user-${randomUUID()}`;
	const send = (body: unknown, as: string | null = user) =>
		app.request("/chat/completions", {
			method: "POST",
			headers: {
				"content-type": "application/json",
				...(as ? { "x-test-user": as } : {}),
			},
			body: typeof body === "string" ? body : JSON.stringify(body),
		});
	const allowance = async (as = user) =>
		(
			await (
				await app.request("/allowance", { headers: { "x-test-user": as } })
			).json()
		).allowance;
	return { app, calls, state, user, send, allowance };
}

const PROMPT = { messages: [{ role: "user", content: "Say hello." }] };

test("a prompt reaches the provider with the operator's model and output cap", async () => {
	const h = harness();
	const response = await h.send({
		...PROMPT,
		model: "vendor/expensive-model",
		max_tokens: 1_000_000,
		max_completion_tokens: 1_000_000,
		n: 5,
		temperature: 0.2,
	});
	assert.equal(response.status, 200);
	assert.equal(
		(await response.json()).choices[0].message.content,
		"Hello.",
		"the provider's reply comes back unchanged",
	);
	assert.equal(response.headers.get("X-Free-Prompts-Limit"), "3");
	assert.equal(response.headers.get("X-Free-Prompts-Remaining"), "2");
	assert.equal(response.headers.get("cache-control"), "no-store");

	const [call] = h.calls;
	assert.equal(call.url, "https://provider.test/v1/chat/completions");
	assert.equal(call.headers.get("authorization"), "Bearer provider-test-key");
	assert.deepEqual(call.body, {
		messages: PROMPT.messages,
		temperature: 0.2,
		model: "vendor/free-model",
		max_tokens: 64,
	});

	await h.send({ ...PROMPT, max_tokens: 10 });
	assert.equal(h.calls[1].body.max_tokens, 10, "a smaller request is kept");
});

test("the allowance refuses prompts past the limit and says when it resets", async () => {
	const h = harness({ limit: 3 });
	const statuses = await Promise.all(
		Array.from({ length: 8 }, async () => (await h.send(PROMPT)).status),
	);
	assert.equal(statuses.filter((status) => status === 200).length, 3);
	assert.equal(statuses.filter((status) => status === 429).length, 5);
	assert.equal(h.calls.length, 3, "refused prompts never reach the provider");

	const refused = await h.send(PROMPT);
	assert.equal(refused.status, 429);
	const body = await refused.json();
	assert.equal(body.allowance.remaining, 0);
	assert.equal(body.allowance.used, 3);
	const resetIn = Date.parse(body.allowance.resetsAt) - Date.now();
	assert.ok(resetIn > 50_000 && resetIn <= 60_000, `resets in ${resetIn} ms`);
	const retryAfter = Number(refused.headers.get("Retry-After"));
	assert.ok(retryAfter >= 50 && retryAfter <= 60, `Retry-After ${retryAfter}`);
	assert.deepEqual(await h.allowance(), body.allowance);

	const other = `user-${randomUUID()}`;
	assert.equal((await h.send(PROMPT, other)).status, 200);
	assert.equal((await h.allowance(other)).used, 1, "accounts are separate");
});

test("the allowance starts again when its window closes", async () => {
	const h = harness({ limit: 2, windowMs: 200 });
	assert.deepEqual(await h.allowance(), {
		limit: 2,
		used: 0,
		remaining: 2,
		resetsAt: null,
	});
	await h.send(PROMPT);
	await h.send(PROMPT);
	assert.equal((await h.send(PROMPT)).status, 429);
	await sleep(260);
	assert.equal((await h.allowance()).used, 0);
	assert.equal((await h.send(PROMPT)).status, 200);
	assert.equal((await h.allowance()).remaining, 1);
});

test("a prompt the provider did not answer is not counted", async () => {
	const h = harness();
	h.state.reply = () => {
		throw new Error("connect ECONNREFUSED");
	};
	const unreachable = await h.send(PROMPT);
	assert.equal(unreachable.status, 502);

	h.state.reply = () =>
		Response.json(
			{ error: "account acct_operator over quota" },
			{ status: 429 },
		);
	const failing = await h.send(PROMPT);
	assert.equal(failing.status, 502);
	assert.doesNotMatch(
		await failing.text(),
		/acct_operator/,
		"the provider's message is not passed on",
	);

	h.state.reply = () =>
		Response.json({ error: "context too long" }, { status: 400 });
	assert.equal((await h.send(PROMPT)).status, 400);

	assert.equal((await h.allowance()).used, 0);
	assert.equal(h.calls.length, 3);
});

test("refusals do not use up a prompt that is later given back", async () => {
	const h = harness({ limit: 2 });
	await h.send(PROMPT);
	let providerFails = () => {};
	const held = new Promise<Response>((resolve) => {
		providerFails = () => resolve(new Response("down", { status: 503 }));
	});
	h.state.reply = () => held;
	const waiting = h.send(PROMPT);
	while (h.calls.length < 2) await sleep(5);
	h.state.reply = () => Response.json({ choices: [] });
	// The second prompt is counted and still waiting on the provider.
	assert.equal((await h.send(PROMPT)).status, 429);
	assert.equal((await h.send(PROMPT)).status, 429);
	providerFails();
	assert.equal((await waiting).status, 502);
	assert.equal((await h.allowance()).used, 1);

	assert.equal((await h.send(PROMPT)).status, 200, "the returned prompt works");
	assert.equal((await h.send(PROMPT)).status, 429);
});

test("a streamed reply is passed through", async () => {
	const events =
		'data: {"choices":[{"delta":{"content":"Hi"}}]}\n\ndata: [DONE]\n\n';
	const h = harness({
		reply: () =>
			new Response(events, {
				headers: { "content-type": "text/event-stream" },
			}),
	});
	const response = await h.send({ ...PROMPT, stream: true });
	assert.equal(response.status, 200);
	assert.equal(response.headers.get("content-type"), "text/event-stream");
	assert.equal(await response.text(), events);
	assert.equal(h.calls[0].headers.get("accept"), "text/event-stream");
	assert.equal(h.calls[0].body.stream, true);
});

test("requests that cannot be answered are refused without being counted", async () => {
	const h = harness();
	assert.equal((await h.send(PROMPT, null)).status, 403, "no account");
	assert.equal((await h.send("{not json")).status, 400);
	assert.equal((await h.send({ messages: [] })).status, 422);
	assert.equal((await h.send({ prompt: "hello" })).status, 422);
	const large = await h.send({
		messages: [{ role: "user", content: "x".repeat(3000) }],
	});
	assert.equal(large.status, 413);
	assert.equal(h.calls.length, 0);
	assert.equal((await h.allowance()).used, 0);

	const unconfigured = harness({ provider: null });
	assert.equal((await unconfigured.send(PROMPT)).status, 503);
	assert.equal((await unconfigured.app.request("/models")).status, 503);
	assert.equal((await unconfigured.allowance()).used, 0);

	const models = await (await h.app.request("/models")).json();
	assert.deepEqual(
		models.data.map((model: { id: string }) => model.id),
		["vendor/free-model"],
	);
});

test("the provider and the limits must be configured sensibly", () => {
	const allowance = createChatAllowance({ limit: 1, windowMs: 1000 });
	const router = (upstream: typeof PROVIDER, allowLoopbackHttp = false) =>
		createFreeChatRouter({
			allowance,
			upstream,
			maxOutputTokens: 64,
			maxRequestBytes: 2000,
			allowLoopbackHttp,
		});
	assert.throws(
		() => router({ ...PROVIDER, baseUrl: "http://provider.test/v1" }),
		/HTTPS/,
	);
	assert.throws(
		() => router({ ...PROVIDER, baseUrl: "http://127.0.0.1:9000/v1" }),
		/HTTPS/,
	);
	assert.throws(
		() =>
			router({ ...PROVIDER, baseUrl: "https://user:pass@provider.test/v1" }),
		/HTTPS/,
	);
	assert.throws(
		() => router({ ...PROVIDER, model: "" }),
		/API key and a model/,
	);
	router({ ...PROVIDER, baseUrl: "http://127.0.0.1:9000/v1" }, true);

	for (const limit of [0, 1.5, Number.NaN])
		assert.throws(
			() => createChatAllowance({ limit, windowMs: 1000 }),
			/positive whole number/,
		);
	assert.throws(
		() => createChatAllowance({ limit: 1, windowMs: 0 }),
		/positive whole number/,
	);
	assert.throws(
		() =>
			createFreeChatRouter({
				allowance,
				maxOutputTokens: 0,
				maxRequestBytes: 1,
			}),
		/positive whole number/,
	);
});

test("a provider preset supplies the address and model, and settings override it", () => {
	const key = { FREE_CHAT_UPSTREAM_API_KEY: " provider-key " };
	assert.deepEqual(
		freeChatUpstreamFromEnv({ ...key, FREE_CHAT_PROVIDER: "Tinfoil" }),
		{
			baseUrl: "https://inference.tinfoil.sh/v1",
			apiKey: "provider-key",
			model: "deepseek-v4-1-flash",
		},
	);
	for (const [name, preset] of Object.entries(FREE_CHAT_PROVIDER_PRESETS)) {
		const upstream = freeChatUpstreamFromEnv({
			...key,
			FREE_CHAT_PROVIDER: name,
		});
		assert.equal(upstream?.baseUrl, preset.baseUrl);
		assert.match(preset.baseUrl, /^https:\/\/[^/]+\/v1$/);
		assert.match(preset.model, /deepseek.*v4[.-]1.*flash/i, name);
		// Each preset must be accepted by the route's own address check.
		createFreeChatRouter({
			allowance: createChatAllowance({ limit: 1, windowMs: 1000 }),
			upstream,
			maxOutputTokens: 64,
			maxRequestBytes: 2000,
		});
	}
	assert.deepEqual(
		freeChatUpstreamFromEnv({
			...key,
			FREE_CHAT_PROVIDER: "phala",
			FREE_CHAT_MODEL: "other/model",
		}),
		{
			baseUrl: "https://inference.phala.com/v1",
			apiKey: "provider-key",
			model: "other/model",
		},
	);
	assert.equal(
		freeChatUpstreamFromEnv({ FREE_CHAT_PROVIDER: "near" }),
		undefined,
		"no key, no chat",
	);
	assert.equal(freeChatUpstreamFromEnv({ ...key }), undefined);
	assert.throws(
		() => freeChatUpstreamFromEnv({ ...key, FREE_CHAT_PROVIDER: "tinfoyl" }),
		/must be one of: tinfoil, phala, near/,
	);
});

// ─── Through the real application ────────────────────────────────────────────

test("the application serves chat to signed-up accounts within the allowance", async () => {
	const dir = mkdtempSync(join(tmpdir(), "free-chat-"));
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
		// Set explicitly so a developer's .env cannot switch the provider.
		FREE_CHAT_PROVIDER: "",
		FREE_CHAT_UPSTREAM_BASE_URL: "https://provider.test/v1",
		FREE_CHAT_UPSTREAM_API_KEY: "provider-test-key",
		FREE_CHAT_MODEL: "vendor/free-model",
		FREE_CHAT_PROMPTS: "2",
	};
	Object.assign(process.env, environment);
	const forwarded: Record<string, unknown>[] = [];
	const realFetch = globalThis.fetch;
	globalThis.fetch = async (input, init) => {
		if (!String(input).startsWith("https://provider.test/"))
			return realFetch(input, init);
		forwarded.push(JSON.parse(String(init?.body)));
		return Response.json({
			choices: [{ message: { role: "assistant", content: "Hello." } }],
		});
	};
	try {
		const { app } = (await import(
			`../src/index.ts?t=${Date.now()}`
		)) as typeof import("../src/index.js");
		const call = (path: string, apiKey: string | null, body?: unknown) =>
			app.request(`http://localhost:8000${path}`, {
				method: body === undefined ? "GET" : "POST",
				headers: {
					"Content-Type": "application/json",
					...(apiKey ? { "x-api-key": apiKey } : {}),
				},
				body: body === undefined ? undefined : JSON.stringify(body),
			});
		const registered = await call("/auth/register", null, {
			email: "free-chat@test.local",
		});
		assert.equal(registered.status, 201);
		const apiKey = (await registered.json()).apiKey as string;

		assert.equal(
			(await call("/chat/v1/chat/completions", null, PROMPT)).status,
			401,
		);
		assert.equal(
			(await call("/chat/v1/chat/completions", "test-admin", PROMPT)).status,
			403,
			"the admin key is not an account",
		);
		assert.equal(forwarded.length, 0);

		const first = await call("/chat/v1/chat/completions", apiKey, {
			...PROMPT,
			model: "vendor/expensive-model",
		});
		assert.equal(first.status, 200, await first.clone().text());
		assert.equal((await first.json()).choices[0].message.content, "Hello.");
		assert.equal(first.headers.get("X-Free-Prompts-Remaining"), "1");
		assert.equal(forwarded[0].model, "vendor/free-model");
		assert.equal(forwarded[0].max_tokens, 1024);

		const streamed = await app.request(
			"http://localhost:8000/chat/v1/chat/completions",
			{
				method: "POST",
				headers: {
					"Content-Type": "application/json",
					accept: "text/event-stream",
					"x-api-key": apiKey,
				},
				body: JSON.stringify({ ...PROMPT, stream: true }),
			},
		);
		assert.equal(streamed.status, 200, "a streamed reply may be asked for");
		const third = await call("/chat/v1/chat/completions", apiKey, PROMPT);
		assert.equal(third.status, 429);
		assert.equal(forwarded.length, 2);

		const allowance = (await (await call("/chat/v1/allowance", apiKey)).json())
			.allowance;
		assert.equal(allowance.limit, 2);
		assert.equal(allowance.remaining, 0);
		assert.ok(Date.parse(allowance.resetsAt) > Date.now());
		const models = await (await call("/chat/v1/models", apiKey)).json();
		assert.equal(models.data[0].id, "vendor/free-model");
	} finally {
		globalThis.fetch = realFetch;
		for (const name of Object.keys(environment)) delete process.env[name];
		rmSync(dir, { recursive: true, force: true });
	}
});
