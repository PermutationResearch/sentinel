import assert from "node:assert/strict";
import test from "node:test";
import { Hono } from "hono";
import { memoryResearchCreditStore } from "../src/research-credits.js";
import { memoryResearchDeskTokenStore } from "../src/research-desk-tokens.js";
import { markupBasisPoints } from "../src/research-model-prices.js";
import { createResearchModelRouter } from "../src/routes/research-model.js";
import type { HonoEnv } from "../src/types.js";

// The providers are a stand-in at the `fetch` boundary; credits and desk tokens
// use the memory stores.

const OPERATOR_KEYS = {
	anthropic: "operator-anthropic-key",
	openai: "operator-openai-key",
	xai: "operator-xai-key",
};

type Call = { url: string; headers: Headers; body: Record<string, unknown> };

async function harness(
	options: {
		balanceMicros?: number;
		markupBps?: number | null;
		reply?: (call: Call) => Response | Promise<Response>;
	} = {},
) {
	const credits = memoryResearchCreditStore();
	const tokens = memoryResearchDeskTokenStore();
	const calls: Call[] = [];
	const state = {
		reply:
			options.reply ??
			(() =>
				Response.json({
					model: "claude-opus-5-5",
					content: [{ type: "text", text: "Hello." }],
					usage: { input_tokens: 1_000, output_tokens: 100 },
				})),
	};
	const router = createResearchModelRouter({
		credits,
		tokens,
		upstreams: {
			anthropic: {
				baseUrl: "https://provider.test/v1",
				apiKey: OPERATOR_KEYS.anthropic,
			},
			openai: {
				baseUrl: "https://openai.test/v1",
				apiKey: OPERATOR_KEYS.openai,
			},
			xai: { baseUrl: "https://xai.test/v1", apiKey: OPERATOR_KEYS.xai },
		},
		markupBps:
			options.markupBps === null
				? undefined
				: (options.markupBps ?? markupBasisPoints(1)),
		holdMicros: 250_000,
		maxRequestBytes: 100_000,
		maxOutputTokens: 32_000,
		topUpUrl: "https://sentinel.test/research/v1/credits/checkout",
		fetchImpl: async (input, init) => {
			const call = {
				url: String(input),
				headers: new Headers(init?.headers),
				body: JSON.parse(String(init?.body)),
			};
			calls.push(call);
			return state.reply(call);
		},
	});
	const app = new Hono<HonoEnv>();
	app.route("/", router);
	const userId = "user-1";
	if (options.balanceMicros !== 0)
		await credits.purchase(
			userId,
			options.balanceMicros ?? 5_000_000,
			"cs_start",
		);
	const { id: tokenId, token } = await tokens.issue(userId);
	const anthropic = (
		body: Record<string, unknown>,
		headers: Record<string, string> = {},
	) =>
		app.request("/anthropic/messages", {
			method: "POST",
			headers: {
				"content-type": "application/json",
				"x-api-key": token,
				"anthropic-version": "2026-10-21",
				...headers,
			},
			body: JSON.stringify(body),
		});
	const responses = (
		provider: "openai" | "xai",
		body: Record<string, unknown>,
		headers: Record<string, string> = {},
	) =>
		app.request(`/${provider}/responses`, {
			method: "POST",
			headers: {
				"content-type": "application/json",
				authorization: `Bearer ${token}`,
				...headers,
			},
			body: JSON.stringify(body),
		});
	return {
		credits,
		tokens,
		calls,
		state,
		userId,
		token,
		tokenId,
		anthropic,
		responses,
	};
}

const CLAUDE = {
	model: "claude-opus-5-5",
	max_tokens: 16_000,
	messages: [{ role: "user", content: "BTC funding today?" }],
};

test("a call goes out with the operator's key, never the desk token, and is charged from its usage", async () => {
	const h = await harness();
	const reply = await h.anthropic(CLAUDE, {
		"anthropic-beta": "server-side-fallback-2026-07-01",
	});
	assert.equal(reply.status, 200);
	assert.equal((await reply.json()).content[0].text, "Hello.");
	assert.equal(h.calls.length, 1);
	const [call] = h.calls;
	assert.equal(call.url, "https://provider.test/v1/messages");
	assert.equal(call.headers.get("x-api-key"), OPERATOR_KEYS.anthropic);
	assert.equal(call.headers.get("anthropic-version"), "2026-10-21");
	assert.equal(
		call.headers.get("anthropic-beta"),
		"server-side-fallback-2026-07-01",
	);
	for (const [, value] of call.headers)
		assert.ok(
			!value.includes(h.token),
			"the desk token must not reach the provider",
		);
	// 1,000 x 4 + 100 x 20 micro-dollars.
	assert.equal(reply.headers.get("x-research-charge-micros"), "6000");
	assert.deepEqual(await h.credits.balance(h.userId), {
		balanceMicros: 4_994_000,
		heldMicros: 0,
		availableMicros: 4_994_000,
	});
	const [charge] = await h.credits.history(h.userId, 1);
	assert.equal(charge.kind, "charge");
	assert.equal(charge.amountMicros, -6_000);
});

test("OpenAI and xAI calls carry the operator's key as a bearer token", async () => {
	const h = await harness({
		reply: (call) =>
			Response.json({
				model: call.body.model,
				output: [],
				usage: { input_tokens: 1_000, output_tokens: 100, total_tokens: 1_100 },
			}),
	});
	const openai = await h.responses("openai", {
		model: "gpt-6.2-sol",
		input: "hi",
	});
	const xai = await h.responses("xai", { model: "grok-4.7", input: "hi" });
	assert.equal(openai.status, 200);
	assert.equal(xai.status, 200);
	assert.equal(h.calls[0].url, "https://openai.test/v1/responses");
	assert.equal(
		h.calls[0].headers.get("authorization"),
		`Bearer ${OPERATOR_KEYS.openai}`,
	);
	assert.equal(h.calls[1].url, "https://xai.test/v1/responses");
	assert.equal(
		h.calls[1].headers.get("authorization"),
		`Bearer ${OPERATOR_KEYS.xai}`,
	);
	// 1,000 x 2 + 100 x 10, then 1,000 x 2 + 100 x 6.
	assert.equal(openai.headers.get("x-research-charge-micros"), "3000");
	assert.equal(xai.headers.get("x-research-charge-micros"), "2600");
	assert.equal(
		(await h.credits.balance(h.userId)).balanceMicros,
		5_000_000 - 5_600,
	);
});

test("an account without enough credit gets 402 and nothing is sent", async () => {
	const h = await harness({ balanceMicros: 100_000 });
	const reply = await h.anthropic(CLAUDE);
	assert.equal(reply.status, 402);
	const body = await reply.json();
	assert.equal(body.type, "error");
	assert.equal(body.error.type, "billing_error");
	assert.match(body.error.message, /Out of Research Chat credits/);
	assert.equal(h.calls.length, 0);
	const openai = await h.responses("openai", {
		model: "gpt-6.2-sol",
		input: "hi",
	});
	assert.equal(openai.status, 402);
	assert.equal((await openai.json()).error.type, "insufficient_quota");
	assert.equal(h.calls.length, 0);
});

test("a call the provider did not answer is not charged", async () => {
	const h = await harness({
		reply: () =>
			new Response("account acct_123 is over quota", { status: 500 }),
	});
	const failed = await h.anthropic(CLAUDE);
	assert.equal(failed.status, 502);
	assert.doesNotMatch(
		await failed.text(),
		/acct_123/,
		"the provider's own text is not passed on",
	);
	h.state.reply = () => {
		throw new TypeError("fetch failed");
	};
	assert.equal((await h.anthropic(CLAUDE)).status, 502);
	assert.deepEqual(await h.credits.balance(h.userId), {
		balanceMicros: 5_000_000,
		heldMicros: 0,
		availableMicros: 5_000_000,
	});
});

test("only what the price table can price is sent", async () => {
	const h = await harness();
	const refused = [
		await h.anthropic({ ...CLAUDE, model: "claude-unlisted" }),
		await h.anthropic({ ...CLAUDE, stream: true }),
		await h.anthropic({ ...CLAUDE, speed: "fast" }),
		await h.anthropic({
			...CLAUDE,
			tools: [{ type: "web_search_20260209", name: "web_search" }],
		}),
		await h.responses("openai", {
			model: "gpt-6.2-sol",
			input: "hi",
			service_tier: "priority",
		}),
		await h.responses("openai", {
			model: "gpt-6.2-sol",
			input: "hi",
			tools: [{ type: "web_search" }],
		}),
	];
	assert.deepEqual(
		refused.map((reply) => reply.status),
		[400, 400, 400, 400, 400, 400],
	);
	assert.equal(h.calls.length, 0);
	// Function tools are fine.
	const allowed = await h.anthropic({
		...CLAUDE,
		tools: [{ name: "get_series", input_schema: { type: "object" } }],
	});
	assert.equal(allowed.status, 200);
});

test("a missing, unknown or revoked desk token is refused", async () => {
	const h = await harness();
	assert.equal((await h.anthropic(CLAUDE, { "x-api-key": "" })).status, 401);
	assert.equal(
		(
			await h.anthropic(CLAUDE, {
				"x-api-key": "rdt_not-a-real-token-at-all-xyz",
			})
		).status,
		401,
	);
	assert.equal(await h.tokens.revoke(h.userId, h.tokenId), true);
	assert.equal((await h.anthropic(CLAUDE)).status, 401);
	assert.equal(h.calls.length, 0);
});

test("calls running at the same time cannot spend the same money", async () => {
	let answer: () => void = () => undefined;
	const h = await harness({
		balanceMicros: 400_000,
		reply: () =>
			new Promise<Response>((resolve) => {
				answer = () =>
					resolve(
						Response.json({
							model: "claude-opus-5-5",
							usage: { input_tokens: 10, output_tokens: 10 },
						}),
					);
			}),
	});
	const first = h.anthropic(CLAUDE);
	while (h.calls.length === 0) await new Promise((r) => setImmediate(r));
	const second = await h.anthropic(CLAUDE);
	assert.equal(
		second.status,
		402,
		"the first call's hold leaves too little for a second",
	);
	answer();
	assert.equal((await first).status, 200);
	assert.equal(h.calls.length, 1);
});

test("output is capped at the operator's limit", async () => {
	const h = await harness({
		reply: (call) =>
			Response.json({
				model: call.body.model,
				usage: { input_tokens: 1, output_tokens: 1, total_tokens: 2 },
			}),
	});
	await h.anthropic({ ...CLAUDE, max_tokens: 100_000 });
	await h.responses("openai", { model: "gpt-6.2-sol", input: "hi" });
	assert.equal(h.calls[0].body.max_tokens, 32_000);
	assert.equal(h.calls[1].body.max_output_tokens, 32_000);
});

test("a reply without usable usage is charged its hold", async () => {
	const h = await harness({
		reply: () => Response.json({ model: "claude-opus-5-5", content: [] }),
	});
	const reply = await h.anthropic(CLAUDE);
	assert.equal(reply.status, 200);
	assert.equal(reply.headers.get("x-research-charge-micros"), "250000");
	assert.equal((await h.credits.balance(h.userId)).balanceMicros, 4_750_000);
});

test("without a price markup every call answers 503 and nothing is sent", async () => {
	const h = await harness({ markupBps: null });
	assert.equal((await h.anthropic(CLAUDE)).status, 503);
	assert.equal(h.calls.length, 0);
});

test("a provider address must be HTTPS", () => {
	assert.throws(() =>
		createResearchModelRouter({
			credits: memoryResearchCreditStore(),
			tokens: memoryResearchDeskTokenStore(),
			upstreams: {
				anthropic: { baseUrl: "http://provider.test/v1", apiKey: "k" },
			},
			markupBps: 10_000,
			holdMicros: 250_000,
			maxRequestBytes: 1_000,
			maxOutputTokens: 1_000,
			topUpUrl: "x",
		}),
	);
});
