import assert from "node:assert/strict";
import test from "node:test";
import { Hono } from "hono";
import { memoryResearchCreditStore } from "../src/research-credits.js";
import { memoryResearchDeskTokenStore } from "../src/research-desk-tokens.js";
import {
	createResearchMcpRouter,
	researchMcpSettingsFromEnv,
} from "../src/routes/research-mcp.js";
import type { HonoEnv } from "../src/types.js";

// The hosted Research MCP service is a stand-in at the `fetch` boundary;
// credits and desk tokens use the memory stores.

const UPSTREAM = {
	url: "https://research-mcp.test/mcp",
	secret: "gateway-secret-not-real-0123456789abcdef",
};
const PRICE = 50_000;

type Sent = { url: string; headers: Headers; body: Record<string, unknown> };

async function harness(
	options: {
		balanceMicros?: number;
		allow?: boolean;
		price?: number | null;
		upstream?: typeof UPSTREAM | null;
		answer?: (sent: Sent) => Response | Promise<Response>;
	} = {},
) {
	const credits = memoryResearchCreditStore();
	const tokens = memoryResearchDeskTokenStore();
	const sent: Sent[] = [];
	const state = {
		answer:
			options.answer ??
			((s: Sent) =>
				Response.json({
					jsonrpc: "2.0",
					id: s.body.id,
					result: {
						content: [{ type: "text", text: "{}" }],
						structuredContent: { ok: true },
						isError: false,
					},
				})),
	};
	const router = createResearchMcpRouter({
		credits,
		tokens,
		upstream:
			options.upstream === null ? undefined : (options.upstream ?? UPSTREAM),
		lookupPriceMicros:
			options.price === null ? undefined : (options.price ?? PRICE),
		allowCall: async () => options.allow ?? true,
		topUpUrl: "https://sentinel.test/research/v1/credits/checkout",
		maxRequestBytes: 10_000,
		fetchImpl: async (input, init) => {
			const s = {
				url: String(input),
				headers: new Headers(init?.headers),
				body: JSON.parse(String(init?.body)),
			};
			sent.push(s);
			return state.answer(s);
		},
	});
	const app = new Hono<HonoEnv>();
	app.route("/", router);
	const userId = "user-1";
	if (options.balanceMicros !== 0)
		await credits.purchase(
			userId,
			options.balanceMicros ?? 1_000_000,
			"cs_start",
		);
	const { id: tokenId, token } = await tokens.issue(userId);
	const post = (body: unknown, key: string | null = token) =>
		app.request("/", {
			method: "POST",
			headers: {
				"content-type": "application/json",
				accept: "application/json, text/event-stream",
				...(key === null ? {} : { authorization: `Bearer ${key}` }),
			},
			body: typeof body === "string" ? body : JSON.stringify(body),
		});
	const call = (name: string, args: Record<string, unknown> = {}, id = 7) =>
		post({
			jsonrpc: "2.0",
			id,
			method: "tools/call",
			params: { name, arguments: args },
		});
	return { credits, tokens, sent, state, userId, token, tokenId, post, call };
}

test("a tool call goes to the service with the gateway secret and the account, never the customer's key, and is charged", async () => {
	const h = await harness();
	const reply = await h.call("get_trading_halts");
	assert.equal(reply.status, 200);
	assert.equal((await reply.json()).result.structuredContent.ok, true);
	assert.equal(reply.headers.get("x-research-charge-micros"), String(PRICE));
	const [s] = h.sent;
	assert.equal(s.url, UPSTREAM.url);
	assert.equal(s.headers.get("authorization"), `Bearer ${UPSTREAM.secret}`);
	assert.equal(s.headers.get("x-research-account"), h.userId);
	for (const [, value] of s.headers)
		assert.ok(
			!value.includes(h.token),
			"the customer's key never reaches the service",
		);
	assert.deepEqual(await h.credits.balance(h.userId), {
		balanceMicros: 1_000_000 - PRICE,
		heldMicros: 0,
		availableMicros: 1_000_000 - PRICE,
	});
	const [charge] = await h.credits.history(h.userId, 1);
	assert.deepEqual(charge.detail, {
		kind: "research_mcp",
		tool: "get_trading_halts",
	});
});

test("listing, load_tools and protocol messages cost nothing", async () => {
	const h = await harness({
		answer: (s) =>
			s.body.id === undefined
				? new Response(null, { status: 202 })
				: Response.json({ jsonrpc: "2.0", id: s.body.id, result: {} }),
	});
	for (const body of [
		{ jsonrpc: "2.0", id: 1, method: "initialize", params: {} },
		{ jsonrpc: "2.0", id: 2, method: "tools/list" },
		{
			jsonrpc: "2.0",
			id: 3,
			method: "tools/call",
			params: { name: "load_tools", arguments: { groups: ["options"] } },
		},
	])
		assert.equal((await h.post(body)).status, 200);
	assert.equal(
		(await h.post({ jsonrpc: "2.0", method: "notifications/initialized" }))
			.status,
		202,
	);
	assert.equal(h.sent.length, 4);
	assert.equal((await h.credits.balance(h.userId)).balanceMicros, 1_000_000);
	assert.equal(
		(await h.credits.history(h.userId, 10)).length,
		1,
		"only the purchase",
	);
});

test("call_tool is charged, and the ledger names the tool it ran", async () => {
	const h = await harness();
	await h.call("call_tool", {
		name: "search_bitcoin_chain_metrics",
		arguments: { query: "supply" },
	});
	const [charge] = await h.credits.history(h.userId, 1);
	assert.deepEqual(charge.detail, {
		kind: "research_mcp",
		tool: "call_tool",
		runs: "search_bitcoin_chain_metrics",
	});
});

test("an account without enough credit gets a tool error naming where to top up, and nothing is sent", async () => {
	const h = await harness({ balanceMicros: PRICE - 1 });
	const reply = await h.call("get_trading_halts");
	assert.equal(reply.status, 200);
	const body = await reply.json();
	assert.equal(body.id, 7);
	assert.equal(body.result.isError, true);
	assert.match(
		body.result.content[0].text,
		/Out of Research Chat credits\. Top up at https:\/\/sentinel\.test/,
	);
	assert.equal(h.sent.length, 0);
});

test("a call that fails is not charged, whatever way it fails", async () => {
	const h = await harness({
		answer: (s) =>
			Response.json({
				jsonrpc: "2.0",
				id: s.body.id,
				result: {
					content: [{ type: "text", text: "the source did not answer" }],
					isError: true,
				},
			}),
	});
	assert.equal((await h.call("get_trading_halts")).status, 200);
	h.state.answer = (s) =>
		Response.json({
			jsonrpc: "2.0",
			id: s.body.id,
			error: { code: -32602, message: "unknown tool" },
		});
	assert.equal((await h.call("no_such_tool")).status, 200);
	h.state.answer = () => {
		throw new TypeError("fetch failed");
	};
	assert.equal((await h.call("get_trading_halts")).status, 502);
	h.state.answer = () => new Response("down", { status: 503 });
	assert.equal((await h.call("get_trading_halts")).status, 503);
	assert.deepEqual(await h.credits.balance(h.userId), {
		balanceMicros: 1_000_000,
		heldMicros: 0,
		availableMicros: 1_000_000,
	});
});

test("a missing, unknown or revoked key is refused with 401 and nothing is sent", async () => {
	const h = await harness();
	const missing = await h.post(
		{ jsonrpc: "2.0", id: 1, method: "tools/list" },
		null,
	);
	assert.equal(missing.status, 401);
	assert.match(missing.headers.get("www-authenticate") ?? "", /^Bearer /);
	assert.equal(
		(
			await h.post(
				{ jsonrpc: "2.0", id: 1, method: "tools/list" },
				"rdt_not-a-real-token-at-all-0123",
			)
		).status,
		401,
	);
	await h.tokens.revoke(h.userId, h.tokenId);
	assert.equal((await h.call("get_trading_halts")).status, 401);
	assert.equal(h.sent.length, 0);
});

test("past the per-account call limit nothing is sent or held", async () => {
	const h = await harness({ allow: false });
	const reply = await h.call("get_trading_halts");
	assert.equal(reply.status, 429);
	assert.equal(reply.headers.get("retry-after"), "60");
	assert.equal(h.sent.length, 0);
	assert.equal((await h.credits.balance(h.userId)).heldMicros, 0);
});

test("without the service or a price the gateway answers 503, and only POST is served", async () => {
	assert.equal(
		(await (await harness({ upstream: null })).call("get_trading_halts"))
			.status,
		503,
	);
	assert.equal(
		(await (await harness({ price: null })).call("get_trading_halts")).status,
		503,
	);
	const h = await harness();
	const app = new Hono<HonoEnv>();
	app.route(
		"/",
		createResearchMcpRouter({
			credits: h.credits,
			tokens: h.tokens,
			allowCall: async () => true,
			topUpUrl: "x",
			maxRequestBytes: 10,
		}),
	);
	const get = await app.request("/", { method: "GET" });
	assert.equal(get.status, 405);
	assert.equal(get.headers.get("allow"), "POST");
	assert.equal((await h.post("[1,2]")).status, 400, "no batches");
	assert.equal((await h.post("{not json")).status, 400);
});

test("the service's address must be https unless it is on this machine, and its secret must be long", () => {
	const deps = (url: string, secret = UPSTREAM.secret) => ({
		credits: memoryResearchCreditStore(),
		tokens: memoryResearchDeskTokenStore(),
		upstream: { url, secret },
		lookupPriceMicros: PRICE,
		allowCall: async () => true,
		topUpUrl: "x",
		maxRequestBytes: 10,
	});
	assert.throws(
		() => createResearchMcpRouter(deps("http://research-mcp.test/mcp")),
		/https/,
	);
	assert.doesNotThrow(() =>
		createResearchMcpRouter(deps("http://127.0.0.1:8132/mcp")),
	);
	assert.throws(
		() =>
			createResearchMcpRouter(deps("https://research-mcp.test/mcp", "short")),
		/secret/,
	);
	assert.deepEqual(
		researchMcpSettingsFromEnv({
			RESEARCH_MCP_UPSTREAM_URL: "http://127.0.0.1:8132/mcp",
			RESEARCH_MCP_GATEWAY_SECRET: UPSTREAM.secret,
			RESEARCH_MCP_LOOKUP_PRICE_MICROS: "50000",
		}),
		{
			upstream: { url: "http://127.0.0.1:8132/mcp", secret: UPSTREAM.secret },
			lookupPriceMicros: 50_000,
			callsPerMinute: 60,
			timeoutMs: 120_000,
		},
	);
	assert.equal(
		researchMcpSettingsFromEnv({}).lookupPriceMicros,
		undefined,
		"no price until one is set",
	);
});
