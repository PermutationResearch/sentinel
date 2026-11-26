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

// The hosted Research MCP service is a stand-in at the `fetch` boundary: it
// publishes a price-class table and answers tool calls. Credits and desk
// tokens use the memory stores.

const UPSTREAM = {
	url: "https://research-mcp.test/mcp",
	secret: "gateway-secret-not-real-0123456789abcdef",
};
const LOOKUP = 50_000;
const RUN = 400_000;
const CLASSES = {
	load_tools: "free",
	call_tool: "free",
	get_trading_halts: "lookup",
	search_bitcoin_chain_metrics: "lookup",
	save_threshold_experiment: "run",
	list_threshold_experiments: "free",
};

type Sent = { url: string; headers: Headers; body: Record<string, unknown> };

async function harness(
	options: {
		balanceMicros?: number;
		allow?: boolean;
		lookup?: number | null;
		run?: number | null;
		runsPerAccount?: number;
		classTtlMs?: number;
		upstream?: typeof UPSTREAM | null;
		answer?: (sent: Sent) => Response | Promise<Response>;
	} = {},
) {
	const credits = memoryResearchCreditStore();
	const tokens = memoryResearchDeskTokenStore();
	const sent: Sent[] = [];
	const state = {
		classes: (): Response =>
			Response.json({
				jsonrpc: "2.0",
				id: "classes",
				result: { classes: CLASSES },
			}),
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
			options.lookup === null ? undefined : (options.lookup ?? LOOKUP),
		runPriceMicros: options.run === null ? undefined : (options.run ?? RUN),
		runsPerAccount: options.runsPerAccount,
		classTtlMs: options.classTtlMs,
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
			return s.body.method === "research/tool_classes"
				? state.classes()
				: state.answer(s);
		},
	});
	const app = new Hono<HonoEnv>();
	app.route("/", router);
	const userId = "user-1";
	if (options.balanceMicros !== 0)
		await credits.purchase(
			userId,
			options.balanceMicros ?? 2_000_000,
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
	const calls = () =>
		sent.filter((s) => s.body.method !== "research/tool_classes");
	return {
		credits,
		tokens,
		sent,
		calls,
		state,
		userId,
		token,
		tokenId,
		post,
		call,
	};
}

test("a lookup goes to the service with the gateway secret and the account, never the customer's key, and is charged", async () => {
	const h = await harness();
	const reply = await h.call("get_trading_halts");
	assert.equal(reply.status, 200);
	assert.equal((await reply.json()).result.structuredContent.ok, true);
	assert.equal(reply.headers.get("x-research-charge-micros"), String(LOOKUP));
	const [s] = h.calls();
	assert.equal(s.url, UPSTREAM.url);
	assert.equal(s.headers.get("authorization"), `Bearer ${UPSTREAM.secret}`);
	assert.equal(s.headers.get("x-research-account"), h.userId);
	for (const [, value] of s.headers)
		assert.ok(
			!value.includes(h.token),
			"the customer's key never reaches the service",
		);
	assert.equal(
		(await h.credits.balance(h.userId)).balanceMicros,
		2_000_000 - LOOKUP,
	);
	const [charge] = await h.credits.history(h.userId, 1);
	assert.deepEqual(charge.detail, {
		kind: "research_mcp",
		tool: "get_trading_halts",
		class: "lookup",
	});
});

test("a research run is charged the run price", async () => {
	const h = await harness();
	const reply = await h.call("save_threshold_experiment", {
		product: "free_crypto",
	});
	assert.equal(reply.headers.get("x-research-charge-micros"), String(RUN));
	const [charge] = await h.credits.history(h.userId, 1);
	assert.deepEqual(charge.detail, {
		kind: "research_mcp",
		tool: "save_threshold_experiment",
		class: "run",
	});
});

test("listing, loading, the account's own saved work and protocol messages cost nothing", async () => {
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
		{
			jsonrpc: "2.0",
			id: 4,
			method: "tools/call",
			params: { name: "list_threshold_experiments", arguments: {} },
		},
	])
		assert.equal((await h.post(body)).status, 200);
	assert.equal(
		(await h.post({ jsonrpc: "2.0", method: "notifications/initialized" }))
			.status,
		202,
	);
	assert.equal(h.calls().length, 5);
	assert.equal((await h.credits.balance(h.userId)).balanceMicros, 2_000_000);
	assert.equal(
		(await h.credits.history(h.userId, 10)).length,
		1,
		"only the purchase",
	);
});

test("call_tool costs what the tool it runs costs, and the ledger names that tool", async () => {
	const h = await harness();
	await h.call("call_tool", {
		name: "search_bitcoin_chain_metrics",
		arguments: { query: "supply" },
	});
	await h.call("call_tool", {
		name: "save_threshold_experiment",
		arguments: {},
	});
	const [run, lookup] = await h.credits.history(h.userId, 2);
	assert.deepEqual(lookup.detail, {
		kind: "research_mcp",
		tool: "call_tool",
		class: "lookup",
		runs: "search_bitcoin_chain_metrics",
	});
	assert.equal(lookup.amountMicros, -LOOKUP);
	assert.deepEqual(run.detail, {
		kind: "research_mcp",
		tool: "call_tool",
		class: "run",
		runs: "save_threshold_experiment",
	});
	assert.equal(run.amountMicros, -RUN);
});

test("without a run price, runs are refused with a readable error and cost nothing", async () => {
	const h = await harness({ run: null });
	const reply = await h.call("save_threshold_experiment");
	const body = await reply.json();
	assert.equal(body.result.isError, true);
	assert.match(
		body.result.content[0].text,
		/Research runs are not available yet/,
	);
	assert.equal(h.calls().length, 0);
	assert.equal(
		(await h.call("get_trading_halts")).status,
		200,
		"lookups still work",
	);
});

test("an account has at most its run limit going at once, and a finished run frees its place", async () => {
	let finish: () => void = () => undefined;
	const done = (s: Sent) =>
		Response.json({
			jsonrpc: "2.0",
			id: s.body.id,
			result: { content: [], isError: false },
		});
	// Only the first run is held open; any later call answers at once, so a broken limit fails fast instead of hanging.
	let held = false;
	const h = await harness({
		runsPerAccount: 1,
		answer: (s) => {
			if (held) return done(s);
			held = true;
			return new Promise<Response>((resolve) => {
				finish = () => resolve(done(s));
			});
		},
	});
	const first = h.call("save_threshold_experiment");
	while (h.calls().length === 0) await new Promise((r) => setImmediate(r));
	const second = await (await h.call("save_threshold_experiment")).json();
	assert.equal(second.result.isError, true);
	assert.match(
		second.result.content[0].text,
		/1 research runs are already going/,
	);
	assert.equal(h.calls().length, 1, "the second run was not sent");
	finish();
	assert.equal((await first).status, 200);
	assert.equal(
		(await (await h.call("save_threshold_experiment")).json()).result.isError,
		false,
	);
});

test("the class table is read once and reused; a failed refresh keeps the last good one; none at all is 503", async () => {
	const h = await harness({ classTtlMs: 60_000 });
	await h.call("get_trading_halts");
	await h.call("get_trading_halts");
	assert.equal(
		h.sent.filter((s) => s.body.method === "research/tool_classes").length,
		1,
	);

	const stale = await harness({ classTtlMs: 0 });
	await stale.call("save_threshold_experiment");
	stale.state.classes = () => new Response("down", { status: 503 });
	const again = await stale.call("save_threshold_experiment");
	assert.equal(
		again.headers.get("x-research-charge-micros"),
		String(RUN),
		"the last good table still prices the run",
	);

	const none = await harness();
	none.state.classes = () => {
		throw new TypeError("fetch failed");
	};
	assert.equal((await none.call("get_trading_halts")).status, 503);
	assert.equal(none.calls().length, 0);
});

test("an account without enough credit gets a tool error naming where to top up, and nothing is sent", async () => {
	const h = await harness({ balanceMicros: LOOKUP - 1 });
	const body = await (await h.call("get_trading_halts")).json();
	assert.equal(body.id, 7);
	assert.equal(body.result.isError, true);
	assert.match(
		body.result.content[0].text,
		/Out of Research Chat credits\. Top up at https:\/\/sentinel\.test/,
	);
	assert.equal(h.calls().length, 0);
});

test("a run past the balance is refused, sends nothing and gives back its run place", async () => {
	const h = await harness({ balanceMicros: RUN - 1, runsPerAccount: 1 });
	for (const attempt of [1, 2]) {
		const body = await (await h.call("save_threshold_experiment")).json();
		assert.equal(body.result.isError, true, `run ${attempt} refused`);
		assert.match(
			body.result.content[0].text,
			/Out of Research Chat credits/,
			`run ${attempt} is refused for credit, not for a run place`,
		);
	}
	assert.equal(h.calls().length, 0, "no run was sent");
	const lookup = await (await h.call("get_trading_halts")).json();
	assert.equal(
		lookup.result.isError,
		false,
		"a lookup the balance covers still runs",
	);
});

test("a call that fails is not charged, whatever way it fails", async () => {
	const h = await harness({
		answer: (s) =>
			Response.json({
				jsonrpc: "2.0",
				id: s.body.id,
				result: {
					content: [{ type: "text", text: "no answer" }],
					isError: true,
				},
			}),
	});
	await h.call("get_trading_halts");
	await h.call("save_threshold_experiment");
	h.state.answer = (s) =>
		Response.json({
			jsonrpc: "2.0",
			id: s.body.id,
			error: { code: -32602, message: "unknown tool" },
		});
	await h.call("no_such_tool");
	h.state.answer = () => {
		throw new TypeError("fetch failed");
	};
	assert.equal((await h.call("get_trading_halts")).status, 502);
	h.state.answer = () => new Response("down", { status: 503 });
	assert.equal((await h.call("get_trading_halts")).status, 503);
	assert.deepEqual(await h.credits.balance(h.userId), {
		balanceMicros: 2_000_000,
		heldMicros: 0,
		availableMicros: 2_000_000,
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

test("without the service or a lookup price the gateway answers 503, and only POST is served", async () => {
	assert.equal(
		(await (await harness({ upstream: null })).call("get_trading_halts"))
			.status,
		503,
	);
	assert.equal(
		(await (await harness({ lookup: null })).call("get_trading_halts")).status,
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

test("the service's address must be https unless it is on this machine, and the settings read as documented", () => {
	const deps = (url: string, secret = UPSTREAM.secret) => ({
		credits: memoryResearchCreditStore(),
		tokens: memoryResearchDeskTokenStore(),
		upstream: { url, secret },
		lookupPriceMicros: LOOKUP,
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
	assert.throws(
		() =>
			createResearchMcpRouter({
				...deps("http://127.0.0.1:8132/mcp"),
				runPriceMicros: 0,
			}),
		/run price/,
	);
	assert.deepEqual(
		researchMcpSettingsFromEnv({
			RESEARCH_MCP_UPSTREAM_URL: "http://127.0.0.1:8132/mcp",
			RESEARCH_MCP_GATEWAY_SECRET: UPSTREAM.secret,
			RESEARCH_MCP_LOOKUP_PRICE_MICROS: "50000",
			RESEARCH_MCP_RUN_PRICE_MICROS: "400000",
		}),
		{
			upstream: { url: "http://127.0.0.1:8132/mcp", secret: UPSTREAM.secret },
			lookupPriceMicros: 50_000,
			runPriceMicros: 400_000,
			runsPerAccount: 2,
			callsPerMinute: 60,
			timeoutMs: 120_000,
		},
	);
	const unset = researchMcpSettingsFromEnv({});
	assert.equal(
		unset.lookupPriceMicros,
		undefined,
		"no lookup price until one is set",
	);
	assert.equal(
		unset.runPriceMicros,
		undefined,
		"no run price until one is set",
	);
});
