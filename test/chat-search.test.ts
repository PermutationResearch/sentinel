import assert from "node:assert/strict";
import test from "node:test";
import { Hono } from "hono";
import type { ChatGrant } from "../src/chat-allowance.js";
import { createChatSearchRouter } from "../src/routes/chat-search.js";
import type { HonoEnv } from "../src/types.js";
import type { User } from "../src/user-types.js";

// SearXNG, Brave and the allowance are stand-ins; these tests cover the
// route's own rules.

const SEARXNG = "http://searxng.internal:8080";
const BRAVE = "https://brave.example.test/res/v1/web/search";

function grant(allowed: boolean): ChatGrant {
	return {
		allowed,
		limit: 10,
		used: allowed ? 1 : 10,
		remaining: allowed ? 9 : 0,
		resetsAt: null,
		windowStart: 0,
	};
}

type Answer = () => Response;

function harness(
	options: {
		searxng?: Answer | null;
		brave?: Answer | null;
		allowed?: boolean;
	} = {},
) {
	const calls = {
		consumed: 0,
		refunded: 0,
		requests: [] as { url: URL; headers: Headers }[],
	};
	const searxng =
		options.searxng === undefined
			? () => Response.json({ results: [] })
			: options.searxng;
	const brave = options.brave === undefined ? null : options.brave;
	const app = new Hono<HonoEnv>();
	app.use("*", async (c, next) => {
		if (c.req.header("x-test-user"))
			c.set("user", { id: "ana", email: "ana@example.test" } as User);
		await next();
	});
	app.route(
		"/chat",
		createChatSearchRouter({
			searxngUrl: searxng ? SEARXNG : undefined,
			braveApiKey: brave ? "brave-test-key" : undefined,
			braveEndpoint: BRAVE,
			allowance: {
				consume: async () => {
					calls.consumed += 1;
					return grant(options.allowed ?? true);
				},
				refund: async () => {
					calls.refunded += 1;
				},
			},
			fetch: async (input, init) => {
				const url = new URL(String(input));
				calls.requests.push({ url, headers: new Headers(init?.headers) });
				const answer = url.origin === new URL(SEARXNG).origin ? searxng : brave;
				return answer ? answer() : new Response("unexpected", { status: 599 });
			},
		}),
	);
	const search = (query: unknown, signedIn = true) =>
		app.request("https://chat.example.test/chat/search", {
			method: "POST",
			headers: {
				"content-type": "application/json",
				...(signedIn ? { "x-test-user": "1" } : {}),
			},
			body: JSON.stringify({ query }),
		});
	const hosts = () => calls.requests.map((request) => request.url.hostname);
	return { search, calls, hosts };
}

const searxngHits = () =>
	Response.json({
		results: [
			{
				title: "<b>Condo</b> board rules",
				url: "https://example.test/a",
				content: "Bylaws &amp; <b>votes</b>",
			},
			{ title: "Unsafe", url: "javascript:alert(1)", content: "x" },
			{ title: "Plain", url: "https://example.test/b", content: "Second" },
		],
	});
const braveHits = () =>
	Response.json({
		web: {
			results: [
				{
					title: "From <strong>Brave</strong>",
					url: "https://example.test/brave",
					description: "Paid &amp; reliable",
				},
			],
		},
	});

test("SearXNG is asked first, as JSON with safe search, and its results come back as plain text", async () => {
	const h = harness({ searxng: searxngHits, brave: braveHits });
	const response = await h.search("  condo board rules  ");
	assert.equal(response.status, 200);
	assert.deepEqual(await response.json(), {
		query: "condo board rules",
		results: [
			{
				title: "Condo board rules",
				url: "https://example.test/a",
				snippet: "Bylaws & votes",
			},
			{ title: "Plain", url: "https://example.test/b", snippet: "Second" },
		],
		remaining: 9,
	});
	assert.deepEqual(
		h.hosts(),
		["searxng.internal"],
		"Brave is not asked when SearXNG answers",
	);
	const [request] = h.calls.requests;
	assert.equal(request?.url.pathname, "/search");
	assert.equal(request?.url.searchParams.get("q"), "condo board rules");
	assert.equal(request?.url.searchParams.get("format"), "json");
	assert.equal(request?.url.searchParams.get("safesearch"), "1");
});

test("Brave answers when SearXNG finds nothing, with its key", async () => {
	const h = harness({
		searxng: () => Response.json({ results: [] }),
		brave: braveHits,
	});
	const body = (await (await h.search("condo")).json()) as {
		results: unknown[];
	};
	assert.deepEqual(body.results, [
		{
			title: "From Brave",
			url: "https://example.test/brave",
			snippet: "Paid & reliable",
		},
	]);
	assert.deepEqual(h.hosts(), ["searxng.internal", "brave.example.test"]);
	assert.equal(
		h.calls.requests[1]?.headers.get("x-subscription-token"),
		"brave-test-key",
	);
	assert.equal(h.calls.requests[1]?.url.searchParams.get("count"), "5");
});

test("Brave answers when SearXNG fails", async () => {
	const h = harness({
		searxng: () => new Response("blocked", { status: 429 }),
		brave: braveHits,
	});
	const body = (await (await h.search("condo")).json()) as {
		results: unknown[];
	};
	assert.equal(body.results.length, 1);
});

test("with SearXNG alone, an empty answer is still an answer", async () => {
	const h = harness({
		searxng: () => Response.json({ results: [] }),
		brave: null,
	});
	const response = await h.search("condo");
	assert.equal(response.status, 200);
	assert.deepEqual(
		((await response.json()) as { results: unknown[] }).results,
		[],
	);
	assert.equal(h.calls.refunded, 0);
});

test("results stop at five", async () => {
	const many = Array.from({ length: 8 }, (_, i) => ({
		title: `R${i}`,
		url: `https://example.test/${i}`,
		content: "",
	}));
	const h = harness({ searxng: () => Response.json({ results: many }) });
	const body = (await (await h.search("anything")).json()) as {
		results: unknown[];
	};
	assert.equal(body.results.length, 5);
});

test("a search no backend could answer is given back", async () => {
	const h = harness({
		searxng: () => new Response("down", { status: 503 }),
		brave: () => new Response("down", { status: 503 }),
	});
	assert.equal((await h.search("condo")).status, 502);
	assert.deepEqual([h.calls.consumed, h.calls.refunded], [1, 1]);
});

test("searches stop once the day's allowance is used, without asking anyone", async () => {
	const h = harness({ allowed: false, brave: braveHits });
	assert.equal((await h.search("condo")).status, 429);
	assert.equal(h.calls.requests.length, 0);
});

test("with no backend set up, search is not offered and nothing is counted", async () => {
	const h = harness({ searxng: null, brave: null });
	assert.equal((await h.search("condo")).status, 503);
	assert.deepEqual([h.calls.consumed, h.calls.requests.length], [0, 0]);
});

test("an empty or overlong query is refused before anything is counted", async () => {
	const h = harness();
	assert.equal((await h.search("   ")).status, 400);
	assert.equal((await h.search("x".repeat(401))).status, 400);
	assert.equal((await h.search(42)).status, 400);
	assert.equal(h.calls.consumed, 0);
});

test("search needs a signed-in account", async () => {
	const h = harness();
	assert.equal((await h.search("condo", false)).status, 401);
	assert.equal(h.calls.consumed, 0);
});

test("a backend slower than the configured time limit is given up on", async () => {
	const app = new Hono<HonoEnv>();
	app.use("*", async (c, next) => {
		c.set("user", { id: "ana", email: "ana@example.test" } as User);
		await next();
	});
	app.route(
		"/chat",
		createChatSearchRouter({
			searxngUrl: SEARXNG,
			braveEndpoint: BRAVE,
			allowance: {
				consume: async () => grant(true),
				refund: async () => {},
			},
			timeoutMs: 50,
			// Answers only when the route stops waiting.
			fetch: (_input, init) =>
				new Promise((_resolve, reject) => {
					init?.signal?.addEventListener("abort", () =>
						reject(init.signal?.reason),
					);
				}),
		}),
	);
	const started = Date.now();
	const response = await app.request("https://chat.example.test/chat/search", {
		method: "POST",
		headers: { "content-type": "application/json" },
		body: JSON.stringify({ query: "slow" }),
	});
	const waited = Date.now() - started;
	assert.equal(response.status, 502, "a search that timed out answers 502");
	assert.ok(waited < 2_000, `gave up after ${waited} ms, not the 50 ms limit`);
});
