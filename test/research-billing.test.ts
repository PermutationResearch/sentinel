import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import type Stripe from "stripe";

// Through the real application, in development mode with file and memory
// stores. The model provider is a stand-in at the `fetch` boundary; Stripe's
// notices are built here and handed to the same fulfilment the webhook uses.

const dir = mkdtempSync(join(tmpdir(), "research-billing-"));
Object.assign(process.env, {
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
	RESEARCH_MODEL_ANTHROPIC_API_KEY: "operator-anthropic-key",
	RESEARCH_MODEL_ANTHROPIC_BASE_URL: "https://provider.test/v1",
	RESEARCH_PRICE_MARKUP: "1.5",
	RESEARCH_MCP_UPSTREAM_URL: "https://research-mcp.test/mcp",
	RESEARCH_MCP_GATEWAY_SECRET: "gateway-secret-not-real-0123456789abcdef",
	RESEARCH_MCP_LOOKUP_PRICE_MICROS: "50000",
});
delete process.env.DATABASE_URL;

const realFetch = globalThis.fetch;
const providerCalls: Headers[] = [];
const researchMcpCalls: Headers[] = [];
globalThis.fetch = async (input, init) => {
	if (String(input) === "https://research-mcp.test/mcp") {
		const message = JSON.parse(String(init?.body));
		if (message.method === "research/tool_classes")
			return Response.json({
				jsonrpc: "2.0",
				id: message.id,
				result: { classes: { get_trading_halts: "lookup" } },
			});
		researchMcpCalls.push(new Headers(init?.headers));
		return Response.json({
			jsonrpc: "2.0",
			id: message.id,
			result: {
				content: [{ type: "text", text: '{"halts":[]}' }],
				structuredContent: { halts: [] },
				isError: false,
			},
		});
	}
	if (!String(input).startsWith("https://provider.test/"))
		return realFetch(input, init);
	providerCalls.push(new Headers(init?.headers));
	return Response.json({
		model: "claude-opus-5-5",
		content: [{ type: "text", text: "Funding is positive." }],
		usage: {
			input_tokens: 2_000,
			cache_read_input_tokens: 10_000,
			output_tokens: 500,
		},
	});
};

const { app, checkoutFulfilmentHooks } = (await import(
	`../src/index.ts?t=${Date.now()}`
)) as typeof import("../src/index.js");
const { fulfilCheckoutSession } = await import("../src/billing.js");
const { getUserByKeyAuthoritative } = await import("../src/user-authority.js");

test.after(() => {
	globalThis.fetch = realFetch;
	rmSync(dir, { recursive: true, force: true });
});

async function call(
	path: string,
	headers: Record<string, string>,
	body?: unknown,
	method = body === undefined ? "GET" : "POST",
) {
	const response = await app.request(`http://localhost:8000${path}`, {
		method,
		headers: { "Content-Type": "application/json", ...headers },
		body: body === undefined ? undefined : JSON.stringify(body),
	});
	return {
		status: response.status,
		headers: response.headers,
		body: await response.json(),
	};
}

async function account(email: string) {
	const apiKey = (await call("/auth/register", {}, { email })).body
		.apiKey as string;
	const user = await getUserByKeyAuthoritative(apiKey);
	assert.ok(user);
	return { apiKey, user };
}

function session(
	userId: string,
	overrides: Partial<Stripe.Checkout.Session> & { type?: string } = {},
): Stripe.Checkout.Session {
	const { type = "research_topup", ...rest } = overrides;
	return {
		id: `cs_test_${Math.random().toString(16).slice(2)}`,
		object: "checkout.session",
		client_reference_id: userId,
		metadata: { userId, usdAmount: "20", type },
		payment_status: "paid",
		amount_subtotal: 2_000,
		customer: null,
		...rest,
	} as Stripe.Checkout.Session;
}

const balance = async (apiKey: string) =>
	(await call("/research/v1/credits", { "x-api-key": apiKey })).body.balance
		.balanceMicros as number;

test("a desk answers through the proxy on a desk token and the account is charged what it cost", async () => {
	const { apiKey } = await account("desk@test.local");
	assert.equal((await call("/research/v1/credits", {})).status, 401);

	const bought = await call(
		"/research/v1/credits/checkout",
		{ "x-api-key": apiKey },
		{ amount: 5 },
	);
	assert.equal(bought.status, 200);
	assert.equal(bought.body.balance.balanceMicros, 5_000_000);

	const issued = await call(
		"/research/v1/desk-tokens",
		{ "x-api-key": apiKey },
		{},
	);
	assert.equal(issued.status, 201);
	const deskToken = issued.body.token as string;

	const answer = await call(
		"/research/model/anthropic/messages",
		{ "x-api-key": deskToken, "anthropic-version": "2026-10-21" },
		{
			model: "claude-opus-5-5",
			max_tokens: 16_000,
			messages: [{ role: "user", content: "funding?" }],
		},
	);
	assert.equal(answer.status, 200);
	assert.equal(answer.body.content[0].text, "Funding is positive.");
	assert.equal(
		providerCalls.at(-1)?.get("x-api-key"),
		"operator-anthropic-key",
	);
	// (2,000 x 4 + 10,000 x 0.2 + 500 x 20) x 1.5 = 30,000 micro-dollars.
	assert.equal(answer.headers.get("x-research-charge-micros"), "30000");
	assert.equal(await balance(apiKey), 4_970_000);

	// The account's own key is not a desk token.
	const withAccountKey = await call(
		"/research/model/anthropic/messages",
		{ "x-api-key": apiKey },
		{ model: "claude-opus-5-5", max_tokens: 10, messages: [] },
	);
	assert.equal(withAccountKey.status, 401);

	const revoked = await call(
		`/research/v1/desk-tokens/${issued.body.id}`,
		{ "x-api-key": apiKey },
		undefined,
		"DELETE",
	);
	assert.equal(revoked.status, 200);
	const afterRevoke = await call(
		"/research/model/anthropic/messages",
		{ "x-api-key": deskToken },
		{ model: "claude-opus-5-5", max_tokens: 10, messages: [] },
	);
	assert.equal(afterRevoke.status, 401);
});

test("a paid research top-up is credited once, however often Stripe sends it", async () => {
	const { apiKey, user } = await account("topup@test.local");
	const paid = session(user.id);
	await fulfilCheckoutSession(
		paid,
		"checkout.session.completed",
		checkoutFulfilmentHooks,
	);
	await fulfilCheckoutSession(
		paid,
		"checkout.session.completed",
		checkoutFulfilmentHooks,
	);
	await fulfilCheckoutSession(
		paid,
		"checkout.session.async_payment_succeeded",
		checkoutFulfilmentHooks,
	);
	assert.equal(await balance(apiKey), 20_000_000);
});

test("a delayed payment is credited when it arrives, not before", async () => {
	const { apiKey, user } = await account("delayed@test.local");
	const pending = session(user.id, { payment_status: "unpaid" });
	await fulfilCheckoutSession(
		pending,
		"checkout.session.completed",
		checkoutFulfilmentHooks,
	);
	assert.equal(await balance(apiKey), 0);
	await fulfilCheckoutSession(
		{ ...pending, payment_status: "paid" },
		"checkout.session.async_payment_succeeded",
		checkoutFulfilmentHooks,
	);
	assert.equal(await balance(apiKey), 20_000_000);
});

test("a top-up whose amount does not match what Stripe charged is not credited", async () => {
	const { apiKey, user } = await account("mismatch@test.local");
	await fulfilCheckoutSession(
		session(user.id, { amount_subtotal: 500 }),
		"checkout.session.completed",
		checkoutFulfilmentHooks,
	);
	assert.equal(await balance(apiKey), 0);
});

test("a research top-up waits, and fails the notice so Stripe retries, while credits are not ready", async () => {
	const { user } = await account("notready@test.local");
	await assert.rejects(
		fulfilCheckoutSession(session(user.id), "checkout.session.completed", {}),
		/not ready/,
	);
});

test("an API credit top-up is also credited once per Checkout Session", async () => {
	const { apiKey, user } = await account("api-credits@test.local");
	const paid = session(user.id, { type: "topup" });
	await fulfilCheckoutSession(paid, "checkout.session.completed");
	await fulfilCheckoutSession(paid, "checkout.session.completed");
	assert.equal((await getUserByKeyAuthoritative(apiKey))?.creditsCents, 2_000);
});

test("an assistant calls the research tools on a desk token through the real application, and each call is charged", async () => {
	const { apiKey } = await account("mcp@test.local");
	await call(
		"/research/v1/credits/checkout",
		{ "x-api-key": apiKey },
		{ amount: 5 },
	);
	const deskToken = (
		await call("/research/v1/desk-tokens", { "x-api-key": apiKey }, {})
	).body.token as string;
	const mcp = (body: unknown, method = "POST") =>
		app.request("http://localhost:8000/research/mcp", {
			method,
			headers: {
				"Content-Type": "application/json",
				// What MCP clients send: JSON or an event stream.
				accept: "application/json, text/event-stream",
				authorization: `Bearer ${deskToken}`,
			},
			body: method === "POST" ? JSON.stringify(body) : undefined,
		});
	const answer = await mcp({
		jsonrpc: "2.0",
		id: 1,
		method: "tools/call",
		params: { name: "get_trading_halts", arguments: {} },
	});
	assert.equal(answer.status, 200);
	assert.deepEqual((await answer.json()).result.structuredContent, {
		halts: [],
	});
	assert.equal(
		researchMcpCalls.at(-1)?.get("authorization"),
		"Bearer gateway-secret-not-real-0123456789abcdef",
	);
	assert.equal(await balance(apiKey), 5_000_000 - 50_000);
	// A client probing for an event stream sends only text/event-stream.
	const probe = await app.request("http://localhost:8000/research/mcp", {
		method: "GET",
		headers: {
			accept: "text/event-stream",
			authorization: `Bearer ${deskToken}`,
		},
	});
	assert.equal(probe.status, 405, "a GET probe gets 405, not 406");
	assert.equal(
		(
			await app.request("http://localhost:8000/research/mcp", {
				method: "POST",
				headers: { "Content-Type": "application/json" },
				body: "{}",
			})
		).status,
		401,
	);
});
