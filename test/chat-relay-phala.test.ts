import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import test from "node:test";
import { Hono } from "hono";
import { createChatAllowance } from "../src/chat-allowance.js";
import { createPhalaRelayRouter } from "../src/routes/chat-relay-phala.js";
import type { HonoEnv } from "../src/types.js";
import type { User } from "../src/user-types.js";

// The gateway is a stand-in at the `fetch` boundary. These tests cover the
// relay's own rules; it holds no key that opens a message.

const PROVIDER = {
	kind: "phala" as const,
	apiKey: "operator-key",
	model: "phala/deepseek-v4.1-flash-1017-uncensored",
	baseUrl: "https://gateway.test/v1",
	pccsUrl: "https://pccs.test",
};
const SEALED = "ab".repeat(80);
const E2EE = {
	"x-e2ee-version": "2",
	"x-client-pub-key": "11".repeat(32),
	"x-model-pub-key": "22".repeat(32),
	"x-e2ee-nonce": "33".repeat(32),
	"x-e2ee-timestamp": "1795170000",
};

type Call = { url: string; headers: Headers; body: string };

function harness(limit = 3) {
	const calls: Call[] = [];
	const state: { reply: () => Response | Promise<Response> } = {
		reply: () =>
			new Response('data: {"choices":[]}\n\n', {
				headers: {
					"content-type": "text/event-stream",
					"x-e2ee-applied": "true",
				},
			}),
	};
	const router = createPhalaRelayRouter({
		allowance: createChatAllowance({ limit, windowMs: 60_000 }),
		provider: PROVIDER,
		maxOutputTokens: 512,
		maxRequestBytes: 4000,
		fetchImpl: async (input, init) => {
			calls.push({
				url: String(input),
				headers: new Headers(init?.headers),
				body: String(init?.body ?? ""),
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
	const request = {
		model: PROVIDER.model,
		stream: true,
		messages: [
			{ role: "user", content: SEALED },
			{ role: "assistant", content: SEALED },
		],
	};
	const send = (
		body: unknown = request,
		headers: Record<string, string> = E2EE,
		as: string | null = user,
	) =>
		app.request("/v1/chat/completions", {
			method: "POST",
			headers: {
				"content-type": "application/json",
				...(as ? { "x-test-user": as } : {}),
				...headers,
			},
			body: typeof body === "string" ? body : JSON.stringify(body),
		});
	return { app, calls, state, user, send, request };
}

test("the relay forwards sealed messages with the operator's key and its own cap", async () => {
	const h = harness();
	const response = await h.send(
		{ ...h.request, max_tokens: 999_999, max_completion_tokens: 999_999, n: 4 },
		{ ...E2EE, authorization: "Bearer callers-token", cookie: "session=s" },
	);
	assert.equal(response.status, 200);
	assert.equal(await response.text(), 'data: {"choices":[]}\n\n');
	assert.equal(response.headers.get("cache-control"), "no-store");
	assert.equal(response.headers.get("X-Free-Prompts-Remaining"), "2");

	const [call] = h.calls;
	assert.equal(call.url, "https://gateway.test/v1/chat/completions");
	assert.equal(call.headers.get("authorization"), "Bearer operator-key");
	assert.equal(call.headers.get("cookie"), null);
	for (const [name, value] of Object.entries(E2EE))
		assert.equal(call.headers.get(name), value, name);
	const forwarded = JSON.parse(call.body);
	assert.equal(forwarded.max_tokens, 512);
	assert.equal(forwarded.max_completion_tokens, undefined);
	assert.equal(forwarded.n, undefined);
	assert.deepEqual(
		forwarded.messages,
		h.request.messages,
		"sealed text untouched",
	);
	assert.equal(forwarded.model, PROVIDER.model);
});

test("readable text, missing encryption headers or another model are refused", async () => {
	const h = harness();
	const readable = await h.send({
		...h.request,
		messages: [{ role: "user", content: "a plain secret" }],
	});
	assert.equal(readable.status, 400);
	assert.equal(
		(
			await h.send({
				...h.request,
				messages: [{ role: "user", content: [{ type: "text", text: "x" }] }],
			})
		).status,
		400,
	);
	assert.equal(
		(
			await h.send({
				...h.request,
				messages: [{ role: "user", content: "ab".repeat(20) }],
			})
		).status,
		400,
		"too short to be sealed",
	);
	for (const name of Object.keys(E2EE)) {
		const headers: Record<string, string> = { ...E2EE };
		delete headers[name];
		assert.equal((await h.send(h.request, headers)).status, 400, name);
	}
	assert.equal(
		(await h.send(h.request, { ...E2EE, "x-e2ee-version": "1" })).status,
		400,
	);
	assert.equal(
		(await h.send(h.request, { ...E2EE, "x-e2ee-nonce": "xyz" })).status,
		400,
	);
	const otherModel = await h.send({
		...h.request,
		model: "deepseek/expensive",
	});
	assert.equal(otherModel.status, 400);
	assert.equal((await h.send({ ...h.request, messages: [] })).status, 422);
	assert.equal((await h.send("{nope")).status, 400);
	assert.equal(
		(
			await h.send({
				...h.request,
				messages: [{ role: "user", content: "ab".repeat(3000) }],
			})
		).status,
		413,
	);
	assert.equal((await h.send(h.request, E2EE, null)).status, 403);
	assert.equal(h.calls.length, 0, "nothing was forwarded");
});

test("an assistant turn that only calls tools passes; one with readable text does not", async () => {
	const h = harness();
	const toolCalls = [
		{ id: "c1", type: "function", function: { name: "ls", arguments: "{}" } },
	];
	const agentTurn = {
		...h.request,
		messages: [
			{ role: "user", content: SEALED },
			{ role: "assistant", content: null, tool_calls: toolCalls },
			{ role: "tool", tool_call_id: "c1", content: SEALED },
		],
	};
	assert.equal((await h.send(agentTurn)).status, 200);
	assert.deepEqual(
		JSON.parse(h.calls[0].body).messages[1].tool_calls,
		toolCalls,
	);
	const readableBesideCalls = await h.send({
		...h.request,
		messages: [
			{ role: "user", content: SEALED },
			{ role: "assistant", content: "plain words", tool_calls: toolCalls },
		],
	});
	assert.equal(readableBesideCalls.status, 400);
	const nothingSealed = await h.send({
		...h.request,
		messages: [{ role: "assistant", content: null, tool_calls: toolCalls }],
	});
	assert.equal(nothingSealed.status, 400, "at least one field must be sealed");
	assert.equal(h.calls.length, 1, "refused requests were not forwarded");
});

test("a reply the gateway did not seal is not passed on, and failures cost nothing", async () => {
	const h = harness(2);
	h.state.reply = () =>
		Response.json({ choices: [{ message: { content: "plain" } }] });
	const unsealed = await h.send();
	assert.equal(unsealed.status, 502);
	assert.doesNotMatch(await unsealed.text(), /plain/);

	h.state.reply = () => {
		throw new Error("ECONNREFUSED");
	};
	assert.equal((await h.send()).status, 502);

	h.state.reply = () =>
		Response.json(
			{ error: { message: "account acct_42 has no balance", type: "billing" } },
			{ status: 402 },
		);
	const billing = await h.send();
	assert.equal(billing.status, 502);
	assert.doesNotMatch(await billing.text(), /acct_42/);

	// The gateway's encryption errors tell the browser to verify again.
	h.state.reply = () =>
		Response.json(
			{ error: { message: "key mismatch", type: "e2ee_model_key_mismatch" } },
			{ status: 400 },
		);
	const mismatch = await h.send();
	assert.equal(mismatch.status, 400);
	assert.equal((await mismatch.json()).type, "e2ee_model_key_mismatch");

	h.state.reply = () =>
		new Response("data: {}\n\n", {
			headers: {
				"content-type": "text/event-stream",
				"x-e2ee-applied": "true",
			},
		});
	assert.equal((await h.send()).headers.get("X-Free-Prompts-Remaining"), "1");
	assert.equal((await h.send()).headers.get("X-Free-Prompts-Remaining"), "0");
	const refused = await h.send();
	assert.equal(refused.status, 429);
	assert.equal(h.calls.length, 6, "a refused prompt is never forwarded");
});

test("public evidence is passed through without credentials, on fixed paths only", async () => {
	const h = harness();
	h.state.reply = () =>
		new Response('{"api_version":"aci/1"}', {
			headers: {
				"content-type": "application/json",
				"tcb-info-issuer-chain": "chain-a",
				"sgx-pck-crl-issuer-chain": "chain-b",
				"set-cookie": "tracker=1",
			},
		});
	const nonce = "ef".repeat(32);
	const report = await h.app.request(`/attestation?nonce=${nonce}`, {
		headers: { cookie: "session=s", "x-test-user": h.user },
	});
	assert.equal(report.status, 200);
	assert.equal(await report.text(), '{"api_version":"aci/1"}');
	assert.equal(
		h.calls[0].url,
		`https://gateway.test/v1/aci/attestation?nonce=${nonce}`,
	);
	assert.equal(
		h.calls[0].headers.get("authorization"),
		null,
		"no operator key",
	);
	assert.equal(h.calls[0].headers.get("cookie"), null, "no caller cookie");
	assert.equal(report.headers.get("set-cookie"), null);
	for (const bad of ["", "?nonce=abc", `?nonce=${"EF".repeat(32)}`])
		assert.equal((await h.app.request(`/attestation${bad}`)).status, 400, bad);

	const collateral = await h.app.request(
		"/pccs/tdx/certification/v4/tcb?fmspc=00806f050000",
	);
	assert.equal(collateral.status, 200);
	assert.equal(collateral.headers.get("tcb-info-issuer-chain"), "chain-a");
	assert.equal(collateral.headers.get("sgx-pck-crl-issuer-chain"), "chain-b");
	assert.equal(
		h.calls[1].url,
		"https://pccs.test/tdx/certification/v4/tcb?fmspc=00806f050000",
	);
	for (const path of [
		"/pccs/sgx/certification/v4/pckcrl?ca=platform",
		"/pccs/sgx/certification/v4/rootcacrl",
		"/pccs/tdx/certification/v4/qe/identity?update=standard",
	])
		assert.equal((await h.app.request(path)).status, 200, path);
	for (const path of [
		"/pccs/admin/delete",
		"/pccs/sgx/certification/v4/../../x",
		"/pccs/https://evil.test/x",
		"/pccs/sgx/certification/v3/tcb",
	])
		assert.equal((await h.app.request(path)).status, 404, path);

	h.state.reply = () => new Response("down", { status: 500 });
	assert.equal(
		(await h.app.request(`/attestation?nonce=${nonce}`)).status,
		502,
	);
});

test("the relay will not talk to its services over plain HTTP", () => {
	const allowance = createChatAllowance({ limit: 1, windowMs: 1000 });
	for (const provider of [
		{ ...PROVIDER, baseUrl: "http://gateway.test/v1" },
		{ ...PROVIDER, pccsUrl: "http://pccs.test" },
		{ ...PROVIDER, baseUrl: "https://user:pw@gateway.test/v1" },
	])
		assert.throws(
			() =>
				createPhalaRelayRouter({
					allowance,
					provider,
					maxOutputTokens: 1,
					maxRequestBytes: 1,
				}),
			/HTTPS/,
		);
});
