import assert from "node:assert/strict";
import { request } from "node:http";
import type { AddressInfo } from "node:net";
import test from "node:test";
import {
	type E2eeBinding,
	fromHex,
	generateKeyPair,
	openField,
	requestAad,
	responseAad,
	sealField,
	toHex,
} from "../src/chat-app/e2ee-v2.js";
import { sealingFetch } from "../src/chat-app/phala-connect.js";
import {
	fromChatCompletion,
	ProxyError,
	toChatRequest,
} from "../src/private-chat-proxy/anthropic.js";
import { createMcpHandler } from "../src/private-chat-proxy/mcp.js";
import { createRelayClient } from "../src/private-chat-proxy/relay-client.js";
import { createProxyServer } from "../src/private-chat-proxy/server.js";

const MODEL = "phala/deepseek-v4.1-flash-1017-uncensored";
const TOKEN = "local-token-for-this-test";

test("a Messages request becomes a chat request: tools, calls, results, in order", () => {
	const chat = toChatRequest(
		{
			model: "private-chat",
			max_tokens: 1000,
			stream: true,
			system: [{ type: "text", text: "You are a coding agent." }],
			tools: [
				{
					name: "read_file",
					description: "Read a file",
					input_schema: {
						type: "object",
						properties: { path: { type: "string" } },
					},
				},
				{ type: "web_search_20250305", name: "web_search" },
			],
			tool_choice: { type: "any" },
			messages: [
				{ role: "user", content: "Open a.ts" },
				{
					role: "assistant",
					content: [
						{ type: "thinking", thinking: "private notes" },
						{ type: "text", text: "Reading it." },
						{
							type: "tool_use",
							id: "t1",
							name: "read_file",
							input: { path: "a.ts" },
						},
					],
				},
				{
					role: "user",
					content: [
						{
							type: "tool_result",
							tool_use_id: "t1",
							content: [{ type: "text", text: "export {}" }],
						},
						{ type: "text", text: "Now explain it." },
					],
				},
			],
		},
		MODEL,
	);
	assert.equal(
		chat.model,
		MODEL,
		"the relay's model, whatever the agent asked for",
	);
	assert.equal(chat.max_tokens, 1000);
	assert.deepEqual(chat.stream_options, { include_usage: true });
	assert.deepEqual(
		chat.messages.map((m) => m.role),
		["system", "user", "assistant", "tool", "user"],
		"a tool result comes right after the turn that called it",
	);
	assert.deepEqual(chat.messages[2], {
		role: "assistant",
		content: "Reading it.",
		tool_calls: [
			{
				id: "t1",
				type: "function",
				function: { name: "read_file", arguments: '{"path":"a.ts"}' },
			},
		],
	});
	assert.deepEqual(chat.messages[3], {
		role: "tool",
		tool_call_id: "t1",
		content: "export {}",
	});
	assert.doesNotMatch(
		JSON.stringify(chat),
		/private notes/,
		"thinking is not sent",
	);
	assert.deepEqual(
		chat.tools?.map((t) => t.function.name),
		["read_file"],
		"Anthropic's own server tools are not offered",
	);
	assert.equal(chat.tool_choice, "required");
	assert.throws(
		() =>
			toChatRequest(
				{
					messages: [
						{
							role: "user",
							content: [
								{ type: "image", source: { type: "base64", data: "x" } },
							],
						},
					],
				},
				MODEL,
			),
		(error: unknown) => error instanceof ProxyError && error.status === 400,
		"an image is refused, never silently dropped",
	);
});

test("a whole chat completion becomes a Messages reply", () => {
	const reply = fromChatCompletion(
		{
			choices: [
				{
					finish_reason: "tool_calls",
					message: {
						content: "Checking.",
						tool_calls: [
							{
								id: "c9",
								function: { name: "ls", arguments: '{"dir":"src"}' },
							},
						],
					},
				},
			],
			usage: { prompt_tokens: 12, completion_tokens: 5 },
		},
		"private-chat",
	);
	assert.equal(reply.stop_reason, "tool_use");
	assert.deepEqual(reply.content, [
		{ type: "text", text: "Checking." },
		{ type: "tool_use", id: "c9", name: "ls", input: { dir: "src" } },
	]);
	assert.deepEqual(reply.usage, { input_tokens: 12, output_tokens: 5 });
});

/**
 * A stand-in for the relay and gateway at the fetch boundary: it opens every
 * sealed message with the gateway's key, as the real gateway does, and seals
 * its streamed reply to the request's one-time key.
 */
async function gateway(options: { refuseFirst?: boolean } = {}) {
	const keys = await generateKeyPair();
	const seen: {
		wire: string;
		opened: { role: string; content: unknown; tool_calls?: unknown }[];
		auth: string | null;
	}[] = [];
	let refusals = options.refuseFirst ? 1 : 0;
	const fetchImpl: typeof fetch = async (_input, init) => {
		const headers = new Headers(init?.headers);
		const wire = String(init?.body ?? "");
		if (refusals > 0) {
			refusals -= 1;
			return Response.json(
				{
					error: "The encrypted request was refused",
					type: "e2ee_key_unknown",
				},
				{ status: 400 },
			);
		}
		const body = JSON.parse(wire) as {
			model: string;
			stream?: boolean;
			messages: {
				role: string;
				content: string | null;
				tool_calls?: unknown;
			}[];
		};
		const binding: E2eeBinding = {
			model: body.model,
			nonce: headers.get("x-e2ee-nonce") ?? "",
			ts: Number(headers.get("x-e2ee-timestamp")),
		};
		const opened = await Promise.all(
			body.messages.map(async (m, i) => ({
				role: m.role,
				content:
					typeof m.content === "string"
						? await openField(
								m.content,
								keys.privateKey,
								requestAad(binding, `messages.${i}.content`),
							)
						: m.content,
				...(m.tool_calls ? { tool_calls: m.tool_calls } : {}),
			})),
		);
		seen.push({ wire, opened, auth: headers.get("authorization") });
		const client = fromHex(headers.get("x-client-pub-key") ?? "");
		const id = "chatcmpl-1";
		if (body.stream !== true) {
			const content = await sealField(
				"The ledger total is noted.",
				client,
				responseAad(binding, id, "choices.0.message.content"),
			);
			return Response.json(
				{
					id,
					object: "chat.completion",
					model: body.model,
					choices: [
						{
							index: 0,
							finish_reason: "stop",
							message: { role: "assistant", content },
						},
					],
					usage: { prompt_tokens: 30, completion_tokens: 6 },
				},
				{ headers: { "x-e2ee-applied": "true" } },
			);
		}
		const text = async (piece: string) =>
			sealField(
				piece,
				client,
				responseAad(binding, id, "choices.0.delta.content"),
			);
		const chunks = [
			{
				id,
				choices: [{ index: 0, delta: { content: await text("Reading ") } }],
			},
			{
				id,
				choices: [{ index: 0, delta: { content: await text("the file.") } }],
			},
			{
				id,
				choices: [
					{
						index: 0,
						delta: {
							tool_calls: [
								{
									index: 0,
									id: "call_7",
									type: "function",
									function: { name: "read_file", arguments: '{"pa' },
								},
							],
						},
					},
				],
			},
			{
				id,
				choices: [
					{
						index: 0,
						delta: {
							tool_calls: [
								{ index: 0, function: { arguments: 'th":"b.ts"}' } },
							],
						},
					},
				],
			},
			{ id, choices: [{ index: 0, delta: {}, finish_reason: "tool_calls" }] },
			{ id, choices: [], usage: { prompt_tokens: 40, completion_tokens: 9 } },
		];
		const sse = `${chunks.map((c) => `data: ${JSON.stringify(c)}\n\n`).join("")}data: [DONE]\n\n`;
		return new Response(sse, {
			headers: {
				"content-type": "text/event-stream",
				"x-e2ee-applied": "true",
			},
		});
	};
	return { keyHex: toHex(keys.publicKey), fetchImpl, seen };
}

/** A relay client whose hardware check is a stand-in, counting how often it ran. */
function standInRelay(g: Awaited<ReturnType<typeof gateway>>) {
	let checks = 0;
	const relay = createRelayClient({
		connect: async () => {
			checks += 1;
			return {
				fetch: sealingFetch(
					{
						relay: "https://chat.test/chat/e2e",
						signIn: { headers: { authorization: "Bearer account-key" } },
						fetchImpl: g.fetchImpl,
					},
					g.keyHex,
				),
				facts: [["Hardware", "Intel TDX, status UpToDate"]],
				checked: "",
				notChecked: "",
			};
		},
	});
	return { relay, checks: () => checks };
}

async function helper(g: Awaited<ReturnType<typeof gateway>>) {
	const { relay, checks } = standInRelay(g);
	const server = createProxyServer({
		relay,
		model: MODEL,
		localToken: TOKEN,
		pingMs: 60_000,
	});
	await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
	const port = (server.address() as AddressInfo).port;
	const post = (body: unknown, headers: Record<string, string> = {}) =>
		fetch(`http://127.0.0.1:${port}/v1/messages?beta=true`, {
			method: "POST",
			headers: {
				"content-type": "application/json",
				"x-api-key": TOKEN,
				...headers,
			},
			body: JSON.stringify(body),
		});
	return { server, port, post, checks };
}

const agentTurn = {
	model: "private-chat",
	max_tokens: 512,
	stream: true,
	tools: [{ name: "read_file", input_schema: { type: "object" } }],
	messages: [
		{ role: "user", content: "secret question about a.ts" },
		{
			role: "assistant",
			content: [
				{
					type: "tool_use",
					id: "t1",
					name: "read_file",
					input: { path: "a.ts" },
				},
			],
		},
		{
			role: "user",
			content: [
				{ type: "tool_result", tool_use_id: "t1", content: "secret file body" },
			],
		},
	],
};

test("Claude Code's request reaches the gateway sealed, and the sealed stream comes back as Messages events", async () => {
	const g = await gateway();
	const h = await helper(g);
	try {
		const response = await h.post(agentTurn);
		assert.equal(response.status, 200);
		assert.match(response.headers.get("content-type") ?? "", /event-stream/);
		const events = (await response.text())
			.split("\n\n")
			.filter(Boolean)
			.map((block) =>
				JSON.parse(
					block
						.split("\n")
						.find((l) => l.startsWith("data: "))
						?.slice(6) ?? "{}",
				),
			);
		assert.deepEqual(
			[...new Set(events.map((e) => e.type))],
			[
				"message_start",
				"content_block_start",
				"content_block_delta",
				"content_block_stop",
				"message_delta",
				"message_stop",
			],
		);
		const text = events
			.filter((e) => e.delta?.type === "text_delta")
			.map((e) => e.delta.text)
			.join("");
		assert.equal(text, "Reading the file.", "the sealed reply text is opened");
		const tool = events.find((e) => e.content_block?.type === "tool_use");
		assert.equal(tool.content_block.name, "read_file");
		assert.equal(
			events
				.filter((e) => e.delta?.type === "input_json_delta")
				.map((e) => e.delta.partial_json)
				.join(""),
			'{"path":"b.ts"}',
		);
		const done = events.find((e) => e.type === "message_delta");
		assert.equal(done.delta.stop_reason, "tool_use");
		assert.equal(done.usage.output_tokens, 9);

		const [call] = g.seen;
		assert.equal(
			call.auth,
			"Bearer account-key",
			"the account key goes to the relay, not the agent",
		);
		assert.doesNotMatch(
			call.wire,
			/secret question|secret file body/,
			"no text crosses the wire readable",
		);
		assert.deepEqual(
			call.opened.map((m) => [m.role, m.content]),
			[
				["user", "secret question about a.ts"],
				["assistant", null],
				["tool", "secret file body"],
			],
			"the gateway opens exactly what the agent sent",
		);
	} finally {
		h.server.close();
	}
});

test("only the launch token and a loopback host are served", async () => {
	const g = await gateway();
	const h = await helper(g);
	try {
		assert.equal(
			(await h.post(agentTurn, { "x-api-key": "wrong" })).status,
			401,
		);
		// fetch cannot set Host, so this goes through node:http, as a browser on a
		// rebound domain would send it.
		const reboundStatus = await new Promise<number>((resolve, reject) => {
			const req = request(
				{
					host: "127.0.0.1",
					port: h.port,
					path: "/v1/messages",
					method: "POST",
					headers: {
						host: "evil.example",
						"x-api-key": TOKEN,
						"content-type": "application/json",
					},
				},
				(res) => {
					res.resume();
					resolve(res.statusCode ?? 0);
				},
			);
			req.on("error", reject);
			req.end("{}");
		});
		assert.equal(
			reboundStatus,
			403,
			"a page rebinding its domain to 127.0.0.1 is refused",
		);
		const image = await h.post({
			...agentTurn,
			messages: [{ role: "user", content: [{ type: "image", source: {} }] }],
		});
		assert.equal(image.status, 400);
		assert.equal((await image.json()).error.type, "invalid_request_error");
		assert.equal(g.seen.length, 0, "nothing refused reached the gateway");
	} finally {
		h.server.close();
	}
});

test("an encryption refusal re-checks the hardware and retries once", async () => {
	const g = await gateway({ refuseFirst: true });
	const h = await helper(g);
	try {
		const response = await h.post({ ...agentTurn, stream: true });
		assert.equal(response.status, 200);
		await response.text();
		assert.equal(h.checks(), 2, "verified again after the refusal");
		assert.equal(g.seen.length, 1);
	} finally {
		h.server.close();
	}
});

test("the OpenAI-compatible API seals a caller's request and returns the opened reply", async () => {
	const g = await gateway();
	const h = await helper(g);
	const call = (body: unknown) =>
		fetch(`http://127.0.0.1:${h.port}/v1/chat/completions`, {
			method: "POST",
			headers: {
				"content-type": "application/json",
				authorization: `Bearer ${TOKEN}`,
			},
			body: JSON.stringify(body),
		});
	try {
		const whole = await call({
			model: "gpt-anything",
			messages: [
				{ role: "developer", content: "Be brief." },
				{
					role: "user",
					content: [{ type: "text", text: "secret quarterly numbers" }],
				},
			],
		});
		assert.equal(whole.status, 200);
		assert.equal(
			(await whole.json()).choices[0].message.content,
			"The ledger total is noted.",
		);
		const [sent] = g.seen;
		assert.equal(
			JSON.parse(sent.wire).model,
			MODEL,
			"the relay's model, whatever was asked",
		);
		assert.deepEqual(
			sent.opened.map((m) => [m.role, m.content]),
			[
				["system", "Be brief."],
				["user", "secret quarterly numbers"],
			],
		);
		assert.doesNotMatch(sent.wire, /secret quarterly/);

		const streamed = await call({
			model: "x",
			stream: true,
			messages: [{ role: "user", content: "hi" }],
		});
		assert.match(streamed.headers.get("content-type") ?? "", /event-stream/);
		const pieces = (await streamed.text())
			.split("\n")
			.filter((l) => l.startsWith("data: ") && !l.includes("[DONE]"))
			.map((l) => JSON.parse(l.slice(6)).choices?.[0]?.delta?.content ?? "")
			.join("");
		assert.equal(pieces, "Reading the file.", "the stream arrives opened");

		const image = await call({
			messages: [
				{
					role: "user",
					content: [{ type: "image_url", image_url: { url: "x" } }],
				},
			],
		});
		assert.equal(image.status, 400);
		assert.equal((await image.json()).error.type, "invalid_request_error");
		const models = await fetch(`http://127.0.0.1:${h.port}/v1/models`, {
			headers: { authorization: `Bearer ${TOKEN}` },
		});
		assert.equal((await models.json()).data[0].id, MODEL);
		assert.equal(
			g.seen.length,
			2,
			"the refused image never reached the gateway",
		);
	} finally {
		h.server.close();
	}
});

test("ask_privately reads files on this machine, sends them sealed, and returns only the answer", async () => {
	const { mkdtempSync, writeFileSync, symlinkSync, mkdirSync, rmSync } =
		await import("node:fs");
	const { tmpdir } = await import("node:os");
	const { join } = await import("node:path");
	const base = mkdtempSync(join(tmpdir(), "ask-privately-"));
	const root = join(base, "shared");
	mkdirSync(root);
	writeFileSync(join(root, "ledger.txt"), "secret ledger: total 4242");
	// One file per guard: bytes that are not UTF-8, and UTF-8 that holds a NUL.
	writeFileSync(
		join(root, "image.bin"),
		Buffer.from([0x89, 0x50, 0x4e, 0x47, 0xff, 0xfe]),
	);
	writeFileSync(join(root, "nul.dat"), "text\u0000more");
	writeFileSync(join(base, "outside.txt"), "not shared");
	symlinkSync(join(base, "outside.txt"), join(root, "sneaky.txt"));
	const g = await gateway();
	const handle = createMcpHandler({
		relay: standInRelay(g).relay,
		model: MODEL,
		root,
	});
	const call = async (args: unknown) =>
		(await handle({
			jsonrpc: "2.0",
			id: 7,
			method: "tools/call",
			params: { name: "ask_privately", arguments: args },
		})) as {
			result: { isError?: boolean; content: { text: string }[] };
		};
	try {
		const init = (await handle({
			jsonrpc: "2.0",
			id: 1,
			method: "initialize",
			params: { protocolVersion: "2025-06-18" },
		})) as {
			result: { protocolVersion: string; capabilities: object };
		};
		assert.equal(init.result.protocolVersion, "2025-06-18");
		assert.equal(
			await handle({ jsonrpc: "2.0", method: "notifications/initialized" }),
			null,
		);
		const listed = (await handle({
			jsonrpc: "2.0",
			id: 2,
			method: "tools/list",
		})) as {
			result: { tools: { name: string }[] };
		};
		assert.deepEqual(
			listed.result.tools.map((t) => t.name),
			["ask_privately"],
		);

		const answered = await call({
			question: "What is the total?",
			files: ["ledger.txt"],
		});
		assert.equal(answered.result.isError, undefined);
		const text = answered.result.content[0].text;
		assert.match(text, /The ledger total is noted\./);
		assert.match(text, /Sent encrypted: ledger\.txt/);
		assert.doesNotMatch(
			text,
			/secret ledger|4242/,
			"the client never gets the file contents",
		);
		const [sent] = g.seen;
		assert.match(
			String(sent.opened[1].content),
			/secret ledger: total 4242/,
			"the model gets the file",
		);
		assert.doesNotMatch(
			sent.wire,
			/secret ledger/,
			"the file crosses the wire sealed",
		);

		for (const [files, why] of [
			[["../outside.txt"], /outside the shared folder/],
			[["sneaky.txt"], /outside the shared folder/],
			[["image.bin"], /not a UTF-8 text file/],
			[["nul.dat"], /not a text file/],
			[["missing.txt"], /not found/],
		] as const) {
			const refused = await call({ question: "q", files });
			assert.equal(refused.result.isError, true, files[0]);
			assert.match(refused.result.content[0].text, why);
		}
		assert.equal(g.seen.length, 1, "refused files never reached the gateway");
	} finally {
		rmSync(base, { recursive: true, force: true });
	}
});
