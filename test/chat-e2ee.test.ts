import assert from "node:assert/strict";
import test from "node:test";
import {
	canonicalJson,
	type E2eeBinding,
	fromHex,
	generateKeyPair,
	openChatReply,
	openField,
	requestAad,
	responseAad,
	sealChatRequest,
	sealField,
	toHex,
} from "../src/chat-app/e2ee-v2.js";

// The published vectors (spec/e2ee-v2-test-vectors.md in
// Dstack-TEE/private-ai-gateway) pin the authenticated-data bytes exactly.
const VECTOR: E2eeBinding = {
	model: "demo-model",
	nonce: "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
	ts: 1750000000,
};
const text = (bytes: Uint8Array) => new TextDecoder().decode(bytes);

test("the authenticated data matches the published test vectors byte for byte", () => {
	assert.equal(
		text(requestAad(VECTOR, "messages.0.content")),
		'{"algo":"x25519-aes-256-gcm-hkdf-sha256","field":"messages.0.content","model":"demo-model","nonce":"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f","purpose":"aci.e2ee.request.v2","ts":1750000000}',
	);
	assert.equal(
		text(responseAad(VECTOR, "chatcmpl-123", "choices.0.message.content")),
		'{"algo":"x25519-aes-256-gcm-hkdf-sha256","field":"choices.0.message.content","id":"chatcmpl-123","model":"demo-model","nonce":"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f","purpose":"aci.e2ee.response.v2","ts":1750000000}',
	);
	assert.equal(
		text(canonicalJson({ b: 'é "', a: 1 })),
		'{"a":1,"b":"é \\""}',
		"keys sorted, strings escaped as JSON",
	);
	assert.throws(() => canonicalJson({ n: 1.5 }), /whole numbers/);
});

test("a sealed field opens only with the right key and the same bound values", async () => {
	const recipient = await generateKeyPair();
	const aad = requestAad(VECTOR, "messages.0.content");
	const sealed = await sealField("Hello, café ☕", recipient.publicKey, aad);
	const envelope = fromHex(sealed);
	// one-time key (32) + nonce (12) + text + tag (16)
	assert.equal(
		envelope.byteLength,
		32 + 12 + new TextEncoder().encode("Hello, café ☕").byteLength + 16,
	);
	assert.equal(
		await openField(sealed, recipient.privateKey, aad),
		"Hello, café ☕",
	);

	const again = await sealField("Hello, café ☕", recipient.publicKey, aad);
	assert.notEqual(again, sealed, "a new key and nonce every time");

	const other = await generateKeyPair();
	await assert.rejects(openField(sealed, other.privateKey, aad));
	for (const moved of [
		requestAad(VECTOR, "messages.1.content"),
		requestAad({ ...VECTOR, model: "other-model" }, "messages.0.content"),
		requestAad({ ...VECTOR, ts: VECTOR.ts + 1 }, "messages.0.content"),
		requestAad({ ...VECTOR, nonce: "ff".repeat(32) }, "messages.0.content"),
	])
		await assert.rejects(openField(sealed, recipient.privateKey, moved));
	const flipped = envelope.slice();
	flipped[flipped.length - 1] ^= 1;
	await assert.rejects(openField(toHex(flipped), recipient.privateKey, aad));
	await assert.rejects(
		openField("ab".repeat(30), recipient.privateKey, aad),
		/too short/,
	);
});

test("a field sealed here opens with an independent implementation of the spec", async () => {
	// Node's own X25519, HKDF and AES-GCM, with the spec's constants written out.
	const {
		createDecipheriv,
		createPublicKey,
		diffieHellman,
		generateKeyPairSync,
		hkdfSync,
	} = await import("node:crypto");
	const recipient = generateKeyPairSync("x25519");
	const rawPublic = recipient.publicKey
		.export({ format: "der", type: "spki" })
		.subarray(-32);
	const aad = requestAad(VECTOR, "messages.0.content");
	const envelope = Buffer.from(
		await sealField("interop check", new Uint8Array(rawPublic), aad),
		"hex",
	);
	const oneTimePublic = createPublicKey({
		key: Buffer.concat([
			Buffer.from("302a300506032b656e032100", "hex"),
			envelope.subarray(0, 32),
		]),
		format: "der",
		type: "spki",
	});
	const shared = diffieHellman({
		privateKey: recipient.privateKey,
		publicKey: oneTimePublic,
	});
	const key = Buffer.from(
		hkdfSync("sha256", shared, Buffer.alloc(0), "aci.e2ee.v2.x25519", 32),
	);
	const decipher = createDecipheriv(
		"aes-256-gcm",
		key,
		envelope.subarray(32, 44),
	);
	decipher.setAAD(aad);
	decipher.setAuthTag(envelope.subarray(envelope.length - 16));
	const opened = Buffer.concat([
		decipher.update(envelope.subarray(44, envelope.length - 16)),
		decipher.final(),
	]);
	assert.equal(opened.toString("utf8"), "interop check");
});

test("a chat request has every message's text sealed and nothing else changed", async () => {
	const gateway = await generateKeyPair();
	const body = {
		model: "demo-model",
		stream: true,
		max_tokens: 64,
		messages: [
			{ role: "user", content: "first secret" },
			{ role: "assistant", content: "second secret" },
		],
	};
	const sealed = await sealChatRequest(body, gateway.publicKey, VECTOR);
	assert.equal(sealed.model, "demo-model");
	assert.equal(sealed.stream, true);
	assert.equal(sealed.max_tokens, 64);
	assert.deepEqual(
		sealed.messages.map((m) => m.role),
		["user", "assistant"],
	);
	assert.doesNotMatch(JSON.stringify(sealed), /secret/);
	for (const [index, message] of sealed.messages.entries())
		assert.equal(
			await openField(
				message.content as string,
				gateway.privateKey,
				requestAad(VECTOR, `messages.${index}.content`),
			),
			body.messages[index].content,
		);

	await assert.rejects(
		sealChatRequest({ ...body, model: "other" }, gateway.publicKey, VECTOR),
		/request's model/,
	);
	await assert.rejects(
		sealChatRequest(
			{
				...body,
				messages: [{ role: "user", content: [{ type: "text", text: "x" }] }],
			},
			gateway.publicKey,
			VECTOR,
		),
		/plain-text/,
		"content it cannot seal is refused, not sent",
	);
	await assert.rejects(
		sealChatRequest({ ...body, messages: [] }, gateway.publicKey, VECTOR),
		/needs messages/,
	);
});

test("an assistant turn that only calls tools is sent as it is; every text is still sealed", async () => {
	const gateway = await generateKeyPair();
	const call = {
		id: "call_1",
		type: "function",
		function: { name: "read_file", arguments: '{"path":"a.ts"}' },
	};
	const sealed = await sealChatRequest(
		{
			model: "demo-model",
			messages: [
				{ role: "user", content: "open a.ts" },
				{ role: "assistant", content: null, tool_calls: [call] },
				{ role: "tool", tool_call_id: "call_1", content: "secret file body" },
			],
		},
		gateway.publicKey,
		VECTOR,
	);
	assert.equal(sealed.messages[1].content, null);
	assert.deepEqual(
		sealed.messages[1].tool_calls,
		[call],
		"tool calls have no sealed form in E2EE v2 and stay readable",
	);
	assert.doesNotMatch(JSON.stringify(sealed), /secret file body|open a\.ts/);
	assert.equal(
		await openField(
			sealed.messages[2].content as string,
			gateway.privateKey,
			requestAad(VECTOR, "messages.2.content"),
		),
		"secret file body",
		"a tool result is text, so it is sealed",
	);
	await assert.rejects(
		sealChatRequest(
			{
				model: "demo-model",
				messages: [{ role: "assistant", content: null, tool_calls: [call] }],
			},
			gateway.publicKey,
			VECTOR,
		),
		/at least one message with text/,
	);
	await assert.rejects(
		sealChatRequest(
			{
				model: "demo-model",
				messages: [
					{ role: "user", content: "x" },
					{ role: "assistant", content: null },
				],
			},
			gateway.publicKey,
			VECTOR,
		),
		/plain-text/,
		"an empty turn without tool calls is still refused",
	);
});

test("a reply opens its sealed text, whole or streamed, and refuses tampering", async () => {
	const client = await generateKeyPair();
	const seal = (value: string, field: string, id = "chatcmpl-9") =>
		sealField(value, client.publicKey, responseAad(VECTOR, id, field));

	const whole = await openChatReply(
		{
			id: "chatcmpl-9",
			choices: [
				{
					index: 0,
					message: {
						role: "assistant",
						content: await seal("the answer", "choices.0.message.content"),
						reasoning_content: await seal(
							"the thinking",
							"choices.0.message.reasoning_content",
						),
					},
				},
			],
			usage: { total_tokens: 3 },
		},
		client.privateKey,
		VECTOR,
	);
	const message = (whole.choices as { message: Record<string, unknown> }[])[0]
		.message;
	assert.equal(message.content, "the answer");
	assert.equal(message.reasoning_content, "the thinking");
	assert.equal(message.role, "assistant");
	assert.deepEqual(whole.usage, { total_tokens: 3 });

	const chunk = await openChatReply(
		{
			id: "chatcmpl-9",
			choices: [
				{
					index: 0,
					delta: { content: await seal("tok", "choices.0.delta.content") },
				},
			],
		},
		client.privateKey,
		VECTOR,
	);
	assert.equal(
		(chunk.choices as { delta: { content: string } }[])[0].delta.content,
		"tok",
	);
	const empty = await openChatReply(
		{ id: "chatcmpl-9", choices: [{ index: 0, delta: { content: "" } }] },
		client.privateKey,
		VECTOR,
	);
	assert.equal(
		(empty.choices as { delta: { content: string } }[])[0].delta.content,
		"",
	);

	// Sealed for another reply id, or another position: refused, never shown.
	await assert.rejects(
		openChatReply(
			{
				id: "chatcmpl-other",
				choices: [
					{
						index: 0,
						delta: { content: await seal("x", "choices.0.delta.content") },
					},
				],
			},
			client.privateKey,
			VECTOR,
		),
	);
	await assert.rejects(
		openChatReply(
			{
				id: "chatcmpl-9",
				choices: [
					{
						index: 0,
						message: { content: await seal("x", "choices.0.delta.content") },
					},
				],
			},
			client.privateKey,
			VECTOR,
		),
	);
	await assert.rejects(
		openChatReply(
			{
				id: "chatcmpl-9",
				choices: [{ index: 0, message: { content: "plain text" } }],
			},
			client.privateKey,
			VECTOR,
		),
		"unsealed text in a sealed reply is an error",
	);
});
