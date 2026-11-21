/**
 * Field encryption for chat, as specified by "E2EE v2" in
 * Dstack-TEE/private-ai-gateway (spec/e2ee-v2.md, read 2026-11-20), X25519
 * suite only.
 *
 * Each message's text is sealed separately to the gateway's attested key; each
 * reply field comes back sealed to a key made for that one request. Everything
 * else in the JSON (model, roles, limits) stays readable, and the model, the
 * field's position, the request nonce and the timestamp are bound into every
 * seal, so a field cannot be moved, replayed or attached to another request.
 *
 * Uses only the platform's Web Crypto, in browsers and in Node. The primitives
 * are not implemented here: X25519, HKDF-SHA256 and AES-256-GCM are the
 * platform's.
 */

export const E2EE_VERSION = "2";
export const E2EE_ALGO = "x25519-aes-256-gcm-hkdf-sha256";
const HKDF_INFO = new TextEncoder().encode("aci.e2ee.v2.x25519");
const KEY_BYTES = 32;
const IV_BYTES = 12;
const TAG_BYTES = 16;

/** What ties every sealed field to one request. */
export type E2eeBinding = {
	/** The request's top-level model, exactly as sent. */
	model: string;
	/** X-E2EE-Nonce: 32 random bytes as lowercase hex. */
	nonce: string;
	/** X-E2EE-Timestamp: unix seconds. */
	ts: number;
};

export function toHex(bytes: Uint8Array): string {
	return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join(
		"",
	);
}

export function fromHex(hex: string): Uint8Array<ArrayBuffer> {
	if (hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex))
		throw new Error("Not a hex string");
	const bytes = new Uint8Array(hex.length / 2);
	for (let i = 0; i < bytes.length; i += 1)
		bytes[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
	return bytes;
}

/**
 * RFC 8785 canonical JSON for the flat objects this protocol authenticates:
 * string and whole-number members only, which is all it uses.
 */
export function canonicalJson(
	members: Record<string, string | number>,
): Uint8Array<ArrayBuffer> {
	for (const value of Object.values(members))
		if (typeof value === "number" && !Number.isSafeInteger(value))
			throw new Error("Only whole numbers can be canonicalized here");
	const text = `{${Object.keys(members)
		.sort()
		.map((key) => `${JSON.stringify(key)}:${JSON.stringify(members[key])}`)
		.join(",")}}`;
	return new TextEncoder().encode(text);
}

export function requestAad(
	binding: E2eeBinding,
	field: string,
): Uint8Array<ArrayBuffer> {
	return canonicalJson({
		purpose: "aci.e2ee.request.v2",
		algo: E2EE_ALGO,
		model: binding.model,
		field,
		nonce: binding.nonce,
		ts: binding.ts,
	});
}

export function responseAad(
	binding: E2eeBinding,
	id: string,
	field: string,
): Uint8Array<ArrayBuffer> {
	return canonicalJson({
		purpose: "aci.e2ee.response.v2",
		algo: E2EE_ALGO,
		model: binding.model,
		id,
		field,
		nonce: binding.nonce,
		ts: binding.ts,
	});
}

export type E2eeKeyPair = {
	privateKey: CryptoKey;
	publicKey: Uint8Array<ArrayBuffer>;
};

export async function generateKeyPair(): Promise<E2eeKeyPair> {
	const pair = (await crypto.subtle.generateKey({ name: "X25519" }, false, [
		"deriveBits",
	])) as CryptoKeyPair;
	return {
		privateKey: pair.privateKey,
		publicKey: new Uint8Array(
			await crypto.subtle.exportKey("raw", pair.publicKey),
		),
	};
}

/** ECDH, then HKDF-SHA256 with no salt, to one AES-256-GCM key. */
async function fieldKey(
	privateKey: CryptoKey,
	peerPublic: Uint8Array<ArrayBuffer>,
): Promise<CryptoKey> {
	if (peerPublic.byteLength !== KEY_BYTES)
		throw new Error("An X25519 public key is 32 bytes");
	const peer = await crypto.subtle.importKey(
		"raw",
		peerPublic,
		{ name: "X25519" },
		false,
		[],
	);
	const shared = await crypto.subtle.deriveBits(
		{ name: "X25519", public: peer },
		privateKey,
		256,
	);
	const material = await crypto.subtle.importKey("raw", shared, "HKDF", false, [
		"deriveKey",
	]);
	return crypto.subtle.deriveKey(
		{
			name: "HKDF",
			hash: "SHA-256",
			salt: new Uint8Array(0),
			info: HKDF_INFO,
		},
		material,
		{ name: "AES-GCM", length: 256 },
		false,
		["encrypt", "decrypt"],
	);
}

/**
 * Seal one field: hex of the one-time public key, the 12-byte nonce, then the
 * ciphertext with its tag. A new key and nonce are made for every field.
 */
export async function sealField(
	plaintext: string,
	recipientPublic: Uint8Array<ArrayBuffer>,
	aad: Uint8Array<ArrayBuffer>,
): Promise<string> {
	const oneTime = await generateKeyPair();
	const key = await fieldKey(oneTime.privateKey, recipientPublic);
	const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
	const sealed = new Uint8Array(
		await crypto.subtle.encrypt(
			{ name: "AES-GCM", iv, additionalData: aad },
			key,
			new TextEncoder().encode(plaintext),
		),
	);
	const envelope = new Uint8Array(KEY_BYTES + IV_BYTES + sealed.byteLength);
	envelope.set(oneTime.publicKey, 0);
	envelope.set(iv, KEY_BYTES);
	envelope.set(sealed, KEY_BYTES + IV_BYTES);
	return toHex(envelope);
}

/** Open a field sealed to `recipientPrivate`. Throws unless every bound value matches. */
export async function openField(
	envelopeHex: string,
	recipientPrivate: CryptoKey,
	aad: Uint8Array<ArrayBuffer>,
): Promise<string> {
	const envelope = fromHex(envelopeHex);
	if (envelope.byteLength < KEY_BYTES + IV_BYTES + TAG_BYTES)
		throw new Error("Sealed field is too short");
	const key = await fieldKey(recipientPrivate, envelope.slice(0, KEY_BYTES));
	const opened = await crypto.subtle.decrypt(
		{
			name: "AES-GCM",
			iv: envelope.slice(KEY_BYTES, KEY_BYTES + IV_BYTES),
			additionalData: aad,
		},
		key,
		envelope.slice(KEY_BYTES + IV_BYTES),
	);
	return new TextDecoder("utf-8", { fatal: true }).decode(opened);
}

/** An assistant turn that only calls tools: no text to seal. */
export function isToolCallTurn(message: {
	role?: unknown;
	content?: unknown;
	tool_calls?: unknown;
}): boolean {
	return (
		message.role === "assistant" &&
		(message.content === null ||
			message.content === undefined ||
			message.content === "") &&
		Array.isArray(message.tool_calls) &&
		message.tool_calls.length > 0
	);
}

type ChatMessage = {
	role?: unknown;
	content?: unknown;
	[key: string]: unknown;
};
export type ChatRequestBody = {
	model: string;
	messages: ChatMessage[];
	[key: string]: unknown;
};

/**
 * Seal every message's text. A message whose content is not plain text is
 * refused: nothing here will send content it has not sealed. The one message
 * left as it is: an assistant turn that only calls tools (no text), as coding
 * agents send. E2EE v2 defines no sealed form for tool calls, so their names
 * and arguments stay readable to the relay and the gateway.
 */
export async function sealChatRequest(
	body: ChatRequestBody,
	gatewayPublic: Uint8Array<ArrayBuffer>,
	binding: E2eeBinding,
): Promise<ChatRequestBody> {
	if (body.model !== binding.model)
		throw new Error("The sealed model must be the request's model");
	if (!Array.isArray(body.messages) || body.messages.length === 0)
		throw new Error("A chat request needs messages");
	if (!body.messages.some((message) => !isToolCallTurn(message)))
		throw new Error("A chat request needs at least one message with text");
	const messages = await Promise.all(
		body.messages.map(async (message, index) => {
			if (isToolCallTurn(message)) return { ...message, content: null };
			if (typeof message.content !== "string" || message.content === "")
				throw new Error("Only plain-text messages can be sent encrypted");
			return {
				...message,
				content: await sealField(
					message.content,
					gatewayPublic,
					requestAad(binding, `messages.${index}.content`),
				),
			};
		}),
	);
	return { ...body, messages };
}

/** The reply fields the protocol seals, under `message` or a streamed `delta`. */
const REPLY_FIELDS = ["content", "reasoning", "reasoning_content"] as const;

/**
 * Open the sealed text in one reply object: a whole chat completion, or one
 * streamed chunk. A sealed field that does not open is an error, never passed
 * through as text.
 */
export async function openChatReply<T extends Record<string, unknown>>(
	reply: T,
	clientPrivate: CryptoKey,
	binding: E2eeBinding,
): Promise<T> {
	if (!Array.isArray(reply.choices)) return reply;
	const id = typeof reply.id === "string" ? reply.id : "";
	const choices = await Promise.all(
		(reply.choices as Record<string, unknown>[]).map(async (choice, index) => {
			const opened: Record<string, unknown> = { ...choice };
			for (const part of ["message", "delta"] as const) {
				const holder = choice[part];
				if (!holder || typeof holder !== "object") continue;
				const fields = { ...(holder as Record<string, unknown>) };
				for (const name of REPLY_FIELDS) {
					const value = fields[name];
					if (typeof value !== "string" || value === "") continue;
					fields[name] = await openField(
						value,
						clientPrivate,
						responseAad(binding, id, `choices.${index}.${part}.${name}`),
					);
				}
				opened[part] = fields;
			}
			return opened;
		}),
	);
	return { ...reply, choices };
}
