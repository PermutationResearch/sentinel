import assert from "node:assert/strict";
import {
	createHash,
	generateKeyPairSync,
	randomBytes,
	sign,
} from "node:crypto";
import test from "node:test";
import { isoCBOR } from "@simplewebauthn/server/helpers";
import { Hono } from "hono";
import { memoryPasskeyStore } from "../src/chat-passkeys.js";
import { createChatPasskeyRouter } from "../src/routes/chat-passkeys.js";
import type { HonoEnv } from "../src/types.js";
import type { User } from "../src/user-types.js";

// A real P-256 key stands in for the password manager, so the library's
// signature checks run for real. Accounts and the session are stand-ins.

const SITE = "https://chat.example.test";
const OTHER_SITE = "https://chat.attacker.test";

const b64 = (bytes: Uint8Array) => Buffer.from(bytes).toString("base64url");
const u16 = (n: number) => Buffer.from([n >> 8, n & 0xff]);
const u32 = (n: number) => {
	const out = Buffer.alloc(4);
	out.writeUInt32BE(n);
	return out;
};

/** `synced` keeps the use counter at 0, as Google's and Apple's synced passkeys do. */
function softwarePasskey({ synced = false } = {}) {
	const rpId = new URL(SITE).hostname;
	const { privateKey, publicKey } = generateKeyPairSync("ec", {
		namedCurve: "P-256",
	});
	const jwk = publicKey.export({ format: "jwk" }) as { x: string; y: string };
	const rawId = randomBytes(16);
	const coseKey = isoCBOR.encode(
		new Map<number, number | Uint8Array>([
			[1, 2],
			[3, -7],
			[-1, 1],
			[-2, Buffer.from(jwk.x, "base64url")],
			[-3, Buffer.from(jwk.y, "base64url")],
		]),
	);
	const rpIdHash = createHash("sha256").update(rpId).digest();
	const clientData = (type: string, challenge: string, origin: string) =>
		Buffer.from(
			JSON.stringify({ type, challenge, origin, crossOrigin: false }),
		);
	let counter = 0;
	const id = b64(rawId);
	return {
		id,
		register(challenge: string, origin = SITE) {
			// Flags: user present, user verified, credential data included.
			const authData = Buffer.concat([
				rpIdHash,
				Buffer.from([0x45]),
				u32(counter),
				Buffer.alloc(16),
				u16(rawId.length),
				rawId,
				Buffer.from(coseKey),
			]);
			const attestationObject = isoCBOR.encode(
				new Map<string, unknown>([
					["fmt", "none"],
					["attStmt", new Map()],
					["authData", new Uint8Array(authData)],
				]) as never,
			);
			return {
				id,
				rawId: id,
				type: "public-key",
				clientExtensionResults: {},
				response: {
					clientDataJSON: b64(clientData("webauthn.create", challenge, origin)),
					attestationObject: b64(attestationObject),
					transports: ["internal"],
				},
			};
		},
		signIn(challenge: string, origin = SITE, signer = privateKey) {
			if (!synced) counter += 1;
			const authData = Buffer.concat([
				rpIdHash,
				Buffer.from([0x05]),
				u32(counter),
			]);
			const data = clientData("webauthn.get", challenge, origin);
			const signature = sign(
				"sha256",
				Buffer.concat([authData, createHash("sha256").update(data).digest()]),
				signer,
			);
			return {
				id,
				rawId: id,
				type: "public-key",
				clientExtensionResults: {},
				response: {
					clientDataJSON: b64(data),
					authenticatorData: b64(authData),
					signature: b64(signature),
				},
			};
		},
	};
}

function memoryStore() {
	const entries = new Map<string, unknown>();
	return {
		get: async <T>(key: string) => (entries.get(key) as T) ?? null,
		set: async <T>(key: string, value: T) => {
			entries.set(key, value);
		},
		setNx: async (key: string, value: string) => {
			if (entries.has(key)) return false;
			entries.set(key, value);
			return true;
		},
		del: async (key: string) => {
			entries.delete(key);
		},
	};
}

function harness() {
	const users = new Map<string, User>(
		["ana", "ben"].map((name) => [
			name,
			{ id: name, email: `${name}@example.test`, emailVerified: true } as User,
		]),
	);
	const sessions: string[] = [];
	const app = new Hono<HonoEnv>();
	// Stands in for the session middleware that guards /chat/passkeys.
	app.use("*", async (c, next) => {
		const user = users.get(c.req.header("x-test-user") ?? "");
		if (user) c.set("user", user);
		await next();
	});
	app.route(
		"/chat",
		createChatPasskeyRouter({
			rpName: "Private Chat",
			baseUrl: SITE,
			store: memoryStore(),
			passkeys: memoryPasskeyStore(),
			findUserById: async (id) => users.get(id),
			startSession: async (_c, user) => {
				sessions.push(user.id);
			},
			now: () => 1_000,
		}),
	);
	const call = (
		method: string,
		path: string,
		options: { body?: unknown; as?: string } = {},
	) =>
		app.request(`${SITE}${path}`, {
			method,
			headers: {
				"content-type": "application/json",
				...(options.as ? { "x-test-user": options.as } : {}),
			},
			body:
				options.body === undefined ? undefined : JSON.stringify(options.body),
		});
	async function challengeFor(path: string, as?: string): Promise<string> {
		const response = await call("POST", path, { body: {}, as });
		assert.equal(response.status, 200, `${path} gives a challenge`);
		return ((await response.json()) as { challenge: string }).challenge;
	}
	async function add(as: string, key = softwarePasskey()) {
		const challenge = await challengeFor("/chat/passkeys/options", as);
		return call("POST", "/chat/passkeys/verify", {
			body: { response: key.register(challenge) },
			as,
		});
	}
	async function signIn(
		key: ReturnType<typeof softwarePasskey>,
		origin = SITE,
	) {
		const challenge = await challengeFor("/chat/passkey-login/options");
		const body = { response: key.signIn(challenge, origin) };
		return {
			response: await call("POST", "/chat/passkey-login/verify", { body }),
			body,
		};
	}
	return { call, add, signIn, sessions, challengeFor };
}

test("an account adds a passkey, then signs in with it and no email address", async () => {
	const h = harness();
	const key = softwarePasskey();
	assert.equal((await h.add("ana", key)).status, 200);

	const listed = await h.call("GET", "/chat/passkeys", { as: "ana" });
	const { passkeys } = (await listed.json()) as {
		passkeys: Record<string, unknown>[];
	};
	assert.equal(passkeys.length, 1);
	assert.equal(passkeys[0]?.id, key.id);
	assert.equal(
		"publicKey" in (passkeys[0] ?? {}),
		false,
		"the page never sees the stored key",
	);

	const { response } = await h.signIn(key);
	assert.equal(response.status, 200);
	assert.deepEqual(await response.json(), {
		signedIn: true,
		email: "ana@example.test",
	});
	assert.deepEqual(
		h.sessions,
		["ana"],
		"the passkey's own account is signed in",
	);
});

test("a sign-in challenge works once, even for a passkey whose counter stays at 0", async () => {
	const h = harness();
	const key = softwarePasskey({ synced: true });
	await h.add("ana", key);
	const first = await h.signIn(key);
	assert.equal(first.response.status, 200);
	const replay = await h.call("POST", "/chat/passkey-login/verify", {
		body: first.body,
	});
	assert.equal(
		replay.status,
		400,
		"the same signed answer cannot sign in twice",
	);
	assert.deepEqual(h.sessions, ["ana"]);
});

test("a passkey made for another site does not work here", async () => {
	const h = harness();
	const key = softwarePasskey();
	const challenge = await h.challengeFor("/chat/passkeys/options", "ana");
	const added = await h.call("POST", "/chat/passkeys/verify", {
		body: { response: key.register(challenge, OTHER_SITE) },
		as: "ana",
	});
	assert.equal(added.status, 400, "registration from another origin");

	await h.add("ana", key);
	const { response } = await h.signIn(key, OTHER_SITE);
	assert.equal(response.status, 400, "sign-in from another origin");
	assert.deepEqual(h.sessions, []);
});

test("one account's challenge cannot add a passkey to another account", async () => {
	const h = harness();
	const key = softwarePasskey();
	const anasChallenge = await h.challengeFor("/chat/passkeys/options", "ana");
	const added = await h.call("POST", "/chat/passkeys/verify", {
		body: { response: key.register(anasChallenge) },
		as: "ben",
	});
	assert.equal(added.status, 400);
	const listed = await h.call("GET", "/chat/passkeys", { as: "ben" });
	assert.deepEqual(await listed.json(), { passkeys: [] });
});

test("a forged signature does not sign anyone in", async () => {
	const h = harness();
	const key = softwarePasskey();
	await h.add("ana", key);
	const challenge = await h.challengeFor("/chat/passkey-login/options");
	const stranger = generateKeyPairSync("ec", {
		namedCurve: "P-256",
	}).privateKey;
	const forged = key.signIn(challenge, SITE, stranger);
	const response = await h.call("POST", "/chat/passkey-login/verify", {
		body: { response: forged },
	});
	assert.equal(response.status, 400);
	assert.deepEqual(h.sessions, []);
});

test("an account removes only its own passkeys, and a removed one stops working", async () => {
	const h = harness();
	const key = softwarePasskey();
	await h.add("ana", key);
	const path = `/chat/passkeys/${encodeURIComponent(key.id)}`;
	assert.equal(
		(await h.call("DELETE", path, { as: "ben" })).status,
		404,
		"another account cannot remove it",
	);
	assert.equal((await h.call("DELETE", path, { as: "ana" })).status, 200);
	const { response } = await h.signIn(key);
	assert.equal(response.status, 400);
	assert.deepEqual(h.sessions, []);
});

test("managing passkeys needs a signed-in account", async () => {
	const h = harness();
	assert.equal((await h.call("GET", "/chat/passkeys")).status, 401);
	assert.equal(
		(await h.call("POST", "/chat/passkeys/options", { body: {} })).status,
		401,
	);
});
