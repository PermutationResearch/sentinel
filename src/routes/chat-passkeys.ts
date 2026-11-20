/**
 * Passkeys for chat — /chat/passkeys* and /chat/passkey-login/*
 *
 * A signed-in person can add a passkey, which their password manager or
 * device keeps (Google Password Manager, iCloud Keychain, 1Password, a
 * security key). Later they sign in with it instead of an emailed link, with
 * no email address to type: the passkey says which account it belongs to.
 *
 * Every ceremony uses a fresh challenge that works once and expires after
 * five minutes. Signature checks are done by @simplewebauthn/server.
 */

import { createHash } from "node:crypto";
import {
	type AuthenticationResponseJSON,
	generateAuthenticationOptions,
	generateRegistrationOptions,
	type RegistrationResponseJSON,
	verifyAuthenticationResponse,
	verifyRegistrationResponse,
} from "@simplewebauthn/server";
import { type Context, Hono } from "hono";
import {
	type ChatPasskey,
	type ChatPasskeyStore,
	MAX_PASSKEYS_PER_ACCOUNT,
} from "../chat-passkeys.js";
import type { HonoEnv } from "../types.js";
import type { User } from "../user-types.js";
import { errorResponse } from "../utils/error-response.js";
import type { ChatLoginStore } from "./chat-login.js";

export type ChatPasskeyDeps = {
	/** The name a password manager shows next to the passkey. */
	rpName: string;
	/** Public address of this server; passkeys are tied to its host name. */
	baseUrl: string;
	store: ChatLoginStore;
	passkeys: ChatPasskeyStore;
	findUserById: (id: string) => Promise<User | undefined>;
	/** Signs the browser in as `user`. */
	startSession: (c: Context<HonoEnv>, user: User) => Promise<void>;
	now?: () => number;
	challengeTtlMs?: number;
};

const sha256 = (text: string) =>
	createHash("sha256").update(text).digest("hex");

/** What the page may see about a passkey: never its key. */
function describe(passkey: ChatPasskey) {
	return {
		id: passkey.id,
		createdAt: passkey.createdAt,
		lastUsedAt: passkey.lastUsedAt,
		synced: passkey.backedUp,
	};
}

/** The challenge the browser signed, read from its client data. */
function signedChallenge(response: unknown): string | null {
	try {
		const encoded = (response as { response?: { clientDataJSON?: unknown } })
			.response?.clientDataJSON;
		if (typeof encoded !== "string" || encoded.length > 4096) return null;
		const data = JSON.parse(Buffer.from(encoded, "base64url").toString("utf8"));
		return typeof data?.challenge === "string" ? data.challenge : null;
	} catch {
		return null;
	}
}

export function createChatPasskeyRouter(deps: ChatPasskeyDeps): Hono<HonoEnv> {
	const now = deps.now ?? Date.now;
	const ttl = deps.challengeTtlMs ?? 5 * 60_000;
	const origin = new URL(deps.baseUrl).origin;
	const rpID = new URL(deps.baseUrl).hostname;
	const registrationKey = (userId: string) =>
		`sentinel:chatpasskey:register:${userId}`;
	const signInKey = (challenge: string) =>
		`sentinel:chatpasskey:signin:${sha256(challenge)}`;
	const router = new Hono<HonoEnv>();

	/** Takes a challenge once: a second use, even at the same moment, fails. */
	async function claim(key: string): Promise<boolean> {
		if (!(await deps.store.setNx(`${key}:used`, "1", ttl))) return false;
		await deps.store.del(key);
		return true;
	}

	function account(c: Context<HonoEnv>): User | Response {
		return c.get("user") ?? errorResponse(c, 401, "Sign in to chat");
	}

	router.get("/passkeys", async (c) => {
		const user = account(c);
		if (user instanceof Response) return user;
		const list = await deps.passkeys.listByUser(user.id);
		return c.json({ passkeys: list.map(describe) });
	});

	router.post("/passkeys/options", async (c) => {
		const user = account(c);
		if (user instanceof Response) return user;
		const existing = await deps.passkeys.listByUser(user.id);
		if (existing.length >= MAX_PASSKEYS_PER_ACCOUNT)
			return errorResponse(
				c,
				409,
				"This account has the most passkeys it can keep; remove one first",
			);
		const options = await generateRegistrationOptions({
			rpName: deps.rpName,
			rpID,
			userName: user.email ?? user.id,
			userDisplayName: user.email ?? "",
			userID: new TextEncoder().encode(user.id),
			attestationType: "none",
			excludeCredentials: existing.map((passkey) => ({
				id: passkey.id,
				transports: passkey.transports as never,
			})),
			// A discoverable passkey: signing in needs no email address.
			authenticatorSelection: {
				residentKey: "required",
				userVerification: "preferred",
			},
			timeout: ttl,
		});
		await deps.store.set(registrationKey(user.id), options.challenge, ttl);
		return c.json(options);
	});

	router.post("/passkeys/verify", async (c) => {
		const user = account(c);
		if (user instanceof Response) return user;
		const body = await c.req.json().catch(() => null);
		const failed = (message = "The passkey could not be added; try again") =>
			errorResponse(c, 400, message);
		const key = registrationKey(user.id);
		const challenge = await deps.store.get<string>(key);
		if (!challenge || signedChallenge(body?.response) !== challenge)
			return failed();
		if (!(await claim(key))) return failed();
		let verification: Awaited<ReturnType<typeof verifyRegistrationResponse>>;
		try {
			verification = await verifyRegistrationResponse({
				response: body.response as RegistrationResponseJSON,
				expectedChallenge: challenge,
				expectedOrigin: origin,
				expectedRPID: rpID,
				requireUserVerification: false,
			});
		} catch {
			return failed();
		}
		if (!verification.verified) return failed();
		const { credential, credentialBackedUp } = verification.registrationInfo;
		if (await deps.passkeys.get(credential.id))
			return failed("That passkey is already added");
		if (
			(await deps.passkeys.listByUser(user.id)).length >=
			MAX_PASSKEYS_PER_ACCOUNT
		)
			return errorResponse(
				c,
				409,
				"This account has the most passkeys it can keep; remove one first",
			);
		const passkey: ChatPasskey = {
			id: credential.id,
			userId: user.id,
			publicKey: Buffer.from(credential.publicKey).toString("base64url"),
			counter: credential.counter,
			transports: credential.transports ?? [],
			backedUp: credentialBackedUp,
			createdAt: now(),
			lastUsedAt: null,
		};
		await deps.passkeys.add(passkey);
		return c.json({ added: true, passkey: describe(passkey) });
	});

	router.delete("/passkeys/:id", async (c) => {
		const user = account(c);
		if (user instanceof Response) return user;
		const removed = await deps.passkeys.remove(user.id, c.req.param("id"));
		if (!removed) return errorResponse(c, 404, "No such passkey");
		return c.json({ removed: true });
	});

	router.post("/passkey-login/options", async (c) => {
		// No list of allowed passkeys: the password manager offers the ones it
		// holds for this site, so nobody learns which accounts exist.
		const options = await generateAuthenticationOptions({
			rpID,
			userVerification: "preferred",
			timeout: ttl,
		});
		await deps.store.set(signInKey(options.challenge), "1", ttl);
		return c.json(options);
	});

	router.post("/passkey-login/verify", async (c) => {
		const body = await c.req.json().catch(() => null);
		const failed = () =>
			errorResponse(c, 400, "That passkey did not work; try again");
		const challenge = signedChallenge(body?.response);
		if (!challenge) return failed();
		const key = signInKey(challenge);
		if (!(await deps.store.get(key))) return failed();
		if (!(await claim(key))) return failed();
		const response = body.response as AuthenticationResponseJSON;
		const passkey =
			typeof response?.id === "string"
				? await deps.passkeys.get(response.id)
				: undefined;
		if (!passkey)
			return errorResponse(
				c,
				400,
				"This passkey is not linked to an account here; sign in with email",
			);
		let verification: Awaited<ReturnType<typeof verifyAuthenticationResponse>>;
		try {
			verification = await verifyAuthenticationResponse({
				response,
				expectedChallenge: challenge,
				expectedOrigin: origin,
				expectedRPID: rpID,
				credential: {
					id: passkey.id,
					publicKey: Buffer.from(passkey.publicKey, "base64url"),
					counter: passkey.counter,
					transports: passkey.transports as never,
				},
				requireUserVerification: false,
			});
		} catch {
			return failed();
		}
		if (!verification.verified) return failed();
		await deps.passkeys.markUsed(
			passkey.id,
			verification.authenticationInfo.newCounter,
			now(),
		);
		const user = await deps.findUserById(passkey.userId);
		if (!user) return failed();
		await deps.startSession(c, user);
		return c.json({ signedIn: true, email: user.email ?? null });
	});

	return router;
}
