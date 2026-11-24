/**
 * Email sign-in for chat — /chat/login*
 *
 * A person enters an email address and receives a one-time sign-in link. A
 * new address gets an account on its first link, so nobody handles an account
 * key. Opening the link proves the address, signs the browser in and, for a
 * new account, completes its email verification.
 *
 * The answer to a request is the same whether or not the address has an
 * account, so this cannot be used to find out who has one.
 *
 * The link carries its token after "#", which browsers never send to a
 * server: it stays out of request logs, and an email scanner that fetches the
 * link cannot use it, because only the page's script redeems it.
 */

import { createHash, randomBytes } from "node:crypto";
import { type Context, Hono } from "hono";
import type { HonoEnv } from "../types.js";
import type { User } from "../user-types.js";
import { errorResponse } from "../utils/error-response.js";

export type ChatLoginStore = {
	get<T>(key: string): Promise<T | null>;
	set<T>(key: string, value: T, ttlMs: number): Promise<void>;
	setNx(key: string, value: string, ttlMs: number): Promise<boolean>;
	del(key: string): Promise<void>;
};

export type ChatLoginDeps = {
	devMode: boolean;
	/** Public address of this server, for the link. */
	baseUrl: string;
	store: ChatLoginStore;
	findUserByEmail: (email: string) => Promise<User | undefined>;
	findUserById: (id: string) => Promise<User | undefined>;
	/** A new, unverified account with a one-time email verification token. */
	createUser: (email: string) => Promise<User>;
	verifyEmail: (verifyToken: string) => Promise<User | null>;
	/**
	 * A fresh verification token for an existing unverified account, or null.
	 * The database keeps only a hash of the token it issued, so a later link
	 * needs a new one.
	 */
	renewVerification: (email: string) => Promise<string | null>;
	/** Absent when no email sender is configured. */
	sendLink?: (to: string, link: string) => Promise<void>;
	verifyCaptcha: (
		token: string | undefined,
	) => Promise<{ ok: true } | { ok: false; error: string }>;
	/** Whether this address may create another account right now. */
	allowSignup: (c: Context<HonoEnv>) => Promise<boolean>;
	/** Signs the browser in as `user`. */
	startSession: (c: Context<HonoEnv>, user: User) => Promise<void>;
	linkTtlMs?: number;
	cooldownMs?: number;
};

type LinkRecord = { userId: string; verifyToken?: string };

const EMAIL = /^[^\s@]{1,64}@[^\s@]{1,253}\.[^\s@]{2,63}$/;
const SAME_ANSWER =
	"If that address can receive email, a sign-in link is on its way.";

const sha256 = (text: string) =>
	createHash("sha256").update(text).digest("hex");

export function createChatLoginRouter(deps: ChatLoginDeps): Hono<HonoEnv> {
	const linkTtlMs = deps.linkTtlMs ?? 15 * 60_000;
	const cooldownMs = deps.cooldownMs ?? 60_000;
	const chatUrl = `${deps.baseUrl.replace(/\/+$/, "")}/chat`;
	const linkKey = (token: string) => `sentinel:chatlogin:link:${sha256(token)}`;
	const router = new Hono<HonoEnv>();

	router.post("/login", async (c) => {
		const body = await c.req.json().catch(() => null);
		const email =
			typeof body?.email === "string" ? body.email.trim().toLowerCase() : "";
		if (!EMAIL.test(email) || email.length > 320)
			return errorResponse(c, 400, "Enter a valid email address");
		if (!deps.sendLink && !deps.devMode)
			return errorResponse(c, 503, "Email sign-in is not available yet");
		const captcha = await deps.verifyCaptcha(
			typeof body?.captchaToken === "string" ? body.captchaToken : undefined,
		);
		if (!captcha.ok) return errorResponse(c, 400, "Complete the check first");
		// One link a minute per address, whether or not it has an account.
		const fresh = await deps.store.setNx(
			`sentinel:chatlogin:cooldown:${sha256(email)}`,
			"1",
			cooldownMs,
		);
		if (!fresh)
			return errorResponse(
				c,
				429,
				"Wait a minute before asking for another link",
			);

		let user = await deps.findUserByEmail(email);
		if (!user) {
			if (!(await deps.allowSignup(c)))
				return errorResponse(
					c,
					429,
					"Too many new accounts from here; try later",
				);
			user = await deps.createUser(email);
		}
		const verifyToken = user.emailVerified
			? undefined
			: (user.emailVerifyToken ?? (await deps.renewVerification(email)));
		const token = randomBytes(32).toString("hex");
		const record: LinkRecord = {
			userId: user.id,
			...(verifyToken ? { verifyToken } : {}),
		};
		await deps.store.set(linkKey(token), record, linkTtlMs);
		const link = `${chatUrl}#login=${token}`;
		if (deps.sendLink) {
			try {
				await deps.sendLink(email, link);
			} catch {
				await deps.store.del(linkKey(token));
				return errorResponse(c, 502, "The email could not be sent; try again");
			}
		}
		return c.json({
			sent: true,
			message: SAME_ANSWER,
			// Development only: there may be no mailbox, so the link is shown.
			...(deps.devMode ? { devLink: link } : {}),
		});
	});

	router.post("/login/verify", async (c) => {
		const body = await c.req.json().catch(() => null);
		const token = typeof body?.token === "string" ? body.token : "";
		const expired = () =>
			errorResponse(c, 400, "This sign-in link is invalid or has expired");
		const key = linkKey(token);
		const record = await deps.store.get<LinkRecord>(key);
		if (!record) return expired();
		// Each link works once, even if opened twice at the same moment.
		if (!(await deps.store.setNx(`${key}:used`, "1", linkTtlMs)))
			return expired();
		await deps.store.del(key);
		if (record.verifyToken) await deps.verifyEmail(record.verifyToken);
		const user = await deps.findUserById(record.userId);
		if (!user) return expired();
		await deps.startSession(c, user);
		return c.json({ signedIn: true, email: user.email ?? null });
	});

	return router;
}
