import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { Hono } from "hono";
import { chatAppHtml } from "../src/chat-app/page.js";
import {
	type ChatLoginDeps,
	createChatLoginRouter,
} from "../src/routes/chat-login.js";
import type { HonoEnv } from "../src/types.js";
import type { User } from "../src/user-types.js";

// Accounts, email and the bot check are stand-ins; these tests cover the
// sign-in routes' own rules.

function memoryStore() {
	const entries = new Map<string, unknown>();
	return {
		entries,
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

function harness(options: Partial<ChatLoginDeps> & { existing?: User[] } = {}) {
	const users = new Map<string, User>(
		(options.existing ?? []).map((u) => [u.id, u]),
	);
	const sent: { to: string; link: string }[] = [];
	const sessions: string[] = [];
	const verified: string[] = [];
	const store = memoryStore();
	let created = 0;
	let renewed = 0;
	const deps: ChatLoginDeps = {
		devMode: false,
		baseUrl: "https://chat.example.test",
		store,
		findUserByEmail: async (email) =>
			[...users.values()].find((u) => u.email === email),
		findUserById: async (id) => users.get(id),
		createUser: async (email) => {
			created += 1;
			const user = {
				id: `new-${created}`,
				email,
				apiKey: `rep_${created}`,
				plan: "free",
				emailVerified: false,
				emailVerifyToken: `verify-${created}`,
			} as User;
			users.set(user.id, user);
			return user;
		},
		verifyEmail: async (token) => {
			verified.push(token);
			const user = [...users.values()].find(
				(u) => u.emailVerifyToken === token,
			);
			if (!user) return null;
			user.emailVerified = true;
			return user;
		},
		renewVerification: async (email) => {
			const user = [...users.values()].find((u) => u.email === email);
			if (!user || user.emailVerified) return null;
			renewed += 1;
			user.emailVerifyToken = `renewed-${renewed}`;
			return user.emailVerifyToken;
		},
		sendLink: async (to, link) => {
			sent.push({ to, link });
		},
		verifyCaptcha: async () => ({ ok: true }),
		allowSignup: async () => true,
		startSession: async (c, user) => {
			sessions.push(user.id);
			c.header("x-test-session", user.id);
		},
		...options,
	};
	const app = new Hono<HonoEnv>();
	app.route("/", createChatLoginRouter(deps));
	const post = async (path: string, body: unknown) => {
		const response = await app.request(path, {
			method: "POST",
			headers: { "content-type": "application/json" },
			body: JSON.stringify(body),
		});
		return {
			status: response.status,
			headers: response.headers,
			body: await response.json(),
		};
	};
	const tokenOf = (link: string) =>
		new URL(link).hash.match(/login=([0-9a-f]+)/)?.[1] ?? "";
	return {
		post,
		sent,
		sessions,
		verified,
		store,
		users,
		tokenOf,
		created: () => created,
		renewed: () => renewed,
	};
}

test("an unconfirmed account whose store kept no raw token gets a fresh one in its link", async () => {
	// The database keeps only a hash of the token it issued, so the account
	// comes back without one, as here.
	const h = harness({
		existing: [
			{
				id: "waiting",
				email: "late@example.test",
				apiKey: "rep_waiting",
				plan: "free",
				emailVerified: false,
			} as User,
		],
	});
	assert.equal(
		(await h.post("/login", { email: "late@example.test" })).status,
		200,
	);
	assert.equal(h.renewed(), 1, "a fresh token was issued");
	const opened = await h.post("/login/verify", {
		token: h.tokenOf(h.sent[0].link),
	});
	assert.equal(opened.status, 200);
	assert.deepEqual(h.verified, ["renewed-1"]);
	assert.equal(h.users.get("waiting")?.emailVerified, true, "now confirmed");
});

test("a confirmed account's link renews nothing", async () => {
	const h = harness({
		existing: [
			{
				id: "done",
				email: "done@example.test",
				apiKey: "rep_done",
				plan: "free",
				emailVerified: true,
			} as User,
		],
	});
	await h.post("/login", { email: "done@example.test" });
	assert.equal(h.renewed(), 0);
	await h.post("/login/verify", { token: h.tokenOf(h.sent[0].link) });
	assert.deepEqual(h.verified, [], "nothing to verify");
});

test("a new address gets an account and a one-time link that signs it in", async () => {
	const h = harness();
	const asked = await h.post("/login", { email: "  New@Example.TEST " });
	assert.equal(asked.status, 200);
	assert.equal(
		asked.body.devLink,
		undefined,
		"never shown outside development",
	);
	assert.equal(h.created(), 1);
	const [mail] = h.sent;
	assert.equal(mail.to, "new@example.test");
	const link = new URL(mail.link);
	assert.equal(
		`${link.origin}${link.pathname}`,
		"https://chat.example.test/chat",
	);
	assert.equal(link.search, "", "the token is never in what a server receives");
	assert.match(link.hash, /^#login=[0-9a-f]{64}$/);
	assert.equal(
		[...h.store.entries.keys()].some((key) =>
			key.includes(h.tokenOf(mail.link)),
		),
		false,
		"only a hash of the token is stored",
	);

	const opened = await h.post("/login/verify", { token: h.tokenOf(mail.link) });
	assert.equal(opened.status, 200);
	assert.deepEqual(opened.body, { signedIn: true, email: "new@example.test" });
	assert.deepEqual(h.sessions, ["new-1"]);
	assert.deepEqual(h.verified, ["verify-1"], "the link proves the address");

	const again = await h.post("/login/verify", { token: h.tokenOf(mail.link) });
	assert.equal(again.status, 400, "a link works once");
	assert.equal(h.sessions.length, 1);
});

test("a link opened twice at the same moment signs in only once", async () => {
	const h = harness();
	await h.post("/login", { email: "twice@example.test" });
	const token = h.tokenOf(h.sent[0].link);
	const results = await Promise.all([
		h.post("/login/verify", { token }),
		h.post("/login/verify", { token }),
	]);
	assert.deepEqual(results.map((r) => r.status).sort(), [200, 400]);
	assert.equal(h.sessions.length, 1);
});

test("an existing address gets a link and no second account, with the same answer", async () => {
	const existing = {
		id: "u1",
		email: "old@example.test",
		emailVerified: true,
	} as User;
	const h = harness({ existing: [existing] });
	const known = await h.post("/login", { email: "old@example.test" });
	const unknown = await h.post("/login", { email: "someone@example.test" });
	assert.equal(
		known.body.message,
		unknown.body.message,
		"no hint who has an account",
	);
	assert.equal(h.created(), 1, "only the unknown address made an account");
	const opened = await h.post("/login/verify", {
		token: h.tokenOf(h.sent[0].link),
	});
	assert.equal(opened.status, 200);
	assert.deepEqual(h.sessions, ["u1"]);
	assert.deepEqual(h.verified, [], "an already verified account is left alone");
});

test("bad tokens, bad addresses and failed bot checks get nothing", async () => {
	const h = harness();
	for (const token of ["", "abc", "ZZ".repeat(32), "ab".repeat(32)])
		assert.equal((await h.post("/login/verify", { token })).status, 400, token);
	for (const email of ["", "no-at-sign", "a@b", "a b@example.test", 5])
		assert.equal(
			(await h.post("/login", { email })).status,
			400,
			String(email),
		);

	const robot = harness({
		verifyCaptcha: async () => ({ ok: false, error: "bad" }),
	});
	assert.equal(
		(await robot.post("/login", { email: "x@example.test" })).status,
		400,
	);
	assert.equal(robot.sent.length + robot.created(), 0);
	assert.equal(h.sessions.length, 0);
});

test("asking again within a minute, or making too many accounts, is refused", async () => {
	const h = harness();
	assert.equal(
		(await h.post("/login", { email: "a@example.test" })).status,
		200,
	);
	const soon = await h.post("/login", { email: "A@example.test" });
	assert.equal(soon.status, 429, "the same address, however it is written");
	assert.equal(h.sent.length, 1);

	const crowded = harness({ allowSignup: async () => false });
	assert.equal(
		(await crowded.post("/login", { email: "b@example.test" })).status,
		429,
	);
	assert.equal(crowded.created(), 0);
});

test("without an email sender, sign-in is unavailable unless in development", async () => {
	const off = harness({ sendLink: undefined });
	assert.equal(
		(await off.post("/login", { email: "a@example.test" })).status,
		503,
	);
	assert.equal(off.created(), 0);

	const dev = harness({ sendLink: undefined, devMode: true });
	const asked = await dev.post("/login", { email: "a@example.test" });
	assert.equal(asked.status, 200);
	assert.match(
		asked.body.devLink,
		/^https:\/\/chat\.example\.test\/chat#login=[0-9a-f]{64}$/,
	);
	assert.equal(
		(
			await dev.post("/login/verify", {
				token: dev.tokenOf(asked.body.devLink),
			})
		).status,
		200,
	);

	const broken = harness({
		sendLink: async () => {
			throw new Error("provider down");
		},
	});
	const failed = await broken.post("/login", { email: "a@example.test" });
	assert.equal(failed.status, 502);
	assert.equal(
		[...broken.store.entries.keys()].filter((key) => key.includes(":link:"))
			.length,
		0,
		"an unsent link is not left usable",
	);
});

test("the page shows the bot check, and allows its host, only when it is set up", () => {
	const base = { name: "Chat", prompts: 10, windowMs: 86_400_000 };
	const plain = chatAppHtml(base);
	assert.doesNotMatch(plain, /challenges\.cloudflare\.com/);
	assert.match(
		plain,
		/data-turnstile-site-key=""/,
		"the app is told there is no bot check",
	);
	assert.doesNotMatch(
		plain,
		/id="signup-form"|id="reveal"/,
		"no key handed out at sign-up",
	);
	const checked = chatAppHtml({ ...base, turnstileSiteKey: 'site"key' });
	// The app draws the check itself once it has mounted, so the script loads in explicit mode.
	assert.match(checked, /data-turnstile-site-key="site&quot;key"/);
	assert.match(
		checked,
		/<script src="https:\/\/challenges\.cloudflare\.com\/turnstile\/v0\/api\.js\?render=explicit" async defer><\/script>/,
	);
});

// ─── Through the real application ────────────────────────────────────────────

test("the application signs a browser in from an emailed link", async () => {
	const dir = mkdtempSync(join(tmpdir(), "chat-login-"));
	const environment: Record<string, string> = {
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
		FREE_CHAT_PROVIDER: "",
		RESEND_API_KEY: "",
		TURNSTILE_SITE_KEY: "site-key-test",
		TURNSTILE_SECRET_KEY: "",
	};
	Object.assign(process.env, environment);
	try {
		const { app } = (await import(
			`../src/index.ts?t=${Date.now()}`
		)) as typeof import("../src/index.js");
		const post = async (path: string, body: unknown, cookie?: string) =>
			app.request(`http://localhost:8000${path}`, {
				method: "POST",
				headers: {
					"Content-Type": "application/json",
					...(cookie ? { cookie } : {}),
				},
				body: JSON.stringify(body),
			});

		const page = await app.request("http://localhost:8000/chat");
		const policy = page.headers.get("content-security-policy") ?? "";
		assert.match(
			policy,
			/script-src 'self' https:\/\/challenges\.cloudflare\.com;/,
		);
		assert.match(policy, /frame-src https:\/\/challenges\.cloudflare\.com;/);
		assert.match(await page.text(), /data-turnstile-site-key="site-key-test"/);

		const asked = await post("/chat/login", { email: "browser@test.local" });
		assert.equal(asked.status, 200, await asked.clone().text());
		const { devLink } = (await asked.json()) as { devLink: string };
		const token = new URL(devLink).hash.slice("#login=".length);

		const opened = await post("/chat/login/verify", { token });
		assert.equal(opened.status, 200);
		const setCookie = opened.headers.get("set-cookie") ?? "";
		assert.match(setCookie, /HttpOnly/i);
		assert.match(setCookie, /SameSite=Strict/i);
		const cookie = setCookie.split(";")[0];
		const session = await app.request("http://localhost:8000/chat/session", {
			headers: { cookie },
		});
		assert.deepEqual(await session.json(), {
			signedIn: true,
			email: "browser@test.local",
		});
		const allowance = await app.request(
			"http://localhost:8000/chat/v1/allowance",
			{
				headers: { cookie },
			},
		);
		assert.equal(allowance.status, 200, "the session works for chat");

		assert.equal(
			(await post("/chat/login/verify", { token })).status,
			400,
			"used once",
		);
	} finally {
		for (const name of Object.keys(environment)) delete process.env[name];
		rmSync(dir, { recursive: true, force: true });
	}
});
