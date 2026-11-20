import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { Hono } from "hono";
import { createChatAllowance } from "../src/chat-allowance.js";
import {
	CHAT_PLAN_IDS,
	CHAT_PROMPTS_PER_DAY,
	chatPromptsPerDay,
	isChatPlan,
	type PlanId,
} from "../src/plans.js";
import {
	type ChatBillingDeps,
	createChatBillingRouter,
} from "../src/routes/chat-billing.js";
import type { HonoEnv } from "../src/types.js";
import type { User } from "../src/user-types.js";

// Stripe is a stand-in: these tests cover the routes' own rules.

function harness(
	options: {
		devMode?: boolean;
		user?: Partial<User> | null;
		sellable?: boolean;
	} = {},
) {
	const calls: { kind: string; args: unknown[] }[] = [];
	const user = {
		id: "u1",
		apiKey: "rep_user",
		plan: "free",
		...options.user,
	} as User;
	const deps: ChatBillingDeps = {
		devMode: options.devMode ?? false,
		baseUrl: "https://chat.example.test/",
		freePrompts: 10,
		sellable: () => options.sellable ?? true,
		createCheckout: async (...args) => {
			calls.push({ kind: "checkout", args });
			return { url: "https://checkout.stripe.test/s/1" };
		},
		createPortal: async (...args) => {
			calls.push({ kind: "portal", args });
			return { url: "https://billing.stripe.test/p/1" };
		},
		applyPlan: async (...args) => {
			calls.push({ kind: "apply", args });
		},
	};
	const app = new Hono<HonoEnv>();
	app.use("*", async (c, next) => {
		if (options.user !== null) c.set("user", user);
		await next();
	});
	app.route("/", createChatBillingRouter(deps));
	const post = async (path: string, body: unknown = {}) => {
		const response = await app.request(path, {
			method: "POST",
			headers: { "content-type": "application/json" },
			body: JSON.stringify(body),
		});
		return { status: response.status, body: await response.json() };
	};
	return { app, calls, post, user };
}

test("chat plans set the daily prompts, and every other plan gets the free amount", () => {
	assert.deepEqual([...CHAT_PLAN_IDS], ["chat_plus", "chat_pro"]);
	assert.equal(
		chatPromptsPerDay("chat_plus", 10),
		CHAT_PROMPTS_PER_DAY.chat_plus,
	);
	assert.equal(
		chatPromptsPerDay("chat_pro", 10),
		CHAT_PROMPTS_PER_DAY.chat_pro,
	);
	for (const plan of ["free", "builder", "enterprise", undefined, "nonsense"])
		assert.equal(chatPromptsPerDay(plan, 10), 10, String(plan));
	assert.equal(isChatPlan("chat_plus"), true);
	assert.equal(isChatPlan("builder"), false);
});

test("the allowance follows the account's plan, read on every prompt", async () => {
	const plans = new Map<string, number>();
	const allowance = createChatAllowance({
		limit: 2,
		windowMs: 60_000,
		limitFor: async (userId) => plans.get(userId) ?? Number.NaN,
	});
	const user = `user-${randomUUID()}`;
	assert.equal(
		(await allowance.peek(user)).limit,
		2,
		"falls back when unknown",
	);
	plans.set(user, 4);
	assert.equal((await allowance.peek(user)).limit, 4);
	for (let i = 0; i < 4; i += 1)
		assert.equal((await allowance.consume(user)).allowed, true);
	assert.equal((await allowance.consume(user)).allowed, false);

	// A downgrade applies at once: the prompts already used count against it.
	plans.set(user, 3);
	const after = await allowance.peek(user);
	assert.deepEqual([after.limit, after.used, after.remaining], [3, 3, 0]);
	assert.equal((await allowance.consume(user)).allowed, false);
	// An upgrade frees more prompts in the same window.
	plans.set(user, 6);
	assert.equal((await allowance.consume(user)).remaining, 1);
});

test("the plan list shows the current plan and what each plan gives", async () => {
	const h = harness({ user: { plan: "chat_plus", stripeCustomerId: "cus_1" } });
	const response = await h.app.request("/plans");
	const list = await response.json();
	assert.equal(list.current, "chat_plus");
	assert.equal(list.canManage, true);
	assert.deepEqual(
		list.plans.map(
			(p: { id: string; promptsPerDay: number; monthlyPrice: number }) => [
				p.id,
				p.promptsPerDay,
				p.monthlyPrice,
			],
		),
		[
			["free", 10, 0],
			["chat_plus", 50, 10],
			["chat_pro", 100, 20],
		],
	);
	const unsubscribed = await (await harness().app.request("/plans")).json();
	assert.equal(
		unsubscribed.canManage,
		false,
		"nothing to manage without Stripe",
	);
	const devList = await (
		await harness({
			devMode: true,
			user: { stripeCustomerId: "cus_1" },
		}).app.request("/plans")
	).json();
	assert.equal(
		devList.canManage,
		false,
		"no Stripe portal in development mode",
	);
	assert.equal(devList.devMode, true);
	const apiCustomer = harness({ user: { plan: "builder" } });
	assert.equal(
		(await (await apiCustomer.app.request("/plans")).json()).current,
		"free",
	);
	assert.equal(
		(await harness({ user: null }).app.request("/plans")).status,
		403,
	);
});

test("buying a plan opens Stripe Checkout and changes nothing here", async () => {
	const h = harness();
	const bought = await h.post("/checkout", { plan: "chat_pro" });
	assert.equal(bought.status, 200);
	assert.deepEqual(bought.body, { url: "https://checkout.stripe.test/s/1" });
	const [call] = h.calls;
	assert.equal(call.kind, "checkout");
	assert.equal((call.args[0] as User).id, "u1");
	assert.equal(call.args[1], "chat_pro");
	assert.equal(call.args[2], "https://chat.example.test/chat?billing=success");
	assert.equal(call.args[3], "https://chat.example.test/chat?billing=cancel");
	assert.equal(
		h.calls.some((c) => c.kind === "apply"),
		false,
		"Stripe's webhook changes the plan",
	);

	for (const plan of ["builder", "enterprise", "nonsense", ""])
		assert.equal((await h.post("/checkout", { plan })).status, 400, plan);
	assert.equal(
		(await h.post("/checkout", { plan: "free" })).status,
		409,
		"already free",
	);
	assert.equal(
		(
			await harness({ user: { plan: "chat_plus" } }).post("/checkout", {
				plan: "free",
			})
		).status,
		400,
		"cancelling goes through Stripe",
	);
	assert.equal(
		(
			await harness({ user: { plan: "chat_plus" } }).post("/checkout", {
				plan: "chat_pro",
			})
		).status,
		409,
		"changing plans goes through Stripe",
	);
	assert.equal(
		(
			await harness({ sellable: false }).post("/checkout", {
				plan: "chat_plus",
			})
		).status,
		503,
		"no Stripe price, no payment page",
	);
	assert.equal(
		(await harness({ user: null }).post("/checkout", { plan: "chat_plus" }))
			.status,
		403,
	);
});

test("the subscription portal needs a Stripe customer and returns to the chat", async () => {
	const h = harness({ user: { plan: "chat_plus", stripeCustomerId: "cus_9" } });
	const portal = await h.post("/portal");
	assert.deepEqual(portal.body, { url: "https://billing.stripe.test/p/1" });
	assert.deepEqual(h.calls[0].args, [
		"cus_9",
		"https://chat.example.test/chat",
	]);
	assert.equal((await harness().post("/portal")).status, 404);
	assert.equal((await harness({ devMode: true }).post("/portal")).status, 503);
});

test("in development mode a plan switches at once, both ways, without Stripe", async () => {
	const h = harness({ devMode: true });
	const up = await h.post("/checkout", { plan: "chat_plus" });
	assert.equal(up.status, 200);
	assert.equal(up.body.applied, true);
	assert.deepEqual(h.calls[0], { kind: "apply", args: [h.user, "chat_plus"] });

	const down = harness({ devMode: true, user: { plan: "chat_plus" } });
	assert.equal(
		(await down.post("/checkout", { plan: "free" })).body.applied,
		true,
	);
	assert.equal(down.calls[0].args[1], "free");
	assert.equal(
		h.calls.some((c) => c.kind === "checkout"),
		false,
	);
});

// ─── Through the real application ────────────────────────────────────────────

test("the application raises the daily limit when a chat plan is chosen", async () => {
	const dir = mkdtempSync(join(tmpdir(), "chat-billing-"));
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
		FREE_CHAT_UPSTREAM_BASE_URL: "https://provider.test/v1",
		FREE_CHAT_UPSTREAM_API_KEY: "provider-test-key",
		FREE_CHAT_MODEL: "vendor/free-model",
		FREE_CHAT_PROMPTS: "3",
	};
	Object.assign(process.env, environment);
	const realFetch = globalThis.fetch;
	globalThis.fetch = async (input, init) =>
		String(input).startsWith("https://provider.test/")
			? Response.json({
					choices: [{ message: { role: "assistant", content: "Hi." } }],
				})
			: realFetch(input, init);
	try {
		const { app } = (await import(
			`../src/index.ts?t=${Date.now()}`
		)) as typeof import("../src/index.js");
		const call = async (
			path: string,
			apiKey: string | null,
			body?: unknown,
		) => {
			const response = await app.request(`http://localhost:8000${path}`, {
				method: body === undefined ? "GET" : "POST",
				headers: {
					"Content-Type": "application/json",
					...(apiKey ? { "x-api-key": apiKey } : {}),
				},
				body: body === undefined ? undefined : JSON.stringify(body),
			});
			return {
				status: response.status,
				headers: response.headers,
				body: await response.json(),
			};
		};
		const apiKey = (
			await call("/auth/register", null, { email: "plans@test.local" })
		).body.apiKey as string;
		const limit = async () =>
			(await call("/chat/v1/allowance", apiKey)).body.allowance.limit;

		assert.equal((await call("/chat/billing/plans", null)).status, 401);
		assert.equal(
			(await call("/chat/billing/plans", apiKey)).body.current,
			"free",
		);
		assert.equal(await limit(), 3);

		const chosen = await call("/chat/billing/checkout", apiKey, {
			plan: "chat_pro",
		});
		assert.equal(chosen.status, 200);
		assert.equal(chosen.body.applied, true);
		assert.equal(
			(await call("/chat/billing/plans", apiKey)).body.current,
			"chat_pro",
		);
		assert.equal(await limit(), CHAT_PROMPTS_PER_DAY.chat_pro);
		const prompt = await call("/chat/v1/chat/completions", apiKey, {
			messages: [{ role: "user", content: "Hi" }],
		});
		assert.equal(prompt.status, 200);
		assert.equal(
			prompt.headers.get("X-Free-Prompts-Limit"),
			String(CHAT_PROMPTS_PER_DAY.chat_pro),
		);

		await call("/chat/billing/checkout", apiKey, { plan: "free" });
		assert.equal(await limit(), 3, "back to the free amount");

		const pricing = await call("/pricing", null);
		const listed = pricing.body.subscription.map((p: { id: PlanId }) => p.id);
		assert.equal(listed.includes("builder"), true);
		assert.equal(
			listed.some((id: string) => isChatPlan(id)),
			false,
			"chat plans stay off the API price list",
		);
	} finally {
		globalThis.fetch = realFetch;
		for (const name of Object.keys(environment)) delete process.env[name];
		rmSync(dir, { recursive: true, force: true });
	}
});
