/**
 * Research Chat account routes — /research/v1/*
 *
 * The signed-in account's Research Chat credits and desk tokens. index.ts
 * applies the chat sign-in (API key or session cookie).
 *
 *   GET    /credits               balance and the latest ledger rows
 *   POST   /credits/checkout      buy credits: { amount } in whole US dollars
 *   POST   /desk-tokens           issue a desk token (shown once)
 *   DELETE /desk-tokens/:id       revoke one
 *   GET    /connections           apps signed in with OAuth (claude.ai, ChatGPT…)
 *   DELETE /connections/:id       disconnect one: its tokens stop working
 *
 * A development server without Stripe credits a purchase at once, as the
 * other top-ups do in development.
 */

import { randomUUID } from "node:crypto";
import { type Context, Hono } from "hono";
import type { ResearchCreditStore } from "../research-credits.js";
import type { ResearchDeskTokenStore } from "../research-desk-tokens.js";
import type { ResearchOAuthStore } from "../research-oauth.js";
import type { HonoEnv } from "../types.js";
import type { User } from "../user-types.js";
import { errorResponse } from "../utils/error-response.js";

export type ResearchAccountRouterDeps = {
	credits: ResearchCreditStore;
	tokens: ResearchDeskTokenStore;
	/** OAuth sign-ins to the hosted Research MCP; absent, there are no connections. */
	oauth?: Pick<ResearchOAuthStore, "list" | "revoke">;
	devMode: boolean;
	baseUrl: string;
	/** Stripe Checkout for credits; absent, purchases answer 503 outside development. */
	createCheckout?: (
		user: User,
		usdAmount: number,
		successUrl: string,
		cancelUrl: string,
	) => Promise<{ url: string | null; sessionId: string }>;
};

/** One purchase is between these, in whole US dollars. */
export const RESEARCH_TOPUP_MIN_USD = 5;
export const RESEARCH_TOPUP_MAX_USD = 1_000;
const HISTORY_ROWS = 50;

export function createResearchAccountRouter(
	deps: ResearchAccountRouterDeps,
): Hono<HonoEnv> {
	const router = new Hono<HonoEnv>();

	/** The signed-in account, or the refusal to send. The admin key has none. */
	function account(c: Context<HonoEnv>): User | Response {
		const user = c.get("user");
		return user?.id
			? user
			: errorResponse(c, 403, "Research Chat needs a user account");
	}

	router.get("/credits", async (c) => {
		const user = account(c);
		if (user instanceof Response) return user;
		return c.json({
			balance: await deps.credits.balance(user.id),
			history: await deps.credits.history(user.id, HISTORY_ROWS),
		});
	});

	router.post("/credits/checkout", async (c) => {
		const user = account(c);
		if (user instanceof Response) return user;
		const body = (await c.req.json().catch(() => ({}))) as { amount?: unknown };
		const amount = body.amount;
		if (
			typeof amount !== "number" ||
			!Number.isSafeInteger(amount) ||
			amount < RESEARCH_TOPUP_MIN_USD ||
			amount > RESEARCH_TOPUP_MAX_USD
		)
			return errorResponse(
				c,
				400,
				`amount must be a whole number of dollars from ${RESEARCH_TOPUP_MIN_USD} to ${RESEARCH_TOPUP_MAX_USD}`,
			);
		if (deps.devMode) {
			const { balance } = await deps.credits.purchase(
				user.id,
				amount * 1_000_000,
				`dev:${randomUUID()}`,
				{ development: true },
			);
			return c.json({ credited: true, balance });
		}
		if (!deps.createCheckout)
			return errorResponse(c, 503, "Research Chat credits are not on sale yet");
		const session = await deps.createCheckout(
			user,
			amount,
			`${deps.baseUrl}/billing/success`,
			`${deps.baseUrl}/billing/cancel`,
		);
		return c.json({ checkoutUrl: session.url, sessionId: session.sessionId });
	});

	router.post("/desk-tokens", async (c) => {
		const user = account(c);
		if (user instanceof Response) return user;
		return c.json(await deps.tokens.issue(user.id), 201);
	});

	router.delete("/desk-tokens/:id", async (c) => {
		const user = account(c);
		if (user instanceof Response) return user;
		const revoked = await deps.tokens.revoke(user.id, c.req.param("id"));
		return revoked
			? c.json({ revoked: true })
			: errorResponse(c, 404, "No such desk token");
	});

	router.get("/connections", async (c) => {
		const user = account(c);
		if (user instanceof Response) return user;
		return c.json({
			connections: deps.oauth ? await deps.oauth.list(user.id) : [],
		});
	});

	router.delete("/connections/:id", async (c) => {
		const user = account(c);
		if (user instanceof Response) return user;
		const revoked =
			deps.oauth && (await deps.oauth.revoke(user.id, c.req.param("id")));
		return revoked
			? c.json({ revoked: true })
			: errorResponse(c, 404, "No such connection");
	});

	return router;
}
