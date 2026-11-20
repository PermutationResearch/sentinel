/**
 * Chat plans — /chat/billing/*
 *
 * Lists the chat plans, sends a signed-in account to Stripe Checkout to buy
 * one, and to Stripe's portal to change or cancel it. index.ts applies the
 * chat sign-in. Stripe's webhook (/billing/webhook) is what changes the plan
 * after a payment; nothing here changes it in production.
 *
 * In development mode there is no Stripe account, so choosing a plan applies
 * it at once. That path exists only when the server says it is in
 * development mode.
 */

import { type Context, Hono } from "hono";
import {
	CHAT_PLAN_IDS,
	CHAT_PROMPTS_PER_DAY,
	type ChatPlanId,
	isChatPlan,
	PLANS,
	type PlanId,
} from "../plans.js";
import type { HonoEnv } from "../types.js";
import type { User } from "../user-types.js";
import { errorResponse } from "../utils/error-response.js";

export type ChatBillingDeps = {
	devMode: boolean;
	/** Public address of this server, for Stripe's return links. */
	baseUrl: string;
	freePrompts: number;
	/** Whether Stripe is set up to sell this plan (a real price id). */
	sellable: (plan: ChatPlanId) => boolean;
	createCheckout: (
		user: User,
		plan: ChatPlanId,
		successUrl: string,
		cancelUrl: string,
	) => Promise<{ url: string | null }>;
	createPortal: (
		customerId: string,
		returnUrl: string,
	) => Promise<{ url: string }>;
	/** Development mode only: switch the account's plan without a payment. */
	applyPlan: (user: User, plan: PlanId) => Promise<void>;
};

export function createChatBillingRouter(deps: ChatBillingDeps): Hono<HonoEnv> {
	const router = new Hono<HonoEnv>();
	const chatUrl = `${deps.baseUrl.replace(/\/+$/, "")}/chat`;

	function account(c: Context<HonoEnv>): User | Response {
		return (
			c.get("user") ?? errorResponse(c, 403, "Billing needs a user account")
		);
	}

	router.get("/plans", (c) => {
		const user = account(c);
		if (user instanceof Response) return user;
		const current = isChatPlan(user.plan) ? user.plan : "free";
		return c.json({
			current,
			devMode: deps.devMode,
			canManage: Boolean(user.stripeCustomerId) && !deps.devMode,
			plans: [
				{
					id: "free",
					name: PLANS.free.name,
					monthlyPrice: 0,
					promptsPerDay: deps.freePrompts,
				},
				...CHAT_PLAN_IDS.map((id) => ({
					id,
					name: PLANS[id].name,
					monthlyPrice: PLANS[id].monthlyPrice,
					promptsPerDay: CHAT_PROMPTS_PER_DAY[id],
				})),
			],
		});
	});

	router.post("/checkout", async (c) => {
		const user = account(c);
		if (user instanceof Response) return user;
		const body = await c.req.json().catch(() => null);
		const plan = typeof body?.plan === "string" ? body.plan : "";
		if (plan !== "free" && !isChatPlan(plan))
			return errorResponse(c, 400, "Unknown plan");
		if (plan === user.plan || (plan === "free" && !isChatPlan(user.plan)))
			return errorResponse(c, 409, "That is already your plan");

		if (deps.devMode) {
			await deps.applyPlan(user, plan);
			return c.json({
				applied: true,
				plan,
				note: "Development mode: the plan changed without a payment.",
			});
		}
		if (plan === "free")
			return errorResponse(c, 400, "To cancel, use Manage subscription");
		if (isChatPlan(user.plan))
			return errorResponse(c, 409, "To change plans, use Manage subscription");
		if (!deps.sellable(plan))
			return errorResponse(c, 503, "Paid plans are not available yet");
		const session = await deps.createCheckout(
			user,
			plan,
			`${chatUrl}?billing=success`,
			`${chatUrl}?billing=cancel`,
		);
		if (!session.url)
			return errorResponse(c, 502, "The payment page could not be opened");
		return c.json({ url: session.url });
	});

	router.post("/portal", async (c) => {
		const user = account(c);
		if (user instanceof Response) return user;
		if (deps.devMode)
			return errorResponse(
				c,
				503,
				"Development mode has no Stripe portal; choose a plan to switch",
			);
		if (!user.stripeCustomerId)
			return errorResponse(c, 404, "There is no subscription to manage");
		const portal = await deps.createPortal(user.stripeCustomerId, chatUrl);
		return c.json({ url: portal.url });
	});

	return router;
}
