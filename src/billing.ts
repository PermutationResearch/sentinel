import { PrivyClient } from "@privy-io/node";
import Stripe from "stripe";
import { DEV_MODE, requireEnv } from "./config.js";
import { logger } from "./logger.js";
import { PLANS, type PlanId } from "./plans.js";
import {
	addCreditsAuthoritative,
	getOrCreatePrivyUserAuthoritative,
	getUserByIdAuthoritative,
	getUserByKeyAuthoritative,
	getUserByStripeAuthoritative,
	updateUserAuthoritative,
} from "./user-authority.js";
import type { User } from "./user-types.js";

// ─── Stripe (lazy — loaded after dotenv) ─────────────────────────────────────

let _stripe: Stripe | null = null;

function getStripe(): Stripe {
	if (!_stripe) _stripe = new Stripe(requireEnv("STRIPE_SECRET_KEY"));
	return _stripe;
}
function isDev(priceId: string | null) {
	return !priceId || (priceId as string).endsWith("_dev");
}
function stripePaymentMethodTypes() {
	const methods: Array<"card" | "crypto"> =
		(process.env.STRIPE_ENABLE_CRYPTO ?? "false") === "true"
			? ["card", "crypto"]
			: ["card"];
	return methods;
}

type BillingCorrelation = {
	sentinelDecisionId?: string;
	reasonCodes?: string[];
	tenantId?: string;
};

function buildCorrelationMetadata(
	c?: BillingCorrelation,
): Record<string, string> {
	if (!c) return {};
	const out: Record<string, string> = {};
	if (c.sentinelDecisionId)
		out.sentinelDecisionId = c.sentinelDecisionId.slice(0, 120);
	if (c.tenantId) out.tenantId = c.tenantId.slice(0, 120);
	if (c.reasonCodes && c.reasonCodes.length > 0) {
		out.reasonCodes = c.reasonCodes.join(",").slice(0, 400);
	}
	return out;
}

// ─── Privy (lazy) ─────────────────────────────────────────────────────────────

let _privy: PrivyClient | null = null;
async function getPrivy(): Promise<PrivyClient> {
	if (!_privy) {
		_privy = new PrivyClient({
			appId: requireEnv("PRIVY_APP_ID"),
			appSecret: requireEnv("PRIVY_APP_SECRET"),
		});
	}
	return _privy;
}

/** Narrow input so we do not depend on Privy subpath `types` exports. */
type PrivyLinkedAccounts = {
	linked_accounts: ReadonlyArray<{ type: string; address?: string }>;
};

function walletAddressFromPrivyUser(
	u: PrivyLinkedAccounts,
): string | undefined {
	for (const a of u.linked_accounts) {
		if (
			(a.type === "wallet" || a.type === "smart_wallet") &&
			typeof a.address === "string"
		)
			return a.address;
	}
	return undefined;
}

function emailFromPrivyUser(u: PrivyLinkedAccounts): string | undefined {
	for (const a of u.linked_accounts) {
		if (a.type === "email" && typeof a.address === "string") return a.address;
	}
	return undefined;
}

// ─── Privy auth ───────────────────────────────────────────────────────────────

export type VerifiedPrivyIdentity = {
	privyUserId: string;
	walletAddress?: string;
	email?: string;
};

export async function resolvePrivyIdentity(
	authToken: string,
): Promise<VerifiedPrivyIdentity> {
	if (DEV_MODE) {
		// Dev mock: token is "privy:did:privy:testuser123"
		if (!authToken.startsWith("privy:"))
			throw new Error("Invalid dev Privy token");
		const privyUserId = authToken.replace("privy:", "");
		const walletAddress = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"; // dev wallet
		const email = "devuser@privy.dev";

		return {
			privyUserId,
			walletAddress,
			email,
		};
	}

	const privy = await getPrivy();
	const claims = await privy.utils().auth().verifyAccessToken(authToken);
	const privyUser = await privy.users()._get(claims.user_id);
	const accounts = privyUser as unknown as PrivyLinkedAccounts;

	return {
		privyUserId: claims.user_id,
		walletAddress: walletAddressFromPrivyUser(accounts),
		email: emailFromPrivyUser(accounts),
	};
}

export async function verifyPrivyToken(authToken: string) {
	return getOrCreatePrivyUserAuthoritative(
		await resolvePrivyIdentity(authToken),
	);
}

// ─── Stripe checkout ──────────────────────────────────────────────────────────

export async function createSubscriptionCheckout(
	apiKey: string,
	planId: PlanId,
	successUrl: string,
	cancelUrl: string,
	correlation?: BillingCorrelation,
) {
	const plan = PLANS[planId];
	if (isDev(plan.stripePriceId as string | null)) {
		return {
			url: `${successUrl}?session_id=dev_mock&plan=${planId}&type=subscription`,
			sessionId: "dev_mock_subscription",
		};
	}

	const user = await getUserByKeyAuthoritative(apiKey);
	if (!user) throw new Error("Invalid API key");

	const session = await getStripe().checkout.sessions.create({
		mode: "subscription",
		payment_method_types: stripePaymentMethodTypes(),
		line_items: [
			{
				price: plan.stripePriceId ?? requireEnv("STRIPE_PRICE_ID"),
				quantity: 1,
			},
		],
		client_reference_id: user.id,
		customer_email: user.stripeCustomerId ? undefined : user.email,
		customer: user.stripeCustomerId ?? undefined,
		success_url: `${successUrl}?session_id={CHECKOUT_SESSION_ID}`,
		cancel_url: cancelUrl,
		metadata: {
			userId: user.id,
			planId,
			type: "subscription",
			...buildCorrelationMetadata(correlation),
		},
	});

	return { url: session.url, sessionId: session.id };
}

/** A Stripe page where a customer can change or cancel their subscription. */
export async function createBillingPortalSession(
	customerId: string,
	returnUrl: string,
): Promise<{ url: string }> {
	const session = await getStripe().billingPortal.sessions.create({
		customer: customerId,
		return_url: returnUrl,
	});
	return { url: session.url };
}

/**
 * Deletes a customer at Stripe (account deletion). Stripe removes its saved
 * cards and cancels any subscription; past invoices and charges stay in
 * Stripe as payment history. A customer already gone counts as deleted.
 */
export async function deleteStripeCustomer(customerId: string): Promise<void> {
	try {
		await getStripe().customers.del(customerId);
	} catch (error) {
		if (
			error instanceof Stripe.errors.StripeError &&
			error.code === "resource_missing"
		)
			return;
		throw error;
	}
}

export async function createCreditTopupCheckout(
	apiKey: string,
	usdAmount: number, // whole dollars, e.g. 10, 25, 50
	successUrl: string,
	cancelUrl: string,
	correlation?: BillingCorrelation,
) {
	if (usdAmount < 5) throw new Error("Minimum top-up is $5");

	if (DEV_MODE) {
		// In dev: immediately credit the account
		const creditedUser = await addCreditsAuthoritative(apiKey, usdAmount * 100);
		return {
			url: `${successUrl}?session_id=dev_mock&type=topup&amount=${usdAmount}`,
			sessionId: "dev_mock_topup",
			credited: true,
			creditsCents: creditedUser.creditsCents,
		};
	}

	const user = await getUserByKeyAuthoritative(apiKey);
	if (!user) throw new Error("Invalid API key");

	const session = await getStripe().checkout.sessions.create({
		mode: "payment",
		payment_method_types: stripePaymentMethodTypes(),
		line_items: [
			{
				price_data: {
					currency: "usd",
					product_data: { name: `Reputation API Credits — $${usdAmount}` },
					unit_amount: usdAmount * 100,
				},
				quantity: 1,
			},
		],
		client_reference_id: user.id,
		customer_email: user.stripeCustomerId ? undefined : user.email,
		customer: user.stripeCustomerId ?? undefined,
		success_url: `${successUrl}?session_id={CHECKOUT_SESSION_ID}`,
		cancel_url: cancelUrl,
		metadata: {
			userId: user.id,
			usdAmount: String(usdAmount),
			type: "topup",
			...buildCorrelationMetadata(correlation),
		},
	});

	return { url: session.url, sessionId: session.id };
}

/**
 * Research Chat credits: a one-time payment, credited to the account's research
 * ledger by the webhook once Stripe reports it paid.
 */
export async function createResearchCreditCheckout(
	user: Pick<User, "id" | "email" | "stripeCustomerId">,
	usdAmount: number,
	successUrl: string,
	cancelUrl: string,
) {
	if (!Number.isSafeInteger(usdAmount) || usdAmount <= 0)
		throw new Error("The amount must be a whole number of dollars");
	const session = await getStripe().checkout.sessions.create({
		mode: "payment",
		payment_method_types: stripePaymentMethodTypes(),
		line_items: [
			{
				price_data: {
					currency: "usd",
					product_data: { name: `Research Chat credits — $${usdAmount}` },
					unit_amount: usdAmount * 100,
				},
				quantity: 1,
			},
		],
		client_reference_id: user.id,
		customer_email: user.stripeCustomerId
			? undefined
			: (user.email ?? undefined),
		customer: user.stripeCustomerId ?? undefined,
		success_url: `${successUrl}?session_id={CHECKOUT_SESSION_ID}`,
		cancel_url: cancelUrl,
		metadata: {
			userId: user.id,
			usdAmount: String(usdAmount),
			type: "research_topup",
		},
	});
	return { url: session.url, sessionId: session.id };
}

// ─── Stripe webhook ───────────────────────────────────────────────────────────

export type CheckoutFulfilmentHooks = {
	/**
	 * Credits a paid Research Chat top-up. It must change the balance once per
	 * Checkout Session, however often it is called with the same id.
	 */
	researchTopup?: (
		userId: string,
		usdCents: number,
		checkoutSessionId: string,
	) => Promise<unknown>;
};

function isLikelyUserId(id: string): boolean {
	return /^[a-fA-F0-9]{16}$/.test(id.trim());
}

/** The whole dollars a one-time top-up paid, or null when it does not add up. */
function paidTopupCents(session: Stripe.Checkout.Session): number | null {
	const dollars = Number(session.metadata?.usdAmount);
	if (!Number.isSafeInteger(dollars) || dollars <= 0) return null;
	const cents = dollars * 100;
	// What Stripe charged before tax must be what the account is credited.
	if (
		typeof session.amount_subtotal === "number" &&
		session.amount_subtotal !== cents
	)
		return null;
	return cents;
}

/**
 * Applies a completed Checkout Session. Stripe can deliver the same notice more
 * than once, and a delayed payment method (a bank debit) sends
 * `checkout.session.completed` unpaid, then
 * `checkout.session.async_payment_succeeded` once the money arrives. So
 * one-time payments are credited only when `payment_status` is "paid", and
 * each Checkout Session is credited once.
 */
export async function fulfilCheckoutSession(
	session: Stripe.Checkout.Session,
	eventType:
		| "checkout.session.completed"
		| "checkout.session.async_payment_succeeded",
	hooks: CheckoutFulfilmentHooks = {},
): Promise<void> {
	const userId = session.metadata?.userId ?? session.client_reference_id ?? "";
	const type = session.metadata?.type;
	const correlation = {
		sentinelDecisionId: session.metadata?.sentinelDecisionId,
		reasonCodes: session.metadata?.reasonCodes,
		tenantId: session.metadata?.tenantId,
	};
	if (
		correlation.sentinelDecisionId ||
		correlation.reasonCodes ||
		correlation.tenantId
	) {
		logger.info(
			{
				type: "sentinel.billing.correlation",
				stripeEvent: eventType,
				checkoutSessionId: session.id,
				...correlation,
			},
			"Billing correlation",
		);
	}

	if (!isLikelyUserId(userId)) {
		logger.warn(
			{
				type: "sentinel.billing.invalid_user_ref",
				stripeEvent: eventType,
				checkoutSessionId: session.id,
			},
			"Invalid internal user reference in billing",
		);
		return;
	}
	const user = await getUserByIdAuthoritative(userId);
	if (!user) {
		logger.warn(
			{
				type: "sentinel.billing.unknown_user_ref",
				stripeEvent: eventType,
				checkoutSessionId: session.id,
			},
			"Unknown internal user reference in billing",
		);
		return;
	}

	if (type === "subscription") {
		if (eventType !== "checkout.session.completed") return;
		const planId = (session.metadata?.planId ?? "builder") as PlanId;
		await updateUserAuthoritative(user.apiKey, {
			plan: planId,
			stripeCustomerId: session.customer as string,
			stripeSubscriptionId: session.subscription as string,
			readsUsed: 0,
			writesUsed: 0,
			billingCycleStart: new Date().toISOString(),
		});
		return;
	}
	if (type !== "topup" && type !== "research_topup") return;
	if (session.payment_status !== "paid") return;
	const cents = paidTopupCents(session);
	if (cents === null) {
		logger.warn(
			{
				type: "sentinel.billing.topup_amount_mismatch",
				stripeEvent: eventType,
				checkoutSessionId: session.id,
			},
			"Top-up amount does not match what Stripe charged",
		);
		return;
	}
	if (type === "topup") {
		await addCreditsAuthoritative(user.apiKey, cents, {
			fulfilmentRef: session.id,
		});
	} else {
		// Thrown, not skipped: the webhook then fails and Stripe retries it.
		if (!hooks.researchTopup)
			throw new Error("Research Chat credits are not ready yet");
		await hooks.researchTopup(user.id, cents, session.id);
	}
	if (typeof session.customer === "string")
		await updateUserAuthoritative(user.apiKey, {
			stripeCustomerId: session.customer,
		});
}

export async function handleWebhook(
	rawBody: string,
	signature: string,
	hooks: CheckoutFulfilmentHooks = {},
) {
	if (DEV_MODE) return { handled: true, event: "dev_mock" };

	const event = getStripe().webhooks.constructEvent(
		rawBody,
		signature,
		requireEnv("STRIPE_WEBHOOK_SECRET"),
	);

	switch (event.type) {
		case "checkout.session.completed":
		case "checkout.session.async_payment_succeeded": {
			await fulfilCheckoutSession(
				event.data.object as Stripe.Checkout.Session,
				event.type,
				hooks,
			);
			break;
		}

		case "customer.subscription.updated": {
			const sub = event.data.object as Stripe.Subscription;
			const user = await getUserByStripeAuthoritative(sub.customer as string);
			if (!user) break;
			const priceId = sub.items.data[0]?.price.id;
			const planId = (Object.entries(PLANS).find(
				([, p]) => p.stripePriceId === priceId,
			)?.[0] ?? "builder") as PlanId;
			await updateUserAuthoritative(user.apiKey, { plan: planId });
			break;
		}

		case "customer.subscription.deleted": {
			const sub = event.data.object as Stripe.Subscription;
			const user = await getUserByStripeAuthoritative(sub.customer as string);
			if (user)
				await updateUserAuthoritative(user.apiKey, {
					plan: "free",
					stripeSubscriptionId: undefined,
				});
			break;
		}
	}

	return { handled: true, event: event.type };
}
