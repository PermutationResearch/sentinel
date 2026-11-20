/**
 * Pricing assumes deployment on an EVM L2 (Base/Arbitrum/Polygon).
 * L2 gas per write tx ≈ $0.003–$0.008 at normal congestion.
 *
 * Mainnet gas (20 gwei, ETH $3k) ≈ $0.18/tx — DO NOT use write quotas
 * below without adjusting or switching to L2 / off-chain anchoring.
 *
 * Unit economics per plan (L2 assumed):
 *   Builder  : 300 writes × $0.005 gas = $1.50 cost  → $13.50 margin on $15
 *   Scale    : 2,000 writes × $0.005  = $10.00 cost  → $39.00 margin on $49
 *   Business : 15,000 writes × $0.005 = $75.00 cost  → $74.00 margin on $149
 *   Platform : 100,000 writes × $0.005 = $500 cost   → $249.00 margin on $749
 *
 * Reads are free (view function, only RPC cost).
 * Alchemy Growth ($49/mo) handles ~11.5M reads → absorbed across all users.
 */

export const PLANS = {
	free: {
		name: "Free",
		monthlyPrice: 0,
		reads: 200,
		writes: 5,
		stripePriceId: null,
		cryptoDiscount: false,
		description: "Try it out — no card required",
	},
	builder: {
		name: "Builder",
		monthlyPrice: 15,
		reads: 5_000,
		writes: 300, // 300 × $0.005 L2 gas = $1.50 → safe
		stripePriceId: process.env.STRIPE_PRICE_BUILDER ?? "price_builder_dev",
		cryptoDiscount: true,
		description: "Indie devs & prototypes",
	},
	scale: {
		name: "Scale",
		monthlyPrice: 49,
		reads: 100_000,
		writes: 2_000, // 2,000 × $0.005 = $10 → $39 margin
		stripePriceId: process.env.STRIPE_PRICE_SCALE ?? "price_scale_dev",
		cryptoDiscount: true,
		description: "Growing teams",
	},
	business: {
		name: "Business",
		monthlyPrice: 149,
		reads: 1_000_000,
		writes: 15_000, // 15,000 × $0.005 = $75 → $74 margin
		stripePriceId: process.env.STRIPE_PRICE_BUSINESS ?? "price_business_dev",
		cryptoDiscount: true,
		description: "High-volume platforms",
	},
	platform: {
		name: "Platform",
		monthlyPrice: 749,
		reads: 10_000_000,
		writes: 100_000, // 100,000 × $0.005 = $500 → $249 margin
		stripePriceId: process.env.STRIPE_PRICE_PLATFORM ?? "price_platform_dev",
		cryptoDiscount: true,
		description: "API providers — SLA-backed trust infrastructure",
		sla: {
			uptimePercent: 99.9,
			p95LatencyMs: 50,
			supportResponseHours: 4,
			dedicatedSlackChannel: true,
			federationAccess: true,
			networkDashboard: true,
		},
	},
	// Chat plans. They carry the free API quotas; what they sell is chat
	// prompts per day (CHAT_PROMPTS_PER_DAY below).
	chat_plus: {
		name: "Chat Plus",
		monthlyPrice: 10,
		reads: 200,
		writes: 5,
		stripePriceId: process.env.STRIPE_PRICE_CHAT_PLUS ?? "price_chat_plus_dev",
		cryptoDiscount: false,
		description: "More private chat every day",
	},
	chat_pro: {
		name: "Chat Pro",
		monthlyPrice: 20,
		reads: 200,
		writes: 5,
		stripePriceId: process.env.STRIPE_PRICE_CHAT_PRO ?? "price_chat_pro_dev",
		cryptoDiscount: false,
		description: "The most private chat every day",
	},
	enterprise: {
		name: "Enterprise",
		monthlyPrice: null,
		reads: Infinity,
		writes: Infinity,
		stripePriceId: null,
		cryptoDiscount: true,
		description: "Unlimited — contact sales",
		sla: {
			uptimePercent: 99.95,
			p95LatencyMs: 30,
			supportResponseHours: 1,
			dedicatedSlackChannel: true,
			federationAccess: true,
			networkDashboard: true,
		},
	},
} as const;

export type PlanId = keyof typeof PLANS;

/** The plans a chat user can buy, cheapest first. */
export const CHAT_PLAN_IDS = [
	"chat_plus",
	"chat_pro",
] as const satisfies readonly PlanId[];
export type ChatPlanId = (typeof CHAT_PLAN_IDS)[number];

/** Daily chat prompts per paid chat plan. Every other plan gets the free allowance. */
export const CHAT_PROMPTS_PER_DAY: Record<ChatPlanId, number> = {
	chat_plus: 50,
	chat_pro: 100,
};

export function isChatPlan(plan: string): plan is ChatPlanId {
	return (CHAT_PLAN_IDS as readonly string[]).includes(plan);
}

/** Daily chat prompts for an account on `plan`. */
export function chatPromptsPerDay(
	plan: string | undefined,
	freePrompts: number,
): number {
	return plan && isChatPlan(plan) ? CHAT_PROMPTS_PER_DAY[plan] : freePrompts;
}

/**
 * Pay-as-you-go unit rates (USD).
 *
 * Read  : $0.005  — comparable to Clearbit/Moralis enrichment calls
 * Write : $0.08   — $0.005 L2 gas + $0.075 margin (not $0.30; that was
 *                   mainnet-priced and priced out volume users)
 * Filter: $0.002  — batch discount vs individual reads; drives volume
 * Recommend: $0.01
 *
 * Volume discount applied automatically at checkout:
 *   >10k reads/top-up  → 20% off reads
 *   >100k reads/top-up → 40% off reads
 */
export const PAYG = {
	read: 0.005,
	write: 0.08,
	filter: 0.002, // per agent checked in a batch (not per batch call)
	recommend: 0.01,
} as const;

export type PaygOp = keyof typeof PAYG;

export const CRYPTO_DISCOUNT = 0.1;

/**
 * Reputation-based surcharge multiplier.
 *
 * Bad agents are expensive to query — this is a "risk check premium",
 * consistent with how fraud/trust APIs (Sift, FICO, Stripe Radar) price
 * high-risk lookups higher than routine ones.
 *
 * For subscription users : each bad-agent query costs N quota units instead of 1.
 * For PAYG users          : credits deducted at base_rate × multiplier.
 *
 * Effect on incentives:
 *   - Companies are financially motivated to use high-reputation agents.
 *   - Bad agents generate more revenue per lookup, compensating for the
 *     extra monitoring / on-chain verification cost they impose.
 *   - Trap-flagged agents cost 2.5× — makes gaming the network expensive.
 */
export interface RepTier {
	multiplier: number;
	tier: "standard" | "questionable" | "risky" | "flagged" | "trap-flagged";
	label: string;
}

export function getRepTier(combinedScore: number, isTrap: boolean): RepTier {
	if (isTrap || combinedScore < -50)
		return {
			multiplier: 2.5,
			tier: "trap-flagged",
			label: "Known bad actor — 2.5× rate",
		};
	if (combinedScore < -20)
		return {
			multiplier: 2.0,
			tier: "flagged",
			label: "Flagged agent — 2× rate",
		};
	if (combinedScore < 0)
		return { multiplier: 1.5, tier: "risky", label: "Risky agent — 1.5× rate" };
	if (combinedScore < 20)
		return {
			multiplier: 1.25,
			tier: "questionable",
			label: "Questionable agent — 1.25× rate",
		};
	return {
		multiplier: 1.0,
		tier: "standard",
		label: "Trusted agent — standard rate",
	};
}

// Volume discount thresholds on credit top-ups (applied to reads only)
export const VOLUME_DISCOUNTS = [
	{ minUsd: 100, discount: 0.2 }, // $100+  → 20% more reads
	{ minUsd: 25, discount: 0.1 }, // $25+   → 10% more reads
] as const;
