import type { PlanId } from "./plans.js";

export type AuthMethod = "email" | "privy";

export interface User {
	id: string;
	email?: string;
	walletAddress?: string;
	privyUserId?: string;
	authMethod: AuthMethod;
	apiKey: string;
	plan: PlanId;
	readsUsed: number;
	writesUsed: number;
	billingCycleStart: string;
	creditsCents: number;
	stripeCustomerId?: string;
	stripeSubscriptionId?: string;
	createdAt: string;
	/** False until the user confirms the verification token. */
	emailVerified: boolean;
	/** Raw one-time token is returned only at creation/resend boundaries. */
	emailVerifyToken?: string;
	/** ISO timestamp after which the verification token is invalid. */
	emailVerifyTokenExpiresAt?: string;
}

export type ConsumeResult =
	| {
			allowed: true;
			source: "subscription" | "credits";
			units: number;
			multiplier: number;
			repTier: string;
			remaining: { reads: number; writes: number } | { creditsCents: number };
	  }
	| { allowed: false; reason: string; upgradeRequired: boolean };
