/**
 * inference-gateway.ts — Governed uncensored inference resold via Sentinel proxy.
 *
 * Token metering + credit burn for POST /v1/chat/completions when routed through
 * the configured inference proxy client (upstream = abliteration, heretic, OpenAI, etc.).
 */

import { INFERENCE_CENTS_PER_1K_TOKENS } from "./config.js";
import { getRepTier } from "./plans.js";
import {
	consumeInferenceCreditsAuthoritative,
	getUserByKeyAuthoritative,
} from "./user-authority.js";

export {
	parseTokenUsage,
	parseTokenUsageFromSseChunks,
	type TokenUsage,
} from "./inference-token-usage.js";

export type InferenceBillingResult = {
	allowed: boolean;
	reason?: string;
	costCents?: number;
	tokensBilled?: number;
	multiplier?: number;
};

/**
 * Deduct credits for inference tokens. Uses reputation tier multiplier when agent score known.
 */
export async function billInferenceTokens(
	apiKey: string,
	totalTokens: number,
	repScore?: number,
	isTrap = false,
): Promise<InferenceBillingResult> {
	if (totalTokens <= 0) {
		return { allowed: true, costCents: 0, tokensBilled: 0 };
	}
	const tier = getRepTier(repScore ?? 0, isTrap);
	const costCents = Math.max(
		1,
		Math.ceil(
			(totalTokens / 1000) * INFERENCE_CENTS_PER_1K_TOKENS * tier.multiplier,
		),
	);
	const user = await getUserByKeyAuthoritative(apiKey);
	if (!user) {
		return { allowed: false, reason: "Unknown API key" };
	}
	const result = await consumeInferenceCreditsAuthoritative(apiKey, costCents);
	if (!result.allowed) {
		return {
			allowed: false,
			reason: result.reason,
			costCents,
			tokensBilled: totalTokens,
			multiplier: tier.multiplier,
		};
	}
	return {
		allowed: true,
		costCents,
		tokensBilled: totalTokens,
		multiplier: tier.multiplier,
	};
}
