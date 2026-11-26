/**
 * What one Research Chat model call costs, from the usage the provider reports.
 *
 * Prices are the providers' list prices in US dollars per million tokens, read
 * on the date below. A model missing from this table is refused by the proxy
 * rather than guessed at. Update the table, and its date, when a provider
 * changes a price.
 *
 * Sources (read 2026-11-23):
 * - Anthropic: the Claude API model reference (prices cached 2026-11-03), and
 *   its prompt-caching guide: cache writes cost 1.25x input for the 5-minute
 *   cache and 2x for the 1-hour cache.
 * - OpenAI: https://developers.openai.com/api/docs/pricing (standard tier;
 *   above 272K input tokens the long-context rates apply).
 * - xAI: https://docs.x.ai/docs/models (from 200K prompt tokens the higher
 *   rates apply to every token of the request).
 *
 * The arithmetic is done in whole nano-dollars, so a charge never depends on
 * floating-point rounding, and is rounded up to the micro-dollar.
 */

export const RESEARCH_PRICES_READ_ON = "2026-11-23";

export const RESEARCH_PROVIDERS = ["anthropic", "openai", "xai"] as const;
export type ResearchProvider = (typeof RESEARCH_PROVIDERS)[number];

/** US dollars per million tokens, which is micro-dollars per token. */
export type ModelRates = {
	input: number;
	cachedInput: number;
	output: number;
	/** Anthropic only: writing the 5-minute and 1-hour prompt caches. */
	cacheWrite5m?: number;
	cacheWrite1h?: number;
};

export type ModelPrice = ModelRates & {
	/** From this many prompt tokens, every token of the call costs `rates`. */
	longContext?: { fromPromptTokens: number; rates: ModelRates };
};

export const RESEARCH_MODEL_PRICES: Readonly<
	Record<ResearchProvider, Readonly<Record<string, ModelPrice>>>
> = {
	anthropic: {
		"claude-opus-5-5": {
			input: 4,
			cachedInput: 0.2,
			cacheWrite5m: 5,
			cacheWrite1h: 8,
			output: 20,
		},
		"claude-sonnet-5-5": {
			input: 2,
			cachedInput: 0.1,
			cacheWrite5m: 2.5,
			cacheWrite1h: 4,
			output: 10,
		},
		// The models a declined request can fall back to, so those calls are
		// priced at their own rates.
		"claude-opus-5": {
			input: 5,
			cachedInput: 0.5,
			cacheWrite5m: 6.25,
			cacheWrite1h: 10,
			output: 25,
		},
		"claude-sonnet-5": {
			input: 2,
			cachedInput: 0.2,
			cacheWrite5m: 2.5,
			cacheWrite1h: 4,
			output: 10,
		},
	},
	openai: {
		"gpt-6.2-sol": {
			input: 2,
			cachedInput: 0.1,
			output: 10,
			longContext: {
				fromPromptTokens: 272_001,
				rates: { input: 4, cachedInput: 0.2, output: 15 },
			},
		},
		"gpt-6-luna": {
			input: 0.1,
			cachedInput: 0.01,
			output: 0.5,
			longContext: {
				fromPromptTokens: 272_001,
				rates: { input: 0.2, cachedInput: 0.02, output: 0.75 },
			},
		},
	},
	xai: {
		"grok-4.7": {
			input: 2,
			cachedInput: 0.5,
			output: 6,
			longContext: {
				fromPromptTokens: 200_000,
				rates: { input: 4, cachedInput: 1, output: 12 },
			},
		},
	},
};

/** Tokens of one call, split by how each is priced. */
export type MeteredUsage = {
	/** Prompt tokens at the full input price (not read from or written to a cache). */
	inputTokens: number;
	cachedInputTokens: number;
	cacheWrite5mTokens: number;
	cacheWrite1hTokens: number;
	outputTokens: number;
};

export type MeteredCall = {
	chargeMicros: number;
	/** The model that answered, as the provider named it. */
	model: string;
	/** How the charge was worked out, kept on the ledger row. */
	detail: Record<string, unknown>;
};

const NANOS_PER_MICRO = 1_000n;
const BPS = 10_000n;

/** A price per million tokens as whole nano-dollars per token. */
function nanosPerToken(rate: number): bigint {
	const scaled = rate * 1_000;
	const whole = Math.round(scaled);
	if (!Number.isFinite(rate) || rate < 0 || Math.abs(scaled - whole) > 1e-6)
		throw new Error(
			`A price must be a non-negative amount with at most 3 decimals: ${rate}`,
		);
	return BigInt(whole);
}

/** Markup as whole basis points: 1.25 becomes 12,500. */
export function markupBasisPoints(markup: number): number {
	if (!Number.isFinite(markup) || markup < 1 || markup > 100)
		throw new Error("The price markup must be a number from 1 to 100");
	return Math.round(markup * 10_000);
}

/** Nano-dollars times the markup, rounded up to whole micro-dollars. */
function toMicros(nanos: bigint, markupBps: number): number {
	const scaled = nanos * BigInt(markupBps);
	const divisor = NANOS_PER_MICRO * BPS;
	return Number((scaled + divisor - 1n) / divisor);
}

function count(value: unknown): number {
	return typeof value === "number" && Number.isSafeInteger(value) && value > 0
		? value
		: 0;
}

const hasCount = (value: unknown) =>
	typeof value === "number" && Number.isSafeInteger(value) && value >= 0;

function asRecord(value: unknown): Record<string, unknown> | null {
	return value && typeof value === "object" && !Array.isArray(value)
		? (value as Record<string, unknown>)
		: null;
}

/**
 * Anthropic's Messages usage: `input_tokens` is only the uncached part; cache
 * reads and writes are counted apart. Writes without a split by cache lifetime
 * are priced at the 1-hour rate, the dearer one, so a call is never undercharged.
 */
export function anthropicUsage(value: unknown): MeteredUsage | null {
	const usage = asRecord(value);
	if (!usage || !hasCount(usage.input_tokens) || !hasCount(usage.output_tokens))
		return null;
	const written = count(usage.cache_creation_input_tokens);
	const split = asRecord(usage.cache_creation);
	const fiveMinutes = split ? count(split.ephemeral_5m_input_tokens) : 0;
	const oneHour = split ? count(split.ephemeral_1h_input_tokens) : 0;
	return {
		inputTokens: count(usage.input_tokens),
		cachedInputTokens: count(usage.cache_read_input_tokens),
		cacheWrite5mTokens: fiveMinutes,
		cacheWrite1hTokens: Math.max(oneHour, written - fiveMinutes),
		outputTokens: count(usage.output_tokens),
	};
}

/**
 * The Responses API's usage (OpenAI and xAI): `input_tokens` includes the
 * cached part. OpenAI counts reasoning inside `output_tokens`; xAI's example
 * reports it beside them. `total_tokens` tells the two apart; without it,
 * reasoning is added, so a call is never undercharged.
 */
export function responsesUsage(value: unknown): MeteredUsage | null {
	const usage = asRecord(value);
	if (!usage || !hasCount(usage.input_tokens) || !hasCount(usage.output_tokens))
		return null;
	const input = count(usage.input_tokens);
	const output = count(usage.output_tokens);
	const cached = Math.min(
		count(asRecord(usage.input_tokens_details)?.cached_tokens),
		input,
	);
	const reasoning = count(
		asRecord(usage.output_tokens_details)?.reasoning_tokens,
	);
	const total = usage.total_tokens;
	const reasoningInsideOutput = hasCount(total) && total === input + output;
	return {
		inputTokens: input - cached,
		cachedInputTokens: cached,
		cacheWrite5mTokens: 0,
		cacheWrite1hTokens: 0,
		outputTokens: reasoningInsideOutput ? output : output + reasoning,
	};
}

/** The call's cost in nano-dollars, before markup. */
export function costNanos(price: ModelPrice, usage: MeteredUsage): bigint {
	const prompt =
		usage.inputTokens +
		usage.cachedInputTokens +
		usage.cacheWrite5mTokens +
		usage.cacheWrite1hTokens;
	const rates: ModelRates =
		price.longContext && prompt >= price.longContext.fromPromptTokens
			? price.longContext.rates
			: price;
	const input = nanosPerToken(rates.input);
	return (
		BigInt(usage.inputTokens) * input +
		BigInt(usage.cachedInputTokens) * nanosPerToken(rates.cachedInput) +
		BigInt(usage.cacheWrite5mTokens) *
			(rates.cacheWrite5m === undefined
				? input
				: nanosPerToken(rates.cacheWrite5m)) +
		BigInt(usage.cacheWrite1hTokens) *
			(rates.cacheWrite1h === undefined
				? input
				: nanosPerToken(rates.cacheWrite1h)) +
		BigInt(usage.outputTokens) * nanosPerToken(rates.output)
	);
}

export function priceOf(
	provider: ResearchProvider,
	model: unknown,
): ModelPrice | undefined {
	return typeof model === "string" &&
		Object.hasOwn(RESEARCH_MODEL_PRICES[provider], model)
		? RESEARCH_MODEL_PRICES[provider][model]
		: undefined;
}

/** The provider's dearest listed model, for an answer from a model not listed. */
function dearest(provider: ResearchProvider): ModelPrice {
	return Object.values(RESEARCH_MODEL_PRICES[provider]).reduce((a, b) =>
		b.output > a.output || (b.output === a.output && b.input > a.input) ? b : a,
	);
}

/**
 * Prices a successful reply. Returns null when the reply carries no usable
 * usage, so the caller can charge what it held instead.
 *
 * Anthropic: when a declined request falls back to another model, each attempt
 * is listed in `usage.iterations` and billed at its own model's rates; the
 * top-level usage then covers only the last attempt. An attempt from a model
 * not in the table is priced at the dearest listed model.
 *
 * xAI reports the call's own cost (`cost_in_nano_usd`); when present, that is
 * charged rather than recomputed.
 */
export function meterReply(
	provider: ResearchProvider,
	requestedModel: string,
	reply: unknown,
	markupBps: number,
): MeteredCall | null {
	const body = asRecord(reply);
	if (!body) return null;
	const model = typeof body.model === "string" ? body.model : requestedModel;
	const usage = asRecord(body.usage);
	if (!usage) return null;

	if (provider === "xai") {
		const nanos = usage.cost_in_nano_usd;
		if (hasCount(nanos))
			return {
				chargeMicros: toMicros(BigInt(nanos as number), markupBps),
				model,
				detail: { provider, model, providerCostNanos: nanos, markupBps },
			};
	}

	if (provider === "anthropic") {
		const iterations = Array.isArray(usage.iterations) ? usage.iterations : [];
		const attempts = iterations.length
			? iterations.map((entry) => ({
					model:
						typeof asRecord(entry)?.model === "string"
							? (asRecord(entry)?.model as string)
							: model,
					usage: anthropicUsage(entry),
				}))
			: [{ model, usage: anthropicUsage(usage) }];
		if (attempts.some((attempt) => !attempt.usage)) return null;
		let nanos = 0n;
		for (const attempt of attempts)
			nanos += costNanos(
				priceOf(provider, attempt.model) ?? dearest(provider),
				attempt.usage as MeteredUsage,
			);
		return {
			chargeMicros: toMicros(nanos, markupBps),
			model,
			detail: {
				provider,
				model,
				attempts: attempts.map((a) => ({ model: a.model, ...a.usage })),
				markupBps,
			},
		};
	}

	const metered = responsesUsage(usage);
	if (!metered) return null;
	return {
		chargeMicros: toMicros(
			costNanos(priceOf(provider, model) ?? dearest(provider), metered),
			markupBps,
		),
		model,
		detail: { provider, model, ...metered, markupBps },
	};
}
