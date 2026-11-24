import assert from "node:assert/strict";
import test from "node:test";
import {
	markupBasisPoints,
	meterReply,
	RESEARCH_MODEL_PRICES,
	RESEARCH_PROVIDERS,
} from "../src/research-model-prices.js";

// Prices are USD per million tokens, which is micro-dollars per token, so the
// expected charges below are tokens x price, at markup 1 unless stated.
const AT_COST = markupBasisPoints(1);

test("the models the desk asks for by default are priced, and every price is complete", () => {
	// The desk's defaults (web/research/models/providers.mjs): an unpriced model
	// is refused by the proxy, so these must stay listed.
	assert.ok(RESEARCH_MODEL_PRICES.anthropic["claude-opus-5-5"]);
	assert.ok(RESEARCH_MODEL_PRICES.openai["gpt-6.2-sol"]);
	assert.ok(RESEARCH_MODEL_PRICES.xai["grok-4.7"]);
	for (const provider of RESEARCH_PROVIDERS)
		for (const [model, price] of Object.entries(
			RESEARCH_MODEL_PRICES[provider],
		)) {
			for (const rate of [price.input, price.cachedInput, price.output])
				assert.ok(Number.isFinite(rate) && rate >= 0, `${provider} ${model}`);
			if (provider === "anthropic")
				assert.ok(
					price.cacheWrite5m !== undefined && price.cacheWrite1h !== undefined,
					`${model} needs both cache-write prices`,
				);
		}
});

test("an Anthropic reply is charged per kind of token", () => {
	const reply = {
		model: "claude-opus-5-5",
		usage: {
			input_tokens: 1_000,
			cache_read_input_tokens: 10_000,
			cache_creation_input_tokens: 2_000,
			cache_creation: {
				ephemeral_5m_input_tokens: 1_500,
				ephemeral_1h_input_tokens: 500,
			},
			output_tokens: 300,
		},
	};
	// 1,000 x 4 + 10,000 x 0.2 + 1,500 x 5 + 500 x 8 + 300 x 20
	assert.equal(
		meterReply("anthropic", "claude-opus-5-5", reply, AT_COST)?.chargeMicros,
		23_500,
	);
	assert.equal(
		meterReply("anthropic", "claude-opus-5-5", reply, markupBasisPoints(1.5))
			?.chargeMicros,
		35_250,
	);
});

test("Anthropic cache writes without a split by lifetime are priced at the 1-hour rate", () => {
	const reply = {
		model: "claude-opus-5-5",
		usage: {
			input_tokens: 0,
			cache_creation_input_tokens: 1_000,
			output_tokens: 0,
		},
	};
	assert.equal(
		meterReply("anthropic", "claude-opus-5-5", reply, AT_COST)?.chargeMicros,
		8_000,
	);
});

test("a fallback is charged per attempt, each at its own model's rates", () => {
	const reply = {
		model: "claude-opus-5",
		usage: {
			input_tokens: 100,
			output_tokens: 50,
			iterations: [
				{
					type: "message",
					model: "claude-opus-5-5",
					input_tokens: 100,
					output_tokens: 0,
				},
				{
					type: "fallback_message",
					model: "claude-opus-5",
					input_tokens: 100,
					output_tokens: 50,
				},
			],
		},
	};
	// 100 x 4 on the declined attempt, then 100 x 5 + 50 x 25 on the fallback.
	assert.equal(
		meterReply("anthropic", "claude-opus-5-5", reply, AT_COST)?.chargeMicros,
		2_150,
	);
	// An attempt by a model the table does not list costs the dearest listed one.
	const unlisted = structuredClone(reply);
	unlisted.usage.iterations[1].model = "claude-unlisted";
	assert.equal(
		meterReply("anthropic", "claude-opus-5-5", unlisted, AT_COST)?.chargeMicros,
		2_150,
	);
});

test("a Responses reply counts its cached input inside the input", () => {
	const reply = {
		model: "gpt-6.2-sol",
		usage: {
			input_tokens: 10_000,
			input_tokens_details: { cached_tokens: 8_000 },
			output_tokens: 500,
			output_tokens_details: { reasoning_tokens: 200 },
			total_tokens: 10_500,
		},
	};
	// 2,000 x 2 + 8,000 x 0.1 + 500 x 10 (OpenAI's reasoning is inside the output)
	assert.equal(
		meterReply("openai", "gpt-6.2-sol", reply, AT_COST)?.chargeMicros,
		9_800,
	);
});

test("xAI's reasoning reported beside the output is charged, and xAI's own cost wins when given", () => {
	const usage = {
		input_tokens: 32,
		input_tokens_details: { cached_tokens: 8 },
		output_tokens: 9,
		output_tokens_details: { reasoning_tokens: 110 },
		total_tokens: 151,
	};
	// 24 x 2 + 8 x 0.5 + (9 + 110) x 6
	assert.equal(
		meterReply("xai", "grok-4.7", { model: "grok-4.7", usage }, AT_COST)
			?.chargeMicros,
		766,
	);
	const priced = {
		model: "grok-4.7",
		usage: { ...usage, cost_in_nano_usd: 1_234_567 },
	};
	assert.equal(
		meterReply("xai", "grok-4.7", priced, AT_COST)?.chargeMicros,
		1_235,
	);
});

test("long-context rates apply to the whole call from the threshold", () => {
	const at = (input: number) =>
		meterReply(
			"xai",
			"grok-4.7",
			{
				model: "grok-4.7",
				usage: {
					input_tokens: input,
					output_tokens: 10,
					total_tokens: input + 10,
				},
			},
			AT_COST,
		)?.chargeMicros;
	assert.equal(at(199_999), 199_999 * 2 + 10 * 6);
	assert.equal(at(200_000), 200_000 * 4 + 10 * 12);
});

test("charges round up to the micro-dollar", () => {
	const reply = {
		model: "gpt-6-luna",
		usage: {
			input_tokens: 1,
			input_tokens_details: { cached_tokens: 1 },
			output_tokens: 0,
			total_tokens: 1,
		},
	};
	// One cached token costs 0.01 micro-dollars.
	assert.equal(
		meterReply("openai", "gpt-6-luna", reply, AT_COST)?.chargeMicros,
		1,
	);
});

test("a reply without usable usage is not priced", () => {
	assert.equal(
		meterReply("anthropic", "claude-opus-5-5", { model: "x" }, AT_COST),
		null,
	);
	assert.equal(
		meterReply(
			"openai",
			"gpt-6.2-sol",
			{ usage: { input_tokens: "9" } },
			AT_COST,
		),
		null,
	);
	assert.equal(meterReply("xai", "grok-4.7", null, AT_COST), null);
});

test("the markup must be at least 1", () => {
	assert.throws(() => markupBasisPoints(0.9));
	assert.throws(() => markupBasisPoints(Number.NaN));
	assert.equal(markupBasisPoints(1.25), 12_500);
});
