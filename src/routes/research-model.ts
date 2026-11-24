/**
 * Research Chat model proxy — /research/model/*
 *
 * A Research Chat desk sends its model calls here instead of to the provider.
 * The desk holds only a desk token; this route swaps it for the operator's
 * provider key, sends the call on, reads the token counts the provider reports
 * and charges the account's Research Chat credits for them.
 *
 * Paths mirror each provider's own API, so the desk only needs a different base
 * address (RESEARCH_ANTHROPIC_BASE_URL, RESEARCH_GPT_BASE_URL,
 * RESEARCH_GROK_BASE_URL):
 *   POST /anthropic/messages   the Claude Messages API
 *   POST /openai/responses     OpenAI's Responses API
 *   POST /xai/responses        xAI's Responses API
 *
 * Only what the price table can price is sent on: a listed model, no streaming,
 * no fast or priority tiers, and function tools only (a provider's own tools,
 * such as web search, add per-call fees the token counts do not show).
 *
 * Before a call goes out, part of the balance is held (research-credits.ts). An
 * account without that much available gets 402 and nothing is sent. A call the
 * provider did not answer is not charged. Errors keep each provider's error
 * shape, so the desk shows them as it shows the provider's own.
 *
 * Nothing here logs or stores a prompt or a reply.
 */

import { Hono } from "hono";
import { logger } from "../logger.js";
import type { ResearchCreditStore } from "../research-credits.js";
import type { ResearchDeskTokenStore } from "../research-desk-tokens.js";
import {
	markupBasisPoints,
	meterReply,
	priceOf,
	type ResearchProvider,
} from "../research-model-prices.js";
import type { HonoEnv } from "../types.js";

const OFFICIAL_BASES: Record<ResearchProvider, string> = {
	anthropic: "https://api.anthropic.com/v1",
	openai: "https://api.openai.com/v1",
	xai: "https://api.x.ai/v1",
};

function positive(value: string | undefined, fallback: number, name: string) {
	const number = value?.trim() ? Number(value) : fallback;
	if (!Number.isSafeInteger(number) || number <= 0)
		throw new Error(`${name} must be a positive whole number`);
	return number;
}

/**
 * The proxy's settings:
 *   RESEARCH_MODEL_{ANTHROPIC,OPENAI,XAI}_API_KEY   operator keys (one per provider offered)
 *   RESEARCH_MODEL_{ANTHROPIC,OPENAI,XAI}_BASE_URL  another address (tests, stand-ins)
 *   RESEARCH_PRICE_MARKUP          charge = list price x this (from 1); unset, calls answer 503
 *   RESEARCH_CALL_HOLD_MICROS      held per call while it runs (default 250,000 = $0.25)
 *   RESEARCH_MODEL_MAX_REQUEST_BYTES, RESEARCH_MODEL_MAX_OUTPUT_TOKENS, RESEARCH_MODEL_TIMEOUT_MS
 */
export function researchModelSettingsFromEnv(
	env: NodeJS.ProcessEnv = process.env,
) {
	const upstreams: Partial<Record<ResearchProvider, ResearchUpstream>> = {};
	for (const provider of Object.keys(OFFICIAL_BASES) as ResearchProvider[]) {
		const name = provider.toUpperCase();
		const apiKey = env[`RESEARCH_MODEL_${name}_API_KEY`]?.trim();
		if (apiKey)
			upstreams[provider] = {
				apiKey,
				baseUrl:
					env[`RESEARCH_MODEL_${name}_BASE_URL`]?.trim() ||
					OFFICIAL_BASES[provider],
			};
	}
	const markup = env.RESEARCH_PRICE_MARKUP?.trim();
	return {
		upstreams,
		markupBps: markup ? markupBasisPoints(Number(markup)) : undefined,
		holdMicros: positive(
			env.RESEARCH_CALL_HOLD_MICROS,
			250_000,
			"RESEARCH_CALL_HOLD_MICROS",
		),
		maxRequestBytes: positive(
			env.RESEARCH_MODEL_MAX_REQUEST_BYTES,
			4_194_304,
			"RESEARCH_MODEL_MAX_REQUEST_BYTES",
		),
		maxOutputTokens: positive(
			env.RESEARCH_MODEL_MAX_OUTPUT_TOKENS,
			32_000,
			"RESEARCH_MODEL_MAX_OUTPUT_TOKENS",
		),
		timeoutMs: positive(
			env.RESEARCH_MODEL_TIMEOUT_MS,
			300_000,
			"RESEARCH_MODEL_TIMEOUT_MS",
		),
	};
}

export type ResearchUpstream = {
	/** The provider's API base, such as https://api.anthropic.com/v1. */
	baseUrl: string;
	apiKey: string;
};

export type ResearchModelRouterDeps = {
	credits: ResearchCreditStore;
	tokens: ResearchDeskTokenStore;
	/** Providers with an operator key; the others answer 503. */
	upstreams: Partial<Record<ResearchProvider, ResearchUpstream>>;
	/** Markup over list price, in basis points; absent, every call answers 503. */
	markupBps?: number;
	/** Held from the balance while a call runs. */
	holdMicros: number;
	maxRequestBytes: number;
	/** The most output tokens one call may ask for; larger asks are lowered. */
	maxOutputTokens: number;
	/** Where to buy credits, named in the out-of-credits message. */
	topUpUrl: string;
	timeoutMs?: number;
	/** Lets a development build use a provider stand-in on this machine. */
	allowLoopbackHttp?: boolean;
	fetchImpl?: typeof fetch;
};

const ROUTES: ReadonlyArray<{
	provider: ResearchProvider;
	path: string;
	upstreamPath: string;
}> = [
	{
		provider: "anthropic",
		path: "/anthropic/messages",
		upstreamPath: "/messages",
	},
	{ provider: "openai", path: "/openai/responses", upstreamPath: "/responses" },
	{ provider: "xai", path: "/xai/responses", upstreamPath: "/responses" },
];

const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "[::1]"]);
const DEFAULT_ANTHROPIC_VERSION = "2026-10-21";
const TURN_ID = /^[A-Za-z0-9_.:-]{1,100}$/;

function upstreamUrl(
	upstream: ResearchUpstream,
	path: string,
	allowLoopbackHttp: boolean,
): URL {
	const url = new URL(`${upstream.baseUrl.replace(/\/+$/, "")}${path}`);
	const loopbackHttp =
		allowLoopbackHttp &&
		url.protocol === "http:" &&
		LOOPBACK_HOSTS.has(url.hostname);
	if (
		(url.protocol !== "https:" && !loopbackHttp) ||
		url.username ||
		url.password
	)
		throw new Error(
			"A research model provider needs an HTTPS base URL without credentials in it",
		);
	if (!upstream.apiKey)
		throw new Error("A research model provider needs an API key");
	return url;
}

/** An error in the provider's own shape. */
function refuse(
	provider: ResearchProvider,
	status: number,
	type: string,
	message: string,
): Response {
	const body =
		provider === "anthropic"
			? { type: "error", error: { type, message } }
			: { error: { type, code: type, message } };
	return new Response(JSON.stringify(body), {
		status,
		headers: {
			"content-type": "application/json",
			"cache-control": "no-store",
		},
	});
}

function deskToken(
	provider: ResearchProvider,
	header: (name: string) => string | undefined,
): string {
	const bearer = /^Bearer\s+(\S+)$/i.exec(header("authorization") ?? "")?.[1];
	return (
		(provider === "anthropic" ? header("x-api-key") : undefined) ?? bearer ?? ""
	);
}

/** Why this request cannot be priced, or null when it can. */
function unpriceable(
	provider: ResearchProvider,
	body: Record<string, unknown>,
): string | null {
	if (body.stream === true)
		return "Streaming is not offered through the research model proxy";
	if (body.speed !== undefined && body.speed !== "standard")
		return "Only standard speed is offered through the research model proxy";
	if (
		body.service_tier !== undefined &&
		body.service_tier !== "auto" &&
		body.service_tier !== "default"
	)
		return "Only the default service tier is offered through the research model proxy";
	if (body.tools !== undefined && !Array.isArray(body.tools))
		return "tools must be a list";
	for (const tool of (body.tools as unknown[] | undefined) ?? []) {
		const type =
			tool && typeof tool === "object"
				? (tool as Record<string, unknown>).type
				: undefined;
		const own =
			provider === "anthropic"
				? type === undefined || type === "custom"
				: type === "function";
		if (!own)
			return "Only function tools are offered through the research model proxy";
	}
	return null;
}

export function createResearchModelRouter(
	deps: ResearchModelRouterDeps,
): Hono<HonoEnv> {
	const fetchImpl = deps.fetchImpl ?? fetch;
	const timeoutMs = deps.timeoutMs ?? 300_000;
	const targets = new Map<ResearchProvider, URL>();
	for (const route of ROUTES) {
		const upstream = deps.upstreams[route.provider];
		if (upstream)
			targets.set(
				route.provider,
				upstreamUrl(
					upstream,
					route.upstreamPath,
					deps.allowLoopbackHttp === true,
				),
			);
	}
	if (!Number.isSafeInteger(deps.holdMicros) || deps.holdMicros <= 0)
		throw new Error("The research call hold must be a positive whole number");
	const router = new Hono<HonoEnv>();

	for (const route of ROUTES) {
		const { provider } = route;
		router.post(route.path, async (c) => {
			const userId = await deps.tokens.resolve(
				deskToken(provider, (n) => c.req.header(n)),
			);
			if (!userId)
				return refuse(
					provider,
					401,
					"authentication_error",
					"The desk token is not valid",
				);
			const target = targets.get(provider);
			const upstream = deps.upstreams[provider];
			if (!target || !upstream || deps.markupBps === undefined)
				return refuse(
					provider,
					503,
					"api_error",
					"This research model provider is not configured",
				);

			const text = await c.req.text();
			if (Buffer.byteLength(text) > deps.maxRequestBytes)
				return refuse(
					provider,
					413,
					"request_too_large",
					"The model request is too large",
				);
			let body: Record<string, unknown>;
			try {
				body = JSON.parse(text);
			} catch {
				return refuse(
					provider,
					400,
					"invalid_request_error",
					"The request is not valid JSON",
				);
			}
			if (!body || typeof body !== "object" || Array.isArray(body))
				return refuse(
					provider,
					400,
					"invalid_request_error",
					"The request must be a JSON object",
				);
			const model = body.model;
			if (typeof model !== "string" || !priceOf(provider, model))
				return refuse(
					provider,
					400,
					"invalid_request_error",
					`The model ${typeof model === "string" ? `"${model.slice(0, 80)}" ` : ""}is not offered`,
				);
			const why = unpriceable(provider, body);
			if (why) return refuse(provider, 400, "invalid_request_error", why);

			// The operator pays the provider first, so the caller may not ask for
			// unbounded output.
			const outputField =
				provider === "anthropic" ? "max_tokens" : "max_output_tokens";
			const asked = body[outputField];
			const outputTokens =
				typeof asked === "number" && Number.isSafeInteger(asked) && asked > 0
					? Math.min(asked, deps.maxOutputTokens)
					: deps.maxOutputTokens;
			const forwarded = JSON.stringify({
				...body,
				[outputField]: outputTokens,
			});

			const hold = await deps.credits.hold(userId, deps.holdMicros);
			if (!hold.ok)
				return refuse(
					provider,
					402,
					provider === "anthropic" ? "billing_error" : "insufficient_quota",
					`Out of Research Chat credits. Top up at ${deps.topUpUrl}`,
				);

			const headers: Record<string, string> = {
				"content-type": "application/json",
				accept: "application/json",
			};
			if (provider === "anthropic") {
				headers["x-api-key"] = upstream.apiKey;
				const version = c.req.header("anthropic-version");
				headers["anthropic-version"] =
					version && /^\d{4}-\d{2}-\d{2}$/.test(version)
						? version
						: DEFAULT_ANTHROPIC_VERSION;
				const beta = c.req.header("anthropic-beta");
				if (beta && /^[a-z0-9-]+(,\s*[a-z0-9-]+)*$/i.test(beta))
					headers["anthropic-beta"] = beta;
			} else {
				headers.authorization = `Bearer ${upstream.apiKey}`;
			}

			let reply: Response;
			try {
				reply = await fetchImpl(target, {
					method: "POST",
					redirect: "error",
					headers,
					body: forwarded,
					signal: AbortSignal.timeout(timeoutMs),
				});
			} catch {
				await deps.credits.release(userId, hold.holdId);
				return refuse(
					provider,
					502,
					"api_error",
					"The model provider could not be reached",
				);
			}
			if (!reply.ok) {
				// The provider's own message can name the operator's account, so it
				// is not passed on.
				await reply.body?.cancel();
				await deps.credits.release(userId, hold.holdId);
				if (reply.status === 400 || reply.status === 422)
					return refuse(
						provider,
						400,
						"invalid_request_error",
						"The model rejected the request",
					);
				if (reply.status === 429)
					return refuse(
						provider,
						429,
						"rate_limit_error",
						"The model provider is busy; try again shortly",
					);
				return refuse(
					provider,
					502,
					"api_error",
					"The model provider returned an error",
				);
			}

			const answer = await reply.text();
			let parsed: unknown = null;
			try {
				parsed = JSON.parse(answer);
			} catch {
				parsed = null;
			}
			const metered = meterReply(provider, model, parsed, deps.markupBps);
			const turn = c.req.header("x-research-turn");
			const detail = {
				...(metered?.detail ?? { provider, model, usageMissing: true }),
				...(turn && TURN_ID.test(turn) ? { turn } : {}),
			};
			if (!metered)
				logger.warn(
					{ type: "sentinel.research.usage_missing", provider, model },
					"A model reply carried no usable usage; its hold is charged",
				);
			const chargeMicros = metered?.chargeMicros ?? deps.holdMicros;
			const balance = await deps.credits.settle(
				userId,
				hold.holdId,
				chargeMicros,
				detail,
			);
			return new Response(answer, {
				status: 200,
				headers: {
					"content-type":
						reply.headers.get("content-type") ?? "application/json",
					"cache-control": "no-store",
					"x-research-charge-micros": String(chargeMicros),
					"x-research-available-micros": String(balance.availableMicros),
				},
			});
		});
	}

	return router;
}
