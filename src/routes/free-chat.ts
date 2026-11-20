/**
 * Free chat routes — /chat/v1/*
 *
 * A signed-up account sends OpenAI-style chat completions to one configured
 * model provider, within a daily allowance. index.ts applies `requireApiKey`.
 *
 * The provider is three settings (base URL, key, model), so it can be swapped
 * without code changes. The model and the output length are fixed here, never
 * taken from the caller, because free prompts are paid for by the operator.
 *
 * Only an answered prompt counts: if the provider cannot be reached or returns
 * an error, the prompt is given back.
 *
 * Nothing here logs or stores a prompt or a reply. This route does not run
 * Sentinel's proxy inspection; it is not the organization gateway.
 */

import { type Context, Hono } from "hono";
import type { ChatAllowance, ChatAllowanceStore } from "../chat-allowance.js";
import type { HonoEnv } from "../types.js";
import { errorResponse } from "../utils/error-response.js";

export type FreeChatUpstream = {
	/** OpenAI-compatible base URL, such as https://provider.example/v1. */
	baseUrl: string;
	apiKey: string;
	/** The provider's id for the one model free accounts get. */
	model: string;
};

export type FreeChatRouterDeps = {
	allowance: ChatAllowanceStore;
	/** Absent when no provider is configured; chat then answers 503. */
	upstream?: FreeChatUpstream;
	/** What to say in that 503, when the reason is not a missing setting. */
	unavailable?: string;
	maxOutputTokens: number;
	maxRequestBytes: number;
	/** Lets a development build use a provider stand-in on this machine. */
	allowLoopbackHttp?: boolean;
	timeoutMs?: number;
	fetchImpl?: typeof fetch;
};

const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "[::1]"]);

function completionsUrl(
	upstream: FreeChatUpstream,
	allowLoopbackHttp: boolean,
): URL {
	const url = new URL(
		`${upstream.baseUrl.replace(/\/+$/, "")}/chat/completions`,
	);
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
			"The chat provider needs an HTTPS base URL without credentials in it",
		);
	if (!upstream.apiKey || !upstream.model)
		throw new Error("The chat provider needs an API key and a model");
	return url;
}

function allowanceHeaders(allowance: ChatAllowance): Record<string, string> {
	return {
		"X-Free-Prompts-Limit": String(allowance.limit),
		"X-Free-Prompts-Remaining": String(allowance.remaining),
		...(allowance.resetsAt
			? { "X-Free-Prompts-Reset": allowance.resetsAt }
			: {}),
	};
}

function positiveInteger(value: number, name: string): number {
	if (!Number.isSafeInteger(value) || value <= 0)
		throw new Error(`${name} must be a positive whole number`);
	return value;
}

export function createFreeChatRouter(deps: FreeChatRouterDeps): Hono<HonoEnv> {
	const maxOutputTokens = positiveInteger(
		deps.maxOutputTokens,
		"Free chat output limit",
	);
	const maxRequestBytes = positiveInteger(
		deps.maxRequestBytes,
		"Free chat request limit",
	);
	const timeoutMs = positiveInteger(deps.timeoutMs ?? 120_000, "Chat timeout");
	const { allowance, upstream } = deps;
	const target = upstream
		? completionsUrl(upstream, deps.allowLoopbackHttp === true)
		: undefined;
	const fetchImpl = deps.fetchImpl ?? fetch;
	const unavailable = deps.unavailable ?? "Chat is not configured";
	const router = new Hono<HonoEnv>();

	/** The signed-in account, or the refusal to send. The admin key has none. */
	function account(c: Context<HonoEnv>): string | Response {
		return (
			c.get("user")?.id ?? errorResponse(c, 403, "Chat needs a user account")
		);
	}

	router.get("/allowance", async (c) => {
		const userId = account(c);
		if (userId instanceof Response) return userId;
		return c.json({ allowance: await allowance.peek(userId) });
	});

	router.get("/models", (c) => {
		if (!upstream) return errorResponse(c, 503, unavailable);
		return c.json({
			object: "list",
			data: [{ id: upstream.model, object: "model", owned_by: "sentinel" }],
		});
	});

	router.post("/chat/completions", async (c) => {
		const userId = account(c);
		if (userId instanceof Response) return userId;
		if (!upstream || !target) return errorResponse(c, 503, unavailable);

		const text = await c.req.text();
		if (Buffer.byteLength(text) > maxRequestBytes)
			return errorResponse(c, 413, "Chat request is too large");
		let body: Record<string, unknown>;
		try {
			body = JSON.parse(text);
		} catch {
			return errorResponse(c, 400, "Invalid JSON");
		}
		if (
			typeof body !== "object" ||
			body === null ||
			!Array.isArray(body.messages) ||
			body.messages.length === 0
		)
			return errorResponse(c, 422, "messages must be a non-empty list");

		// The operator pays for this call, so the caller chooses neither the
		// model nor how much it may write.
		const asked = body.max_completion_tokens ?? body.max_tokens;
		const outputTokens =
			typeof asked === "number" && Number.isSafeInteger(asked) && asked > 0
				? Math.min(asked, maxOutputTokens)
				: maxOutputTokens;
		const rest = { ...body };
		delete rest.max_completion_tokens;
		delete rest.n;
		const forwarded = JSON.stringify({
			...rest,
			model: upstream.model,
			max_tokens: outputTokens,
		});

		const grant = await allowance.consume(userId);
		if (!grant.allowed) {
			const retryAfter = grant.resetsAt
				? Math.max(
						1,
						Math.ceil((Date.parse(grant.resetsAt) - Date.now()) / 1000),
					)
				: 1;
			c.header("Retry-After", String(retryAfter));
			for (const [name, value] of Object.entries(allowanceHeaders(grant)))
				c.header(name, value);
			return errorResponse(c, 429, "Free prompts are used up for now", {
				allowance: {
					limit: grant.limit,
					used: grant.used,
					remaining: grant.remaining,
					resetsAt: grant.resetsAt,
				},
			});
		}

		let reply: Response;
		try {
			reply = await fetchImpl(target, {
				method: "POST",
				redirect: "error",
				headers: {
					"content-type": "application/json",
					accept:
						body.stream === true ? "text/event-stream" : "application/json",
					authorization: `Bearer ${upstream.apiKey}`,
				},
				body: forwarded,
				signal: AbortSignal.timeout(timeoutMs),
			});
		} catch {
			await allowance.refund(userId, grant);
			return errorResponse(c, 502, "The model provider could not be reached");
		}
		if (!reply.ok) {
			// The provider's own message can name the operator's account, so it
			// is not passed on.
			await reply.body?.cancel();
			await allowance.refund(userId, grant);
			return reply.status === 400 || reply.status === 422
				? errorResponse(c, 400, "The model rejected the request")
				: errorResponse(c, 502, "The model provider returned an error");
		}
		return new Response(reply.body, {
			status: 200,
			headers: {
				"content-type": reply.headers.get("content-type") ?? "application/json",
				"cache-control": "no-store",
				...allowanceHeaders(grant),
			},
		});
	});

	return router;
}
