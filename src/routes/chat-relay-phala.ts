/**
 * Encrypted chat relay for Phala — /chat/e2e/*
 *
 * The browser proves the gateway's key belongs to verified hardware and seals
 * each message's text to it ("E2EE v2", see chat-app/e2ee-v2.ts). This relay
 * adds the operator's API key and forwards. It never holds a key that opens a
 * message, and it refuses a request whose text is not sealed.
 *
 * Unlike a whole-body scheme, the request's model, limits and structure stay
 * readable here, so the relay enforces the operator's model and output cap
 * itself. It cannot change the model unnoticed: the model is bound into every
 * seal, and the gateway rejects a mismatch.
 *
 * What it can still see: who is asking, when, the model, the number and
 * approximate size of messages, and their roles.
 *
 * Follows Dstack-TEE/private-ai-gateway spec/aci.md and spec/e2ee-v2.md and
 * docs.phala.com (read 2026-11-20).
 */

import { type Context, Hono } from "hono";
import type { ChatAllowance, ChatAllowanceStore } from "../chat-allowance.js";
import { isToolCallTurn } from "../chat-app/e2ee-v2.js";
import type { HonoEnv } from "../types.js";
import { errorResponse } from "../utils/error-response.js";

export type PhalaRelayProvider = {
	kind: "phala";
	apiKey: string;
	/** The one model free accounts may use. */
	model: string;
	/** OpenAI-compatible base, such as https://inference.phala.com/v1. */
	baseUrl: string;
	/** Where Intel's collateral for checking hardware reports comes from. */
	pccsUrl: string;
};

export type PhalaRelayDeps = {
	allowance: ChatAllowanceStore;
	provider: PhalaRelayProvider;
	maxOutputTokens: number;
	maxRequestBytes: number;
	timeoutMs?: number;
	fetchImpl?: typeof fetch;
};

const HEX_64 = /^[0-9a-f]{64}$/;
/** One-time key (32) + nonce (12) + tag (16) is the shortest possible seal. */
const SEALED_TEXT = /^[0-9a-f]{120,}$/;
/** The collateral paths a quote check needs, and nothing else. */
const COLLATERAL_PATH = /^(sgx|tdx)\/certification\/v4\/[a-z]+(\/[a-z]+)?$/;
/** Headers the gateway reads for the sealed fields; passed on unchanged. */
const E2EE_HEADERS = [
	"x-e2ee-version",
	"x-client-pub-key",
	"x-model-pub-key",
	"x-e2ee-nonce",
	"x-e2ee-timestamp",
] as const;

function httpsBase(value: string, name: string): string {
	const url = new URL(value);
	if (url.protocol !== "https:" || url.username || url.password)
		throw new Error(`${name} must be an HTTPS address without credentials`);
	return value.replace(/\/+$/, "");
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

export function createPhalaRelayRouter(deps: PhalaRelayDeps): Hono<HonoEnv> {
	const maxOutputTokens = positiveInteger(
		deps.maxOutputTokens,
		"Chat output limit",
	);
	const maxRequestBytes = positiveInteger(
		deps.maxRequestBytes,
		"Chat request limit",
	);
	const timeoutMs = positiveInteger(deps.timeoutMs ?? 120_000, "Chat timeout");
	const { allowance, provider } = deps;
	const baseUrl = httpsBase(provider.baseUrl, "The chat provider");
	const pccsUrl = httpsBase(provider.pccsUrl, "The collateral service");
	const fetchImpl = deps.fetchImpl ?? fetch;
	const router = new Hono<HonoEnv>();

	/** Fetch public evidence and pass it on; none of it needs the operator's key. */
	async function passThrough(
		c: Context<HonoEnv>,
		url: string,
		what: string,
	): Promise<Response> {
		let fetched: Response;
		try {
			fetched = await fetchImpl(url, {
				redirect: "error",
				headers: { accept: c.req.header("accept") ?? "*/*" },
				signal: AbortSignal.timeout(timeoutMs),
			});
		} catch {
			return errorResponse(c, 502, `${what} was not reached`);
		}
		if (!fetched.ok) {
			await fetched.body?.cancel();
			return errorResponse(c, 502, `${what} returned an error`);
		}
		const headers: Record<string, string> = { "cache-control": "no-store" };
		// Intel's collateral carries its signing chain in response headers.
		for (const [name, value] of fetched.headers)
			if (
				name === "content-type" ||
				name.startsWith("sgx-") ||
				name.startsWith("tcb-")
			)
				headers[name] = value;
		return new Response(fetched.body, { status: 200, headers });
	}

	// The browser picks the nonce so that the report is provably new to it.
	router.get("/attestation", async (c) => {
		const nonce = c.req.query("nonce") ?? "";
		if (!HEX_64.test(nonce))
			return errorResponse(c, 400, "nonce must be 32 bytes of lowercase hex");
		return passThrough(
			c,
			`${baseUrl}/aci/attestation?nonce=${nonce}`,
			"The attestation service",
		);
	});

	// Intel signs this material, so a relay can withhold it but not forge it.
	router.get("/pccs/*", async (c) => {
		const url = new URL(c.req.url);
		const path = url.pathname.slice(url.pathname.indexOf("/pccs/") + 6);
		if (!COLLATERAL_PATH.test(path) || url.search.length > 2000)
			return errorResponse(c, 404, "Not found");
		return passThrough(
			c,
			`${pccsUrl}/${path}${url.search}`,
			"The collateral service",
		);
	});

	router.post("/v1/chat/completions", async (c) => {
		const userId = c.get("user")?.id;
		if (!userId) return errorResponse(c, 403, "Chat needs a user account");

		const forwardedHeaders: Record<string, string> = {};
		for (const name of E2EE_HEADERS) {
			const value = c.req.header(name);
			if (!value)
				return errorResponse(
					c,
					400,
					"This route only takes encrypted requests",
				);
			forwardedHeaders[name] = value;
		}
		if (
			forwardedHeaders["x-e2ee-version"] !== "2" ||
			!HEX_64.test(forwardedHeaders["x-e2ee-nonce"])
		)
			return errorResponse(c, 400, "Unsupported encryption headers");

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
		// Readable text must not arrive here, so it is not accepted. An assistant
		// turn that only calls tools has no text; its tool calls stay readable,
		// as E2EE v2 defines no sealed form for them (see e2ee-v2.ts).
		const isSealed = (message: unknown) =>
			typeof message === "object" &&
			message !== null &&
			typeof (message as { content?: unknown }).content === "string" &&
			SEALED_TEXT.test((message as { content: string }).content);
		const sealed =
			body.messages.some(isSealed) &&
			body.messages.every(
				(message: unknown) =>
					isSealed(message) ||
					(typeof message === "object" &&
						message !== null &&
						isToolCallTurn(message as Record<string, unknown>)),
			);
		if (!sealed)
			return errorResponse(c, 400, "This route only takes encrypted requests");
		// The model is bound into every seal, so it is checked, not rewritten.
		if (body.model !== provider.model)
			return errorResponse(c, 400, "This model is not available here");

		const asked = body.max_completion_tokens ?? body.max_tokens;
		const outputTokens =
			typeof asked === "number" && Number.isSafeInteger(asked) && asked > 0
				? Math.min(asked, maxOutputTokens)
				: maxOutputTokens;
		const rest = { ...body };
		delete rest.max_completion_tokens;
		delete rest.n;
		const forwarded = JSON.stringify({ ...rest, max_tokens: outputTokens });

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
			reply = await fetchImpl(`${baseUrl}/chat/completions`, {
				method: "POST",
				redirect: "error",
				headers: {
					...forwardedHeaders,
					"content-type": "application/json",
					accept:
						body.stream === true ? "text/event-stream" : "application/json",
					authorization: `Bearer ${provider.apiKey}`,
				},
				body: forwarded,
				signal: AbortSignal.timeout(timeoutMs),
			});
		} catch {
			await allowance.refund(userId, grant);
			return errorResponse(c, 502, "The model provider could not be reached");
		}
		if (!reply.ok) {
			await allowance.refund(userId, grant);
			// The gateway's encryption errors tell the browser to verify again.
			// Any other message could name the operator's account.
			const problem = (await reply.json().catch(() => null)) as {
				error?: { type?: unknown };
			} | null;
			const type = problem?.error?.type;
			return typeof type === "string" && /^e2ee_[a-z_]+$/.test(type)
				? errorResponse(c, 400, "The encrypted request was refused", { type })
				: errorResponse(c, 502, "The model provider returned an error");
		}
		if (reply.headers.get("x-e2ee-applied") !== "true") {
			// An answer that is not sealed to the asker is not passed on.
			await reply.body?.cancel();
			await allowance.refund(userId, grant);
			return errorResponse(
				c,
				502,
				"The model provider's reply was not encrypted",
			);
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
