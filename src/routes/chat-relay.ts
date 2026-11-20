/**
 * Encrypted chat relay — /chat/e2e/*
 *
 * The browser verifies the provider's enclave and encrypts each request body
 * to the enclave's key (Tinfoil's Encrypted HTTP Body Protocol). This relay
 * forwards those bytes and adds the operator's API key. It cannot read a
 * prompt or a reply, and it refuses a request that is not encrypted.
 *
 * What it can still see: who is asking, when, and how large the request and
 * reply are.
 *
 * It cannot read the model name or the answer length inside the request, so it
 * states both in headers the enclave enforces: the enclave rejects a body whose
 * model differs, and applies the output cap in place of the caller's.
 *
 * Follows https://docs.tinfoil.sh/guides/proxy-server (read 2026-11-20).
 */

import { type Context, Hono } from "hono";
import type { ChatAllowance, ChatAllowanceStore } from "../chat-allowance.js";
import type { HonoEnv } from "../types.js";
import { errorResponse } from "../utils/error-response.js";

export type ChatRelayProvider = {
	kind: "tinfoil";
	apiKey: string;
	/** The one model free accounts may use; the enclave enforces it. */
	model: string;
	/** Where the attestation bundle comes from. */
	attestationUrl: string;
	/** Enclaves must be this host or a subdomain of it. */
	enclaveDomain: string;
};

export type ChatRelayDeps = {
	allowance: ChatAllowanceStore;
	/** Absent when encrypted chat is not configured; the routes answer 503. */
	provider?: ChatRelayProvider;
	maxOutputTokens: number;
	maxRequestBytes: number;
	timeoutMs?: number;
	fetchImpl?: typeof fetch;
};

const ENCAPSULATED_KEY = /^[0-9a-f]{64}$/;
const PROBLEM_JSON = "application/problem+json";
const MAX_PROBLEM_BYTES = 64 * 1024;

/**
 * The enclave origin a request names, if it is one this relay will call. The
 * header comes from the browser, so it is checked: without this the relay
 * would send the operator's key to any address a caller chose.
 */
export function allowedEnclaveOrigin(
	header: string | undefined,
	enclaveDomain: string,
): string | undefined {
	let url: URL;
	try {
		url = new URL(header ?? "");
	} catch {
		return undefined;
	}
	const onDomain =
		url.hostname === enclaveDomain ||
		url.hostname.endsWith(`.${enclaveDomain}`);
	if (
		url.protocol !== "https:" ||
		!onDomain ||
		url.username ||
		url.password ||
		url.port
	)
		return undefined;
	return url.origin;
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

export function createChatRelayRouter(deps: ChatRelayDeps): Hono<HonoEnv> {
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
	if (provider && !provider.attestationUrl.startsWith("https://"))
		throw new Error("The attestation bundle must come over HTTPS");
	const fetchImpl = deps.fetchImpl ?? fetch;
	const router = new Hono<HonoEnv>();

	function account(c: Context<HonoEnv>): string | Response {
		return (
			c.get("user")?.id ?? errorResponse(c, 403, "Chat needs a user account")
		);
	}

	// The bundle is public and is checked in the browser, so a relay that
	// altered it could only make verification fail. It is passed through
	// uncached and without the operator's key or the caller's cookie.
	router.get("/attestation", async (c) => {
		if (!provider)
			return errorResponse(c, 503, "Encrypted chat is not configured");
		let bundle: Response;
		try {
			bundle = await fetchImpl(provider.attestationUrl, {
				redirect: "error",
				headers: { accept: "application/json" },
				signal: AbortSignal.timeout(timeoutMs),
			});
		} catch {
			return errorResponse(c, 502, "The attestation service was not reached");
		}
		if (!bundle.ok) {
			await bundle.body?.cancel();
			return errorResponse(c, 502, "The attestation service returned an error");
		}
		return new Response(bundle.body, {
			status: 200,
			headers: {
				"content-type": "application/json",
				"cache-control": "no-store",
			},
		});
	});

	router.post("/v1/chat/completions", async (c) => {
		const userId = account(c);
		if (userId instanceof Response) return userId;
		if (!provider)
			return errorResponse(c, 503, "Encrypted chat is not configured");
		const encapsulatedKey = c.req.header("ehbp-encapsulated-key") ?? "";
		if (!ENCAPSULATED_KEY.test(encapsulatedKey))
			return errorResponse(c, 400, "This route only takes encrypted requests");
		const enclave = allowedEnclaveOrigin(
			c.req.header("x-tinfoil-enclave-url"),
			provider.enclaveDomain,
		);
		if (!enclave) return errorResponse(c, 400, "Unknown or missing enclave");
		const body = new Uint8Array(await c.req.arrayBuffer());
		if (body.byteLength === 0)
			return errorResponse(c, 400, "This route only takes encrypted requests");
		if (body.byteLength > maxRequestBytes)
			return errorResponse(c, 413, "Chat request is too large");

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
			reply = await fetchImpl(`${enclave}/v1/chat/completions`, {
				method: "POST",
				redirect: "error",
				headers: {
					"content-type": c.req.header("content-type") ?? "application/json",
					accept: c.req.header("accept") ?? "*/*",
					"ehbp-encapsulated-key": encapsulatedKey,
					authorization: `Bearer ${provider.apiKey}`,
					// Enforced inside the enclave against the encrypted body.
					"x-tinfoil-model": provider.model,
					"x-tinfoil-max-output-tokens": String(maxOutputTokens),
					"x-tinfoil-completion-count": "1",
				},
				body,
				signal: AbortSignal.timeout(timeoutMs),
			});
		} catch {
			await allowance.refund(userId, grant);
			return errorResponse(c, 502, "The model provider could not be reached");
		}

		const nonce = reply.headers.get("ehbp-response-nonce");
		const contentType = reply.headers.get("content-type") ?? "";
		if (!reply.ok) {
			await allowance.refund(userId, grant);
			// A key-rotation notice is how the browser learns to verify again, and
			// an encrypted error is readable only by the person who asked. Both go
			// back as they are; anything else could name the operator's account.
			if (contentType.startsWith(PROBLEM_JSON)) {
				const problem = new Uint8Array(await reply.arrayBuffer());
				if (problem.byteLength <= MAX_PROBLEM_BYTES)
					return new Response(problem, {
						status: reply.status,
						headers: { "content-type": PROBLEM_JSON },
					});
			} else if (nonce) {
				return new Response(reply.body, {
					status: reply.status,
					headers: {
						"content-type": contentType || "application/octet-stream",
						"ehbp-response-nonce": nonce,
						"cache-control": "no-store",
					},
				});
			}
			await reply.body?.cancel();
			return errorResponse(c, 502, "The model provider returned an error");
		}
		if (!nonce) {
			// An answer that is not encrypted to the asker is not passed on.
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
				"content-type": contentType || "application/octet-stream",
				"ehbp-response-nonce": nonce,
				"cache-control": "no-store",
				...allowanceHeaders(grant),
			},
		});
	});

	return router;
}
