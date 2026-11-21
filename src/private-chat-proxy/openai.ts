/**
 * The local OpenAI-compatible API (`POST /v1/chat/completions`): any app or SDK
 * can point its base URL at the helper. Requests are already chat completions,
 * so this only checks them: the relay's model is named whatever the caller
 * asked for, text parts are joined into the plain text the encrypted route
 * seals, images and audio are refused rather than dropped, and only standard
 * chat parameters are passed on.
 */

import { ProxyError } from "./relay-client.js";

type Loose = Record<string, unknown>;
const loose = (value: unknown): Loose =>
	value && typeof value === "object" && !Array.isArray(value)
		? (value as Loose)
		: {};

const ROLES = new Set(["system", "developer", "user", "assistant", "tool"]);
const PASSED = [
	"stream",
	"stream_options",
	"temperature",
	"top_p",
	"stop",
	"tools",
	"tool_choice",
	"parallel_tool_calls",
	"response_format",
	"seed",
	"presence_penalty",
	"frequency_penalty",
] as const;

function plainText(content: unknown, where: string): string | null {
	if (content === null || content === undefined) return null;
	if (typeof content === "string") return content;
	if (!Array.isArray(content))
		throw new ProxyError(400, `${where}: content must be text`);
	return content
		.map((part) => {
			const p = loose(part);
			if (p.type === "text" && typeof p.text === "string") return p.text;
			throw new ProxyError(
				400,
				`${where}: a ${String(p.type)} part cannot be sent; the encrypted route carries plain text only`,
			);
		})
		.join("\n");
}

/** A caller's chat completion request, checked and pointed at the relay's model. */
export function toRelayChatRequest(raw: unknown, model: string): Loose {
	const body = loose(raw);
	if (!Array.isArray(body.messages) || body.messages.length === 0)
		throw new ProxyError(400, "messages must be a non-empty list");
	const messages = body.messages.map((entry, i) => {
		const m = loose(entry);
		if (!ROLES.has(String(m.role)))
			throw new ProxyError(400, `messages[${i}]: unknown role`);
		const content = plainText(m.content, `messages[${i}]`);
		return {
			...m,
			// The gateway's model knows system, not the newer developer role.
			role: m.role === "developer" ? "system" : m.role,
			content,
		};
	});
	const request: Loose = { model, messages };
	const cap = body.max_completion_tokens ?? body.max_tokens;
	if (Number.isSafeInteger(cap) && (cap as number) > 0)
		request.max_tokens = cap;
	for (const key of PASSED)
		if (body[key] !== undefined) request[key] = body[key];
	return request;
}

/** An error in the OpenAI API's shape. */
export function openaiError(status: number, message: string): Loose {
	return {
		error: {
			message,
			type:
				status === 429
					? "rate_limit_error"
					: status < 500
						? "invalid_request_error"
						: "api_error",
			code: null,
		},
	};
}
