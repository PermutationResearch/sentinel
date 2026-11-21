/**
 * Translates between the Anthropic Messages API, which Claude Code speaks, and
 * the OpenAI-style chat completions the confidential gateway speaks, so Claude
 * Code can use Private Chat's encrypted model through the local helper.
 *
 * Covers what an agent needs: system text, user and assistant text, tool
 * definitions, tool calls and tool results, whole and streamed replies.
 * Images and documents are refused rather than dropped: the encrypted route
 * seals plain text only. Extended thinking and Anthropic-only fields
 * (metadata, output_config, context management) are left out, since the
 * gateway's model does not take them.
 *
 * Messages API: docs.anthropic.com/en/api/messages and
 * code.claude.com/docs/en/llm-gateway-protocol (read 2026-11-21).
 */

import { ProxyError } from "./relay-client.js";

export { ProxyError };

type Loose = Record<string, unknown>;
const loose = (value: unknown): Loose =>
	value && typeof value === "object" && !Array.isArray(value)
		? (value as Loose)
		: {};
const blocksOf = (content: unknown): Loose[] =>
	typeof content === "string"
		? [{ type: "text", text: content }]
		: Array.isArray(content)
			? content.map(loose)
			: [];

export type ToolCall = {
	id: string;
	type: "function";
	function: { name: string; arguments: string };
};
export type ChatTurn =
	| { role: "system" | "user"; content: string }
	| { role: "assistant"; content: string | null; tool_calls?: ToolCall[] }
	| { role: "tool"; tool_call_id: string; content: string };
export type ChatRequest = {
	model: string;
	messages: ChatTurn[];
	max_tokens?: number;
	stream?: boolean;
	stream_options?: { include_usage: boolean };
	temperature?: number;
	top_p?: number;
	stop?: string[];
	tools?: {
		type: "function";
		function: { name: string; description?: string; parameters: unknown };
	}[];
	tool_choice?:
		| "auto"
		| "required"
		| "none"
		| { type: "function"; function: { name: string } };
};

const UNSENDABLE = new Set(["image", "document", "search_result"]);

function refuseUnsendable(block: Loose): void {
	if (UNSENDABLE.has(String(block.type)))
		throw new ProxyError(
			400,
			`A ${String(block.type)} block cannot be sent: the encrypted route carries plain text only`,
		);
}

/** The text of a tool result, which may itself be a list of blocks. */
function toolResultText(block: Loose): string {
	const parts = blocksOf(block.content).map((part) => {
		refuseUnsendable(part);
		return typeof part.text === "string" ? part.text : "";
	});
	const text = parts.join("\n");
	return block.is_error === true ? `Error: ${text}` : text;
}

/** A Messages API request as the chat completion the gateway takes. */
export function toChatRequest(raw: unknown, model: string): ChatRequest {
	const body = loose(raw);
	if (!Array.isArray(body.messages) || body.messages.length === 0)
		throw new ProxyError(400, "messages must be a non-empty list");
	const messages: ChatTurn[] = [];

	const system = blocksOf(body.system)
		.map((block) => (typeof block.text === "string" ? block.text : ""))
		.filter(Boolean)
		.join("\n\n");
	if (system) messages.push({ role: "system", content: system });

	for (const entry of body.messages) {
		const message = loose(entry);
		const blocks = blocksOf(message.content);
		if (message.role === "user") {
			// Tool results answer the assistant's calls, so they go first, each as
			// its own tool message right after the turn that made the calls.
			const text: string[] = [];
			for (const block of blocks) {
				refuseUnsendable(block);
				if (block.type === "tool_result")
					messages.push({
						role: "tool",
						tool_call_id: String(block.tool_use_id ?? ""),
						content: toolResultText(block) || "(empty result)",
					});
				else if (block.type === "text" && typeof block.text === "string")
					text.push(block.text);
			}
			if (text.join("").trim())
				messages.push({ role: "user", content: text.join("\n\n") });
		} else if (message.role === "assistant") {
			const text: string[] = [];
			const calls: ToolCall[] = [];
			for (const block of blocks) {
				refuseUnsendable(block);
				if (block.type === "text" && typeof block.text === "string")
					text.push(block.text);
				else if (block.type === "tool_use")
					calls.push({
						id: String(block.id ?? ""),
						type: "function",
						function: {
							name: String(block.name ?? ""),
							arguments: JSON.stringify(block.input ?? {}),
						},
					});
				// Thinking blocks are the other model's own notes; they are not sent.
			}
			const content = text.join("\n\n");
			if (calls.length)
				messages.push({
					role: "assistant",
					content: content || null,
					tool_calls: calls,
				});
			else if (content) messages.push({ role: "assistant", content });
		} else throw new ProxyError(400, "message roles must be user or assistant");
	}

	const request: ChatRequest = { model, messages };
	if (Number.isSafeInteger(body.max_tokens) && (body.max_tokens as number) > 0)
		request.max_tokens = body.max_tokens as number;
	if (body.stream === true) {
		request.stream = true;
		request.stream_options = { include_usage: true };
	}
	if (typeof body.temperature === "number")
		request.temperature = body.temperature;
	if (typeof body.top_p === "number") request.top_p = body.top_p;
	if (
		Array.isArray(body.stop_sequences) &&
		body.stop_sequences.every((s) => typeof s === "string")
	)
		request.stop = body.stop_sequences as string[];

	// Only client tools (name and input schema) exist for this model; Anthropic's
	// own server tools, such as its web search, are not available here.
	const tools = (Array.isArray(body.tools) ? body.tools.map(loose) : [])
		.filter((tool) => typeof tool.name === "string" && tool.input_schema)
		.map((tool) => ({
			type: "function" as const,
			function: {
				name: tool.name as string,
				...(typeof tool.description === "string"
					? { description: tool.description }
					: {}),
				parameters: tool.input_schema,
			},
		}));
	if (tools.length) {
		request.tools = tools;
		const choice = loose(body.tool_choice);
		if (choice.type === "any") request.tool_choice = "required";
		else if (choice.type === "none") request.tool_choice = "none";
		else if (choice.type === "tool" && typeof choice.name === "string")
			request.tool_choice = {
				type: "function",
				function: { name: choice.name },
			};
		else request.tool_choice = "auto";
	}
	return request;
}

const STOP_REASONS: Record<string, string> = {
	stop: "end_turn",
	length: "max_tokens",
	tool_calls: "tool_use",
	function_call: "tool_use",
	content_filter: "refusal",
};
const stopReason = (finish: unknown): string =>
	STOP_REASONS[String(finish)] ?? "end_turn";

function parsedArguments(text: string): unknown {
	try {
		return text ? JSON.parse(text) : {};
	} catch {
		// The model wrote arguments that are not JSON; pass them on as written so
		// the tool reports the problem instead of this helper hiding it.
		return { _unparsed: text };
	}
}

const messageId = () => `msg_${crypto.randomUUID().replace(/-/g, "")}`;

/** A whole chat completion as a Messages API reply. */
export function fromChatCompletion(raw: unknown, model: string): Loose {
	const reply = loose(raw);
	const choice = loose(Array.isArray(reply.choices) ? reply.choices[0] : null);
	const message = loose(choice.message);
	const content: Loose[] = [];
	if (typeof message.content === "string" && message.content)
		content.push({ type: "text", text: message.content });
	for (const call of Array.isArray(message.tool_calls)
		? message.tool_calls.map(loose)
		: []) {
		const fn = loose(call.function);
		content.push({
			type: "tool_use",
			id: String(call.id ?? `toolu_${crypto.randomUUID()}`),
			name: String(fn.name ?? ""),
			input: parsedArguments(String(fn.arguments ?? "")),
		});
	}
	const usage = loose(reply.usage);
	return {
		id: messageId(),
		type: "message",
		role: "assistant",
		model,
		content,
		stop_reason: stopReason(choice.finish_reason),
		stop_sequence: null,
		usage: {
			input_tokens: Number(usage.prompt_tokens) || 0,
			output_tokens: Number(usage.completion_tokens) || 0,
		},
	};
}

/**
 * Turns streamed chat completion chunks into Messages API events. `write`
 * receives each event already formatted for server-sent events.
 */
export class MessageStream {
	private open: { kind: "text" | "tool"; index: number; call?: number } | null =
		null;
	private next = 0;
	private readonly toolBlocks = new Map<number, number>();
	private finish: unknown = null;
	private usage = { input_tokens: 0, output_tokens: 0 };
	private started = false;

	constructor(
		private readonly model: string,
		private readonly write: (event: string) => void,
	) {}

	private emit(type: string, data: Loose): void {
		this.write(
			`event: ${type}\ndata: ${JSON.stringify({ type, ...data })}\n\n`,
		);
	}

	start(): void {
		if (this.started) return;
		this.started = true;
		this.emit("message_start", {
			message: {
				id: messageId(),
				type: "message",
				role: "assistant",
				model: this.model,
				content: [],
				stop_reason: null,
				stop_sequence: null,
				usage: { ...this.usage },
			},
		});
	}

	ping(): void {
		this.emit("ping", {});
	}

	private close(): void {
		if (!this.open) return;
		this.emit("content_block_stop", { index: this.open.index });
		this.open = null;
	}

	/** One parsed chunk from the gateway's stream. */
	feed(raw: unknown): void {
		this.start();
		const chunk = loose(raw);
		const usage = loose(chunk.usage);
		if (Number.isFinite(Number(usage.prompt_tokens)))
			this.usage.input_tokens = Number(usage.prompt_tokens);
		if (Number.isFinite(Number(usage.completion_tokens)))
			this.usage.output_tokens = Number(usage.completion_tokens);
		const choice = loose(
			Array.isArray(chunk.choices) ? chunk.choices[0] : null,
		);
		const delta = loose(choice.delta);
		if (typeof delta.content === "string" && delta.content) {
			if (this.open?.kind !== "text") {
				this.close();
				this.open = { kind: "text", index: this.next++ };
				this.emit("content_block_start", {
					index: this.open.index,
					content_block: { type: "text", text: "" },
				});
			}
			this.emit("content_block_delta", {
				index: this.open.index,
				delta: { type: "text_delta", text: delta.content },
			});
		}
		for (const call of Array.isArray(delta.tool_calls)
			? delta.tool_calls.map(loose)
			: []) {
			const position = Number.isInteger(call.index)
				? (call.index as number)
				: 0;
			const fn = loose(call.function);
			let index = this.toolBlocks.get(position);
			if (index === undefined) {
				this.close();
				index = this.next++;
				this.toolBlocks.set(position, index);
				this.open = { kind: "tool", index, call: position };
				this.emit("content_block_start", {
					index,
					content_block: {
						type: "tool_use",
						id: String(call.id ?? `toolu_${crypto.randomUUID()}`),
						name: String(fn.name ?? ""),
						input: {},
					},
				});
			}
			if (typeof fn.arguments === "string" && fn.arguments) {
				if (this.open?.index !== index) {
					// Arguments for a call whose block already closed: the gateway
					// interleaved calls, which Messages events cannot express.
					throw new ProxyError(502, "The model interleaved two tool calls");
				}
				this.emit("content_block_delta", {
					index,
					delta: { type: "input_json_delta", partial_json: fn.arguments },
				});
			}
		}
		if (choice.finish_reason) this.finish = choice.finish_reason;
	}

	/** Closes the message after the gateway's stream ends. */
	end(): void {
		this.start();
		this.close();
		this.emit("message_delta", {
			delta: { stop_reason: stopReason(this.finish), stop_sequence: null },
			usage: { output_tokens: this.usage.output_tokens },
		});
		this.emit("message_stop", {});
	}
}

const ERROR_TYPES: Record<number, string> = {
	400: "invalid_request_error",
	401: "authentication_error",
	403: "permission_error",
	404: "not_found_error",
	413: "request_too_large",
	429: "rate_limit_error",
};

/** An error in the Messages API's shape. */
export function anthropicError(status: number, message: string): Loose {
	return {
		type: "error",
		error: { type: ERROR_TYPES[status] ?? "api_error", message },
	};
}
