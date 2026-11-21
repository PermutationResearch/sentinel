/**
 * The local helper's HTTP server on 127.0.0.1. It serves two APIs over one
 * verified, sealed road to the confidential model (relay-client.ts):
 *   POST /v1/messages          the Anthropic Messages API, for Claude Code
 *   POST /v1/chat/completions  the OpenAI chat API, for any app or SDK
 *   GET  /v1/models            the one model behind it
 *
 * The person's Private Chat API key stays in this process. Callers use a token
 * made for this launch, so a leaked app or agent config never carries the
 * account key. Only loopback Host headers are served, which keeps a web page
 * from reaching the helper by rebinding a domain to 127.0.0.1.
 */

import { timingSafeEqual } from "node:crypto";
import {
	createServer,
	type IncomingMessage,
	type Server,
	type ServerResponse,
} from "node:http";
import {
	anthropicError,
	fromChatCompletion,
	MessageStream,
	toChatRequest,
} from "./anthropic.js";
import { openaiError, toRelayChatRequest } from "./openai.js";
import { ProxyError, type RelayClient } from "./relay-client.js";

export type ProxyOptions = {
	relay: RelayClient;
	/** The model the relay serves; every request names it. */
	model: string;
	/** What callers must send as their key. */
	localToken: string;
	/** Milliseconds between keep-alive pings while a Messages stream waits. */
	pingMs?: number;
	maxRequestBytes?: number;
};

const sameToken = (given: string, expected: string): boolean => {
	const a = Buffer.from(given);
	const b = Buffer.from(expected);
	return a.length === b.length && timingSafeEqual(a, b);
};

function tokenOf(req: IncomingMessage): string {
	const key = req.headers["x-api-key"];
	if (typeof key === "string") return key;
	const auth = req.headers.authorization ?? "";
	return auth.startsWith("Bearer ") ? auth.slice(7) : "";
}

async function readJson(req: IncomingMessage, limit: number): Promise<unknown> {
	let size = 0;
	const parts: Buffer[] = [];
	for await (const chunk of req) {
		size += (chunk as Buffer).length;
		if (size > limit) throw new ProxyError(413, "The request is too large");
		parts.push(chunk as Buffer);
	}
	try {
		return JSON.parse(Buffer.concat(parts).toString("utf8")) as unknown;
	} catch {
		throw new ProxyError(400, "The request is not valid JSON");
	}
}

function sendJson(res: ServerResponse, status: number, body: unknown): void {
	res.writeHead(status, {
		"content-type": "application/json",
		"cache-control": "no-store",
	});
	res.end(JSON.stringify(body));
}

const SSE_HEADERS = {
	"content-type": "text/event-stream",
	"cache-control": "no-cache",
	connection: "keep-alive",
};

/** Each parsed `data:` event of an opened chat completion stream. */
async function* chatEvents(response: Response): AsyncGenerator<unknown> {
	const decoder = new TextDecoder();
	let pending = "";
	for await (const chunk of response.body as unknown as AsyncIterable<Uint8Array>) {
		pending += decoder.decode(chunk, { stream: true });
		const lines = pending.split("\n");
		pending = lines.pop() ?? "";
		for (const line of lines) {
			const data = line.startsWith("data:") ? line.slice(5).trim() : "";
			if (data && data !== "[DONE]") yield JSON.parse(data);
		}
	}
}

export function createProxyServer(options: ProxyOptions): Server {
	const pingMs = options.pingMs ?? 10_000;
	const maxRequestBytes = options.maxRequestBytes ?? 8 * 1024 * 1024;
	const { relay } = options;

	/** Aborts the relay call when the caller hangs up. */
	function abortOnClose(res: ServerResponse): AbortSignal {
		const controller = new AbortController();
		res.on("close", () => {
			if (!res.writableFinished) controller.abort();
		});
		return controller.signal;
	}

	async function messages(
		req: IncomingMessage,
		res: ServerResponse,
	): Promise<void> {
		const raw = await readJson(req, maxRequestBytes);
		const asked =
			typeof (raw as { model?: unknown }).model === "string"
				? (raw as { model: string }).model
				: options.model;
		const request = toChatRequest(raw, options.model);
		const response = await relay.send(
			JSON.stringify(request),
			abortOnClose(res),
		);
		if (!request.stream) {
			sendJson(res, 200, fromChatCompletion(await response.json(), asked));
			return;
		}
		res.writeHead(200, SSE_HEADERS);
		const stream = new MessageStream(asked, (event) => res.write(event));
		stream.start();
		const keepAlive = setInterval(() => stream.ping(), pingMs);
		try {
			for await (const event of chatEvents(response)) stream.feed(event);
			stream.end();
		} catch (error) {
			// The headers are sent; report the failure as a stream error event.
			res.write(
				`event: error\ndata: ${JSON.stringify(anthropicError(502, error instanceof Error ? error.message : "The stream failed"))}\n\n`,
			);
		} finally {
			clearInterval(keepAlive);
			res.end();
		}
	}

	async function chatCompletions(
		req: IncomingMessage,
		res: ServerResponse,
	): Promise<void> {
		const request = toRelayChatRequest(
			await readJson(req, maxRequestBytes),
			options.model,
		);
		const response = await relay.send(
			JSON.stringify(request),
			abortOnClose(res),
		);
		if (request.stream !== true) {
			sendJson(res, 200, await response.json());
			return;
		}
		// Already opened by the relay client: pass the events on as they come.
		res.writeHead(200, SSE_HEADERS);
		try {
			for await (const chunk of response.body as unknown as AsyncIterable<Uint8Array>)
				res.write(chunk);
		} finally {
			res.end();
		}
	}

	return createServer(async (req, res) => {
		const host = String(req.headers.host ?? "");
		const port = (req.socket.localPort ?? 0).toString();
		const url = new URL(req.url ?? "/", "http://helper.local");
		const shape = url.pathname.startsWith("/v1/messages")
			? anthropicError
			: openaiError;
		if (host !== `127.0.0.1:${port}` && host !== `localhost:${port}`) {
			sendJson(res, 403, shape(403, "Only local requests are served"));
			return;
		}
		try {
			if (req.method === "GET" && url.pathname === "/health") {
				sendJson(res, 200, { ok: true, model: options.model });
				return;
			}
			if (!sameToken(tokenOf(req), options.localToken))
				throw new ProxyError(
					401,
					"This helper needs the token it printed at start",
				);
			if (req.method === "POST" && url.pathname === "/v1/messages")
				return await messages(req, res);
			if (req.method === "POST" && url.pathname === "/v1/chat/completions")
				return await chatCompletions(req, res);
			if (req.method === "GET" && url.pathname === "/v1/models") {
				sendJson(res, 200, {
					object: "list",
					data: [
						{ id: options.model, object: "model", owned_by: "private-chat" },
					],
				});
				return;
			}
			// Token counting is optional for a gateway; Claude Code estimates instead.
			throw new ProxyError(404, "Not found");
		} catch (error) {
			if (res.headersSent) {
				res.end();
				return;
			}
			const status = error instanceof ProxyError ? error.status : 502;
			if (error instanceof ProxyError && error.retryAfter)
				res.setHeader("retry-after", error.retryAfter);
			sendJson(
				res,
				status,
				shape(
					status,
					error instanceof Error ? error.message : "The helper failed",
				),
			);
		}
	});
}
