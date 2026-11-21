/**
 * The local helper's one road to the confidential model: a hardware check on
 * this machine, kept for a while and redone on schedule, and a sealed request
 * through the Private Chat relay. Shared by the HTTP server (Claude Code and
 * the OpenAI-compatible API) and the MCP server.
 */

import type { ChatSecureConnection } from "../chat-app/secure-types.js";

/** A failure with the HTTP status the helper reports for it. */
export class ProxyError extends Error {
	constructor(
		readonly status: number,
		message: string,
		readonly retryAfter?: string,
	) {
		super(message);
	}
}

export type RelayClient = {
	/** Sends one chat completion request, sealed; resolves to the opened reply. */
	send(body: string, signal?: AbortSignal): Promise<Response>;
	/** What the latest hardware check established, for the person to read. */
	facts(): Promise<[string, string][]>;
};

/** The relay's error, read for its message and its encryption type. */
async function relayError(
	response: Response,
): Promise<{ message: string; e2ee: boolean }> {
	const body = (await response.json().catch(() => null)) as {
		error?: unknown;
		type?: unknown;
	} | null;
	return {
		message:
			typeof body?.error === "string"
				? body.error
				: `The relay answered ${response.status}`,
		e2ee: typeof body?.type === "string" && /^e2ee_[a-z_]+$/.test(body.type),
	};
}

const PASSED_ON = new Set([401, 403, 413, 429]);

export function createRelayClient(options: {
	/** Verifies the gateway and returns a sealing fetch; called again to re-verify. */
	connect: () => Promise<ChatSecureConnection>;
	verifyEveryMs?: number;
	now?: () => number;
}): RelayClient {
	const verifyEveryMs = options.verifyEveryMs ?? 10 * 60_000;
	const now = options.now ?? Date.now;
	let connection: { at: number; ready: Promise<ChatSecureConnection> } | null =
		null;

	const connected = (fresh = false): Promise<ChatSecureConnection> => {
		if (fresh || !connection || now() - connection.at > verifyEveryMs) {
			const ready = options.connect().catch((error: unknown) => {
				throw new ProxyError(
					502,
					`The hardware check could not complete: ${error instanceof Error ? error.message : String(error)}`,
				);
			});
			connection = { at: now(), ready };
			// A failed check is not kept: the next request verifies again.
			ready.catch(() => {
				if (connection?.ready === ready) connection = null;
			});
		}
		return connection.ready;
	};

	return {
		async send(body, signal) {
			for (const fresh of [false, true]) {
				const secure = await connected(fresh);
				const response = await secure.fetch("chat/completions", {
					method: "POST",
					body,
					signal,
				});
				if (response.ok) return response;
				const problem = await relayError(response);
				// The gateway refused the sealed request before running it, so asking
				// again after a new check cannot repeat any work.
				if (problem.e2ee && !fresh) continue;
				throw new ProxyError(
					PASSED_ON.has(response.status)
						? response.status
						: response.status >= 500
							? 502
							: 400,
					problem.message,
					response.headers.get("retry-after") ?? undefined,
				);
			}
			throw new ProxyError(502, "The gateway refused the encrypted request");
		},
		async facts() {
			return (await connected()).facts;
		},
	};
}
