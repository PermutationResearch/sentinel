/**
 * Hosted Research MCP gateway — /research/mcp
 *
 * A customer connects their own assistant here. Claude Code and Codex can
 * send a desk token as the bearer key: `claude mcp add --transport http
 * research <url> --header "Authorization: Bearer rdt_…"`, or Codex's
 * `bearer_token_env_var`. claude.ai, Claude Desktop and ChatGPT sign in with
 * OAuth instead (routes/research-oauth.ts): their access tokens are accepted
 * here only when issued for this resource, and a request without a valid
 * token gets the 401 that points them at the sign-in (RFC 9728).
 *
 * The research tools run in the hosted Research MCP
 * service (HSM-II `web/market-desk/research/hosted-mcp-server.mjs`), which
 * answers only this gateway: every message is forwarded with the gateway
 * secret and the account it is for. No model runs on either side; the
 * customer's assistant does the thinking.
 *
 * Each `tools/call` that runs a tool is charged the lookup price from the
 * account's Research Chat credits: held before the call, charged when the tool
 * answers, given back when it fails. Listing tools, `load_tools` and the
 * protocol messages are free. An account without enough credit gets a tool
 * error its assistant can read, naming where to top up, and nothing is sent.
 * Calls per account are rate limited.
 *
 * Stateless JSON over Streamable HTTP, as the service speaks it: one POST per
 * message, no server-sent stream, so GET and DELETE answer 405.
 */

import { Hono } from "hono";
import { logger } from "../logger.js";
import type { ResearchCreditStore } from "../research-credits.js";
import type { ResearchDeskTokenStore } from "../research-desk-tokens.js";
import {
	RESEARCH_OAUTH_ACCESS_PREFIX,
	type ResearchOAuthStore,
} from "../research-oauth.js";
import type { HonoEnv } from "../types.js";

export type ResearchMcpUpstream = {
	/** The hosted Research MCP's /mcp address. */
	url: string;
	/** Its RESEARCH_MCP_GATEWAY_SECRET. */
	secret: string;
};

export type ResearchMcpRouterDeps = {
	credits: ResearchCreditStore;
	tokens: ResearchDeskTokenStore;
	/** OAuth sign-ins; absent, only desk tokens are accepted. */
	oauth?: {
		grants: Pick<ResearchOAuthStore, "resolveAccess">;
		/** This gateway's address: an access token for anything else is refused. */
		resource: string;
		/** Its protected-resource metadata, named in every 401. */
		resourceMetadataUrl: string;
		scope: string;
	};
	/** Absent, every message answers 503. */
	upstream?: ResearchMcpUpstream;
	/** What one lookup costs, in micro-dollars; absent, every message answers 503. */
	lookupPriceMicros?: number;
	/** What one research run costs; absent, runs answer with a tool error and cost nothing. */
	runPriceMicros?: number;
	/** Research runs one account may have going at once (default 2). */
	runsPerAccount?: number;
	/** How long the service's price classes are trusted before they are read again (default 5 minutes). */
	classTtlMs?: number;
	/** False when the account has made too many calls in the current window. */
	allowCall: (userId: string) => Promise<boolean>;
	/** Where to buy credits, named in the out-of-credits message. */
	topUpUrl: string;
	maxRequestBytes: number;
	timeoutMs?: number;
	fetchImpl?: typeof fetch;
};

/**
 * Each tool's price class, as the service publishes it (`research/tool_classes`): free (listing, loading, reading the
 * account's own saved work), lookup (one data read) or run (a research computation).
 */
type ToolClass = "free" | "lookup" | "run";
const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "[::1]"]);

type RpcId = string | number | null;

function rpcError(id: RpcId, code: number, message: string) {
	return { jsonrpc: "2.0", id, error: { code, message } };
}

function reply(
	status: number,
	body: unknown,
	headers: Record<string, string> = {},
): Response {
	return new Response(body === null ? null : JSON.stringify(body), {
		status,
		headers: {
			...(body === null ? {} : { "content-type": "application/json" }),
			"cache-control": "no-store",
			...headers,
		},
	});
}

/** A tool error, not a protocol error, so the assistant reads it out. Nothing is charged for it. */
function toolError(id: RpcId, text: string): Response {
	return reply(200, {
		jsonrpc: "2.0",
		id,
		result: { content: [{ type: "text", text }], isError: true },
	});
}

/** Plain http only to this machine: the service runs beside Sentinel. */
function upstreamUrl(upstream: ResearchMcpUpstream): URL {
	const url = new URL(upstream.url);
	const local = url.protocol === "http:" && LOOPBACK_HOSTS.has(url.hostname);
	if ((url.protocol !== "https:" && !local) || url.username || url.password)
		throw new Error(
			"The hosted Research MCP needs an https address without credentials (plain http only on this machine)",
		);
	if (!/^[A-Za-z0-9_-]{32,128}$/.test(upstream.secret))
		throw new Error(
			"The hosted Research MCP's gateway secret must be 32 to 128 letters, digits, - or _",
		);
	return url;
}

function positive(value: string | undefined, fallback: number, name: string) {
	const number = value?.trim() ? Number(value) : fallback;
	if (!Number.isSafeInteger(number) || number <= 0)
		throw new Error(`${name} must be a positive whole number`);
	return number;
}

/**
 * The gateway's settings:
 *   RESEARCH_MCP_UPSTREAM_URL       the hosted service's /mcp address
 *   RESEARCH_MCP_GATEWAY_SECRET     the secret that service expects
 *   RESEARCH_MCP_LOOKUP_PRICE_MICROS  one lookup's price; unset, the gateway answers 503
 *   RESEARCH_MCP_RUN_PRICE_MICROS   one research run's price; unset, runs are refused (not charged)
 *   RESEARCH_MCP_RUNS_PER_ACCOUNT   research runs at once per account (default 2)
 *   RESEARCH_MCP_CALLS_PER_MINUTE   per account (default 60)
 *   RESEARCH_MCP_TIMEOUT_MS         per call (default 120,000)
 */
export function researchMcpSettingsFromEnv(
	env: NodeJS.ProcessEnv = process.env,
) {
	const url = env.RESEARCH_MCP_UPSTREAM_URL?.trim();
	const secret = env.RESEARCH_MCP_GATEWAY_SECRET?.trim();
	const price = env.RESEARCH_MCP_LOOKUP_PRICE_MICROS?.trim();
	const runPrice = env.RESEARCH_MCP_RUN_PRICE_MICROS?.trim();
	return {
		upstream: url && secret ? { url, secret } : undefined,
		lookupPriceMicros: price
			? positive(price, 1, "RESEARCH_MCP_LOOKUP_PRICE_MICROS")
			: undefined,
		runPriceMicros: runPrice
			? positive(runPrice, 1, "RESEARCH_MCP_RUN_PRICE_MICROS")
			: undefined,
		runsPerAccount: positive(
			env.RESEARCH_MCP_RUNS_PER_ACCOUNT,
			2,
			"RESEARCH_MCP_RUNS_PER_ACCOUNT",
		),
		callsPerMinute: positive(
			env.RESEARCH_MCP_CALLS_PER_MINUTE,
			60,
			"RESEARCH_MCP_CALLS_PER_MINUTE",
		),
		timeoutMs: positive(
			env.RESEARCH_MCP_TIMEOUT_MS,
			120_000,
			"RESEARCH_MCP_TIMEOUT_MS",
		),
	};
}

export function createResearchMcpRouter(
	deps: ResearchMcpRouterDeps,
): Hono<HonoEnv> {
	const target = deps.upstream ? upstreamUrl(deps.upstream) : undefined;
	const fetchImpl = deps.fetchImpl ?? fetch;
	const timeoutMs = deps.timeoutMs ?? 120_000;
	if (
		deps.lookupPriceMicros !== undefined &&
		(!Number.isSafeInteger(deps.lookupPriceMicros) ||
			deps.lookupPriceMicros <= 0)
	)
		throw new Error("The lookup price must be a positive whole number");
	if (
		deps.runPriceMicros !== undefined &&
		(!Number.isSafeInteger(deps.runPriceMicros) || deps.runPriceMicros <= 0)
	)
		throw new Error("The run price must be a positive whole number");
	const runsPerAccount = deps.runsPerAccount ?? 2;
	const classTtlMs = deps.classTtlMs ?? 300_000;
	const router = new Hono<HonoEnv>();

	// The service's price classes, read on first need and again after classTtlMs. If a fresh read fails, the last good
	// table stays in use; with none at all, tool calls answer 503 rather than guess a price.
	let classes: { at: number; table: Record<string, ToolClass> } | null = null;
	async function toolClasses(): Promise<Record<string, ToolClass> | null> {
		if (classes && Date.now() - classes.at < classTtlMs) return classes.table;
		if (!target || !deps.upstream) return null;
		try {
			const answer = await fetchImpl(target, {
				method: "POST",
				redirect: "error",
				headers: {
					"content-type": "application/json",
					accept: "application/json",
					authorization: `Bearer ${deps.upstream.secret}`,
				},
				body: JSON.stringify({
					jsonrpc: "2.0",
					id: "classes",
					method: "research/tool_classes",
				}),
				signal: AbortSignal.timeout(10_000),
			});
			const table = (await answer.json().catch(() => null))?.result?.classes;
			if (!answer.ok || !table || typeof table !== "object")
				return classes?.table ?? null;
			classes = { at: Date.now(), table };
			return table;
		} catch {
			return classes?.table ?? null;
		}
	}

	// Research runs in flight per account, so one account cannot hold every worker.
	const running = new Map<string, number>();
	const takeRun = (userId: string) => {
		const now = running.get(userId) ?? 0;
		if (now >= runsPerAccount) return false;
		running.set(userId, now + 1);
		return true;
	};
	const endRun = (userId: string) => {
		const now = (running.get(userId) ?? 1) - 1;
		if (now > 0) running.set(userId, now);
		else running.delete(userId);
	};

	/** The account a desk token or an OAuth access token for this resource belongs to. */
	async function accountOf(bearer: string): Promise<string | null> {
		const oauth = deps.oauth;
		if (!oauth || !bearer.startsWith(RESEARCH_OAUTH_ACCESS_PREFIX))
			return deps.tokens.resolve(bearer);
		const grant = await oauth.grants.resolveAccess(bearer);
		return grant?.resource === oauth.resource ? grant.userId : null;
	}

	/** The 401 challenge: with OAuth, where to find the sign-in (RFC 9728) and the scope to ask for. */
	function challenge(presented: boolean): string {
		if (!deps.oauth) return 'Bearer realm="research"';
		const { resourceMetadataUrl, scope } = deps.oauth;
		return `Bearer resource_metadata="${resourceMetadataUrl}", scope="${scope}"${presented ? ', error="invalid_token"' : ""}`;
	}

	router.on(["GET", "DELETE"], "/", () =>
		reply(
			405,
			rpcError(null, -32600, "use POST; this server has no event stream"),
			{ allow: "POST" },
		),
	);

	router.post("/", async (c) => {
		const bearer = /^Bearer\s+(\S+)$/i.exec(
			c.req.header("authorization") ?? "",
		)?.[1];
		const userId = bearer ? await accountOf(bearer) : null;
		if (!userId)
			return reply(401, rpcError(null, -32001, "The key is not valid"), {
				"www-authenticate": challenge(Boolean(bearer)),
			});
		if (!target || !deps.upstream || deps.lookupPriceMicros === undefined)
			return reply(
				503,
				rpcError(null, -32603, "The research tools are not available yet"),
			);

		const text = await c.req.text();
		if (Buffer.byteLength(text) > deps.maxRequestBytes)
			return reply(413, rpcError(null, -32600, "The message is too large"));
		let message: {
			id?: RpcId;
			method?: unknown;
			params?: { name?: unknown; arguments?: { name?: unknown } };
		};
		try {
			message = JSON.parse(text);
		} catch {
			return reply(
				400,
				rpcError(null, -32700, "The message is not valid JSON"),
			);
		}
		if (!message || typeof message !== "object" || Array.isArray(message))
			return reply(
				400,
				rpcError(null, -32600, "Send one JSON-RPC message per request"),
			);
		const id = message.id ?? null;

		if (!(await deps.allowCall(userId)))
			return reply(
				429,
				rpcError(id, -32000, "Too many research calls; try again in a minute"),
				{ "retry-after": "60" },
			);

		const tool =
			message.method === "tools/call" &&
			typeof message.params?.name === "string"
				? message.params.name
				: null;
		// call_tool costs what the tool it runs costs.
		const inner =
			tool === "call_tool" &&
			typeof message.params?.arguments?.name === "string"
				? message.params.arguments.name
				: undefined;
		let toolClass: ToolClass = "free";
		if (tool) {
			const table = await toolClasses();
			if (!table)
				return reply(
					503,
					rpcError(id, -32603, "The research tools are not available yet"),
				);
			// A tool the table does not know is held at the lookup price; the service refuses it, and the hold is given back.
			toolClass = table[inner ?? tool] ?? "lookup";
		}
		if (toolClass === "run" && deps.runPriceMicros === undefined)
			return toolError(id, "Research runs are not available yet");
		const price =
			toolClass === "run"
				? (deps.runPriceMicros as number)
				: toolClass === "lookup"
					? deps.lookupPriceMicros
					: 0;
		if (toolClass === "run" && !takeRun(userId))
			return toolError(
				id,
				`${runsPerAccount} research runs are already going on this account; try again when one finishes`,
			);
		try {
			return await forward(price);
		} finally {
			if (toolClass === "run") endRun(userId);
		}

		async function forward(price: number): Promise<Response> {
			let holdId: string | null = null;
			if (price > 0) {
				const hold = await deps.credits.hold(userId as string, price);
				if (!hold.ok)
					return toolError(
						id,
						`Out of Research Chat credits. Top up at ${deps.topUpUrl}`,
					);
				holdId = hold.holdId;
			}
			const giveBack = async () => {
				if (holdId) await deps.credits.release(userId as string, holdId);
			};

			let upstreamReply: Response;
			try {
				const version = c.req.header("mcp-protocol-version");
				upstreamReply = await fetchImpl(target as URL, {
					method: "POST",
					redirect: "error",
					headers: {
						"content-type": "application/json",
						accept: "application/json",
						authorization: `Bearer ${(deps.upstream as ResearchMcpUpstream).secret}`,
						"x-research-account": userId as string,
						...(version && /^[\d-]{8,20}$/.test(version)
							? { "mcp-protocol-version": version }
							: {}),
					},
					body: text,
					signal: AbortSignal.timeout(timeoutMs),
				});
			} catch {
				await giveBack();
				return reply(
					502,
					rpcError(id, -32603, "The research tools could not be reached"),
				);
			}

			const protocol = upstreamReply.headers.get("mcp-protocol-version");
			const passHeaders: Record<string, string> = protocol
				? { "mcp-protocol-version": protocol }
				: {};
			if (upstreamReply.status === 202) {
				await upstreamReply.body?.cancel();
				await giveBack();
				return reply(202, null, passHeaders);
			}
			const body = await upstreamReply.json().catch(() => null);
			if (!upstreamReply.ok || !body || typeof body !== "object") {
				await giveBack();
				return reply(
					upstreamReply.ok ? 502 : upstreamReply.status,
					body ?? rpcError(id, -32603, "The research tools returned an error"),
					passHeaders,
				);
			}
			const answered =
				!("error" in body) &&
				(body as { result?: { isError?: unknown } }).result?.isError !== true;
			if (holdId && price > 0) {
				if (answered) {
					await deps.credits.settle(userId as string, holdId, price, {
						kind: "research_mcp",
						tool,
						class: toolClass,
						...(inner ? { runs: inner } : {}),
					});
					passHeaders["x-research-charge-micros"] = String(price);
				} else await giveBack();
			}
			if (!answered && tool)
				logger.info(
					{ type: "sentinel.research_mcp.call_failed", tool },
					"A research tool call failed and was not charged",
				);
			return reply(200, body, passHeaders);
		}
	});

	return router;
}
