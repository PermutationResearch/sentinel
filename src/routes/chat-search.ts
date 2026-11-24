/**
 * Web search for the private chat — POST /chat/search
 *
 * The page sends what to look up; this server asks a search backend and
 * returns a few results (title, link, snippet). The page then hands them to
 * the model, encrypted with the prompt, to write an answer that cites them.
 *
 * Two backends, tried in order:
 * - SearXNG, self-hosted on the same server: free, open source, no per-query
 *   cost. Its upstream engines can rate-limit a single server, so it can come
 *   back empty.
 * - Brave Search API, when a key is set: paid per query, used when SearXNG is
 *   not configured, fails, or finds nothing.
 *
 * The search terms leave the encrypted path: this server and the backend see
 * them. This server keeps none of them and logs none of them.
 */

import { Hono } from "hono";
import type { ChatAllowanceStore } from "../chat-allowance.js";
import type { HonoEnv } from "../types.js";
import { errorResponse } from "../utils/error-response.js";

export type ChatSearchResult = { title: string; url: string; snippet: string };

export type ChatSearchDeps = {
	/** Base URL of a self-hosted SearXNG with JSON output enabled. */
	searxngUrl?: string;
	/** Brave Search API key, used after SearXNG or on its own. */
	braveApiKey?: string;
	braveEndpoint: string;
	allowance: Pick<ChatAllowanceStore, "consume" | "refund">;
	fetch?: typeof fetch;
	maxResults?: number;
	/** How long one backend may take before the search gives up on it. */
	timeoutMs?: number;
};

const MAX_QUERY = 400;
const TIMEOUT_MS = 10_000;

const ENTITIES: Record<string, string> = {
	"&amp;": "&",
	"&lt;": "<",
	"&gt;": ">",
	"&quot;": '"',
	"&#39;": "'",
	"&#x27;": "'",
	"&nbsp;": " ",
};

/** Backends mark matches with tags such as <strong>; the page wants plain text. */
function plainText(html: string): string {
	return html
		.replace(/<[^>]*>/g, "")
		.replace(
			/&(?:amp|lt|gt|quot|#39|#x27|nbsp);/g,
			(entity) => ENTITIES[entity] ?? entity,
		)
		.replace(/\s+/g, " ")
		.trim();
}

function webLink(raw: unknown): string | null {
	if (typeof raw !== "string") return null;
	try {
		const url = new URL(raw);
		return url.protocol === "https:" || url.protocol === "http:"
			? url.toString()
			: null;
	} catch {
		return null;
	}
}

/** Keeps well-formed web links only, in plain text, up to `max`. */
function readResults(
	items: unknown,
	snippetField: "description" | "content",
	max: number,
): ChatSearchResult[] {
	if (!Array.isArray(items)) return [];
	const out: ChatSearchResult[] = [];
	for (const item of items) {
		const entry = item as Record<string, unknown>;
		const url = webLink(entry.url);
		if (!url || typeof entry.title !== "string") continue;
		const snippet = entry[snippetField];
		out.push({
			title: plainText(entry.title).slice(0, 200),
			url,
			snippet:
				typeof snippet === "string" ? plainText(snippet).slice(0, 400) : "",
		});
		if (out.length >= max) break;
	}
	return out;
}

export function createChatSearchRouter(deps: ChatSearchDeps): Hono<HonoEnv> {
	const doFetch = deps.fetch ?? fetch;
	const max = deps.maxResults ?? 5;
	const timeoutMs = deps.timeoutMs ?? TIMEOUT_MS;
	const router = new Hono<HonoEnv>();

	/** SearXNG's JSON API: `results[]` with title, url and content. */
	async function searxng(base: string, query: string) {
		const url = new URL("search", base.endsWith("/") ? base : `${base}/`);
		url.searchParams.set("q", query);
		url.searchParams.set("format", "json");
		url.searchParams.set("safesearch", "1");
		const response = await doFetch(url, {
			headers: { accept: "application/json" },
			signal: AbortSignal.timeout(timeoutMs),
		});
		if (!response.ok) throw new Error(`SearXNG answered ${response.status}`);
		const body = (await response.json()) as { results?: unknown } | null;
		return readResults(body?.results, "content", max);
	}

	/** Brave's web search: `web.results[]` with title, url and description. */
	async function brave(key: string, query: string) {
		const url = new URL(deps.braveEndpoint);
		url.searchParams.set("q", query);
		url.searchParams.set("count", String(max));
		url.searchParams.set("safesearch", "moderate");
		const response = await doFetch(url, {
			headers: { accept: "application/json", "x-subscription-token": key },
			signal: AbortSignal.timeout(timeoutMs),
		});
		if (!response.ok) throw new Error(`Brave answered ${response.status}`);
		const body = (await response.json()) as {
			web?: { results?: unknown };
		} | null;
		return readResults(body?.web?.results, "description", max);
	}

	router.post("/search", async (c) => {
		const user = c.get("user");
		if (!user) return errorResponse(c, 401, "Sign in to chat");
		if (!deps.searxngUrl && !deps.braveApiKey)
			return errorResponse(c, 503, "Web search is not set up on this server");
		const body = await c.req.json().catch(() => null);
		const query = typeof body?.query === "string" ? body.query.trim() : "";
		if (!query || query.length > MAX_QUERY)
			return errorResponse(
				c,
				400,
				`Enter something to search for, up to ${MAX_QUERY} characters`,
			);

		const grant = await deps.allowance.consume(user.id);
		if (!grant.allowed)
			return errorResponse(c, 429, "Today's web searches are used up");

		let results: ChatSearchResult[] | null = null;
		if (deps.searxngUrl) {
			try {
				results = await searxng(deps.searxngUrl, query);
			} catch {
				results = null;
			}
		}
		if ((results === null || results.length === 0) && deps.braveApiKey) {
			try {
				results = await brave(deps.braveApiKey, query);
			} catch {
				// Leaves SearXNG's empty answer, if there was one, as the answer.
			}
		}
		if (results === null) {
			// A search no backend could answer is not counted.
			await deps.allowance.refund(user.id, grant);
			return errorResponse(
				c,
				502,
				"The search service did not answer; try again",
			);
		}
		return c.json({ query, results, remaining: grant.remaining });
	});

	return router;
}
