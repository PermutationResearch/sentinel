/**
 * Who is asking to sign in (hosted Research MCP plan M4): OAuth clients name
 * themselves by the address of a client metadata document (CIMD), which this
 * server fetches and checks. claude.ai, ChatGPT, Claude Code and Codex all
 * publish one, so there is no registration endpoint for anyone to fill.
 *
 * A document is accepted when its `client_id` is the address it was fetched
 * from, it lists the addresses it returns to, and it can sign in as a public
 * client (`none`, protected by PKCE). Documents are fetched through the pinned
 * outbound fetch: public addresses only, no redirects, a size and time cap.
 * Development may name a loopback http document.
 */

import { fetchPinnedUrl } from "./helpers/dns-safety.js";

export type ResearchOAuthClient = {
	clientId: string;
	/** What the client calls itself, cut to 100 characters, else its host. */
	name: string;
	/** The host its document came from: who vouches for the name. */
	host: string;
	redirectUris: string[];
};

const LOOPBACK = new Set(["localhost", "127.0.0.1", "[::1]"]);
const MAX_REDIRECT_URIS = 10;

/**
 * A client id this server will fetch, or null. Only the exact canonical form
 * on the standard https port is accepted, so the sign-in page cannot be used
 * to knock on other ports of public hosts.
 */
export function clientIdUrl(
	raw: string,
	allowLoopbackHttp: boolean,
): URL | null {
	let url: URL;
	try {
		url = new URL(raw);
	} catch {
		return null;
	}
	if (url.href !== raw || url.username || url.password || url.hash) return null;
	if (url.pathname === "/") return null;
	if (url.protocol === "https:") return url.port ? null : url;
	return allowLoopbackHttp &&
		url.protocol === "http:" &&
		LOOPBACK.has(url.hostname)
		? url
		: null;
}

/** An address a client may return to: https, or http on this machine (native apps). */
function returnAddress(raw: unknown): URL | null {
	if (typeof raw !== "string") return null;
	try {
		const url = new URL(raw);
		if (url.hash || url.username || url.password) return null;
		if (url.protocol === "https:") return url;
		return url.protocol === "http:" && LOOPBACK.has(url.hostname) ? url : null;
	} catch {
		return null;
	}
}

/** The client a fetched document describes, or the reason it is refused. */
export function clientFromDocument(
	doc: unknown,
	clientId: string,
): ResearchOAuthClient | { refused: string } {
	if (!doc || typeof doc !== "object" || Array.isArray(doc))
		return { refused: "its metadata is not a JSON object" };
	const d = doc as Record<string, unknown>;
	if (d.client_id !== clientId)
		return { refused: "its metadata names a different client_id" };
	const uris = d.redirect_uris;
	if (
		!Array.isArray(uris) ||
		uris.length === 0 ||
		uris.length > MAX_REDIRECT_URIS ||
		!uris.every((u) => returnAddress(u))
	)
		return {
			refused:
				"its metadata must list 1 to 10 return addresses, each https or on this machine",
		};
	const method = d.token_endpoint_auth_method;
	const methods = d.token_endpoint_auth_methods_supported;
	const publicClient =
		method === undefined ||
		method === "none" ||
		(Array.isArray(methods) && methods.includes("none"));
	if (!publicClient)
		return { refused: "it cannot sign in as a public client (none)" };
	if (
		Array.isArray(d.grant_types) &&
		!d.grant_types.includes("authorization_code")
	)
		return { refused: "it does not use the authorization code flow" };
	if (Array.isArray(d.response_types) && !d.response_types.includes("code"))
		return { refused: "it does not use the authorization code flow" };
	const host = new URL(clientId).host;
	const named =
		typeof d.client_name === "string" ? d.client_name.trim().slice(0, 100) : "";
	return {
		clientId,
		name: named || host,
		host,
		redirectUris: uris as string[],
	};
}

/**
 * Whether `requested` is one of the client's return addresses: exactly, or for
 * an http address on this machine, with any port (RFC 8252 7.3), since a
 * native app listens wherever it can.
 */
export function returnAddressAllowed(
	client: ResearchOAuthClient,
	requested: string,
): boolean {
	const asked = returnAddress(requested);
	if (!asked || asked.href !== requested) return false;
	return client.redirectUris.some((listed) => {
		if (listed === requested) return true;
		const url = new URL(listed);
		return (
			url.protocol === "http:" &&
			asked.protocol === "http:" &&
			url.hostname === asked.hostname &&
			url.pathname === asked.pathname &&
			url.search === asked.search
		);
	});
}

export type ResearchOAuthClients = {
	/** The client behind a client id; throws an Error saying why it is refused. */
	get(clientId: string): Promise<ResearchOAuthClient>;
};

/** Fetched documents are kept `ttlMs` (default 5 minutes, as the clients publish them), at most `max` at once. */
export function createResearchOAuthClients(deps: {
	allowLoopbackHttp: boolean;
	fetchDocument: (url: URL) => Promise<unknown>;
	ttlMs?: number;
	max?: number;
	now?: () => number;
}): ResearchOAuthClients {
	const ttlMs = deps.ttlMs ?? 5 * 60_000;
	const max = deps.max ?? 500;
	const now = deps.now ?? Date.now;
	const kept = new Map<
		string,
		{ client: ResearchOAuthClient; until: number }
	>();
	return {
		async get(clientId) {
			const hit = kept.get(clientId);
			if (hit && hit.until > now()) return hit.client;
			const url = clientIdUrl(clientId, deps.allowLoopbackHttp);
			if (!url)
				throw new Error(
					"its client_id is not an https address of its metadata",
				);
			let doc: unknown;
			try {
				doc = await deps.fetchDocument(url);
			} catch {
				throw new Error("its metadata could not be fetched");
			}
			const client = clientFromDocument(doc, clientId);
			if ("refused" in client) throw new Error(client.refused);
			kept.delete(clientId);
			if (kept.size >= max) kept.delete(kept.keys().next().value as string);
			kept.set(clientId, { client, until: now() + ttlMs });
			return client;
		},
	};
}

/** Fetches a client metadata document: pinned to a public address, no redirects, 16 KB, 5 seconds. */
export async function fetchClientDocument(url: URL): Promise<unknown> {
	const res = await fetchPinnedUrl(url, {
		kind: "probe",
		headers: { accept: "application/json" },
		timeoutMs: 5_000,
		maxBytes: 16_384,
	});
	if (res.status !== 200) throw new Error(`metadata answered ${res.status}`);
	return JSON.parse(await res.text());
}
