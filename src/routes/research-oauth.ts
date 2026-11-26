/**
 * Signing assistants in to the hosted Research MCP (hosted Research MCP plan
 * M4). claude.ai, Claude Desktop and ChatGPT take no static key, so this
 * server is an OAuth 2.1 authorization server for one resource,
 * `<base>/research/mcp`, as the MCP authorization spec (2026-07-28) asks:
 *
 *   GET  /.well-known/oauth-protected-resource[/research/mcp]   RFC 9728
 *   GET  /.well-known/oauth-authorization-server                RFC 8414
 *   GET  /research/oauth/authorize    the page a person approves on
 *   POST /research/oauth/authorize    its Continue, Allow and Deny
 *   POST /research/oauth/token        codes and refresh tokens (form-encoded)
 *
 * Clients are named by their metadata document (CIMD, research-oauth-clients),
 * sign in as public clients with PKCE S256, and get `iss` on every answer
 * (RFC 9207), which ChatGPT and Codex check. A grant spends the account's
 * Research Chat credits only through /research/mcp.
 *
 * The person signs in with the chat's own sign-in. Its cookie is
 * SameSite=Strict, so it is absent when another site sends someone here: the
 * page therefore asks for Continue, a form posted from this site, which does
 * carry it. That also means no other site can approve on anyone's behalf.
 */

import { createHash, randomBytes } from "node:crypto";
import { type Context, Hono } from "hono";
import type { ResearchOAuthStore } from "../research-oauth.js";
import type {
	ResearchOAuthClient,
	ResearchOAuthClients,
} from "../research-oauth-clients.js";
import { returnAddressAllowed } from "../research-oauth-clients.js";
import type { HonoEnv } from "../types.js";
import type { User } from "../user-types.js";

/** The one scope: use the research tools and spend Research Chat credits on them. */
export const RESEARCH_MCP_SCOPE = "research";
export const RESEARCH_MCP_PATH = "/research/mcp";
export const RESEARCH_MCP_METADATA_PATH =
	"/.well-known/oauth-protected-resource/research/mcp";

export type ResearchOAuthKv = {
	get<T>(key: string): Promise<T | null>;
	set<T>(key: string, value: T, ttlMs: number): Promise<void>;
	setNx(key: string, value: string, ttlMs: number): Promise<boolean>;
	del(key: string): Promise<void>;
};

export type ResearchOAuthRouterDeps = {
	/** This server's public address: the issuer, and the resource's base. */
	baseUrl: string;
	grants: ResearchOAuthStore;
	clients: ResearchOAuthClients;
	/** Pending approvals and codes. */
	kv: ResearchOAuthKv;
	/** The account signed in on this browser, if it may use Research Chat. */
	sessionUser: (c: Context<HonoEnv>) => Promise<User | undefined>;
	/** Where a person signs in (opened in a new tab). */
	signInUrl: string;
	codeTtlMs?: number;
	requestTtlMs?: number;
};

type Pending = {
	clientId: string;
	clientName: string;
	clientHost: string;
	redirectUri: string;
	state?: string;
	codeChallenge: string;
	resource: string;
	scope: string;
};

type CodeRecord = Omit<Pending, "state" | "clientHost"> & { userId: string };

const PKCE_CHALLENGE = /^[A-Za-z0-9_-]{43}$/;
const PKCE_VERIFIER = /^[A-Za-z0-9._~-]{43,128}$/;
const sha256 = (text: string) => createHash("sha256").update(text).digest();
const hex = (text: string) => sha256(text).toString("hex");

function escapeHtml(value: unknown): string {
	return String(value ?? "").replace(
		/[&<>"']/g,
		(ch) =>
			({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[
				ch
			] as string,
	);
}

export function createResearchOAuthRouter(
	deps: ResearchOAuthRouterDeps,
): Hono<HonoEnv> {
	const issuer = deps.baseUrl.replace(/\/+$/, "");
	const resource = `${issuer}${RESEARCH_MCP_PATH}`;
	const codeTtlMs = deps.codeTtlMs ?? 5 * 60_000;
	const requestTtlMs = deps.requestTtlMs ?? 10 * 60_000;
	const requestKey = (id: string) =>
		`sentinel:research-oauth:request:${hex(id)}`;
	const codeKey = (code: string) => `sentinel:research-oauth:code:${hex(code)}`;
	const router = new Hono<HonoEnv>();

	const protectedResource = {
		resource,
		authorization_servers: [issuer],
		scopes_supported: [RESEARCH_MCP_SCOPE],
		bearer_methods_supported: ["header"],
		resource_name: "Research Chat tools",
	};
	const authorizationServer = {
		issuer,
		authorization_endpoint: `${issuer}/research/oauth/authorize`,
		token_endpoint: `${issuer}/research/oauth/token`,
		response_types_supported: ["code"],
		response_modes_supported: ["query"],
		grant_types_supported: ["authorization_code", "refresh_token"],
		code_challenge_methods_supported: ["S256"],
		token_endpoint_auth_methods_supported: ["none"],
		client_id_metadata_document_supported: true,
		authorization_response_iss_parameter_supported: true,
		scopes_supported: [RESEARCH_MCP_SCOPE, "offline_access"],
	};
	router.get(RESEARCH_MCP_METADATA_PATH, (c) => c.json(protectedResource));
	router.get("/.well-known/oauth-protected-resource", (c) =>
		c.json(protectedResource),
	);
	router.get("/.well-known/oauth-authorization-server", (c) =>
		c.json(authorizationServer),
	);

	/** Back to the client with an error, `state` and `iss`. */
	function sendBack(
		c: Context<HonoEnv>,
		redirectUri: string,
		state: string | undefined,
		params: Record<string, string>,
	): Response {
		const url = new URL(redirectUri);
		for (const [key, value] of Object.entries(params))
			url.searchParams.set(key, value);
		if (state !== undefined) url.searchParams.set("state", state);
		url.searchParams.set("iss", issuer);
		c.header("cache-control", "no-store");
		return c.redirect(url.toString(), 303);
	}

	/** A page with no way onward: the request cannot go back to the client safely. */
	function stopPage(c: Context<HonoEnv>, message: string): Response {
		c.header(
			"content-security-policy",
			"default-src 'none'; style-src 'unsafe-inline'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'",
		);
		c.header("cache-control", "no-store");
		return c.html(
			shell(
				"This sign-in cannot continue",
				`<p>${escapeHtml(message)}</p><p>Start again from your app.</p>`,
			),
			400,
		);
	}

	function approvalPage(
		c: Context<HonoEnv>,
		id: string,
		pending: Pending,
		user: User | undefined,
		notice?: string,
	): Response {
		const back = new URL(pending.redirectUri);
		// Chrome applies form-action to the redirect after a form, so the client's origin is named.
		c.header(
			"content-security-policy",
			`default-src 'none'; style-src 'unsafe-inline'; form-action 'self' ${back.origin}; frame-ancestors 'none'; base-uri 'none'`,
		);
		c.header("cache-control", "no-store");
		const who = `<strong>${escapeHtml(pending.clientName)}</strong>`;
		const intro = `<p>${who}, from <strong>${escapeHtml(pending.clientHost)}</strong>, asks to use the Research Chat research tools on your account. Each lookup and research run it makes is charged to your Research Chat credits.</p><p>After you answer, you go back to <strong>${escapeHtml(back.host)}</strong>.</p>`;
		const hidden = `<input type="hidden" name="request" value="${escapeHtml(id)}">`;
		const body = user
			? `${intro}<p>Signed in as <strong>${escapeHtml(user.email ?? user.id)}</strong>.</p><form method="post">${hidden}<button name="decision" value="allow">Allow</button> <button name="decision" value="deny" class="quiet">Deny</button></form>`
			: `${intro}${notice ? `<p class="notice">${escapeHtml(notice)}</p>` : ""}<p>Sign in to Research Chat first: <a href="${escapeHtml(deps.signInUrl)}" target="_blank" rel="noopener">open sign-in</a> (a new tab), then come back and press Continue.</p><form method="post">${hidden}<button name="decision" value="continue">Continue</button> <button name="decision" value="deny" class="quiet">Cancel</button></form>`;
		return c.html(
			shell(`Connect ${pending.clientName} to Research Chat`, body),
		);
	}

	router.get("/research/oauth/authorize", async (c) => {
		const q = c.req.query();
		let client: ResearchOAuthClient;
		try {
			client = await deps.clients.get(q.client_id ?? "");
		} catch (error) {
			return stopPage(
				c,
				`The app asking to sign in could not be checked: ${(error as Error).message}.`,
			);
		}
		const redirectUri = q.redirect_uri ?? "";
		if (!returnAddressAllowed(client, redirectUri))
			return stopPage(
				c,
				"The app asked to return to an address its metadata does not list.",
			);
		const state = q.state;
		if (q.response_type !== "code")
			return sendBack(c, redirectUri, state, {
				error: "unsupported_response_type",
			});
		if (
			q.code_challenge_method !== "S256" ||
			!PKCE_CHALLENGE.test(q.code_challenge ?? "")
		)
			return sendBack(c, redirectUri, state, {
				error: "invalid_request",
				error_description: "PKCE with S256 is required",
			});
		if (q.resource !== undefined && q.resource.replace(/\/$/, "") !== resource)
			return sendBack(c, redirectUri, state, {
				error: "invalid_target",
				error_description: `This server signs in only for ${resource}`,
			});
		const pending: Pending = {
			clientId: client.clientId,
			clientName: client.name,
			clientHost: client.host,
			redirectUri,
			...(state !== undefined ? { state } : {}),
			codeChallenge: q.code_challenge as string,
			resource,
			scope: RESEARCH_MCP_SCOPE,
		};
		const id = randomBytes(24).toString("base64url");
		await deps.kv.set(requestKey(id), pending, requestTtlMs);
		return approvalPage(c, id, pending, await deps.sessionUser(c));
	});

	router.post("/research/oauth/authorize", async (c) => {
		const form = await c.req
			.parseBody()
			.catch(() => ({}) as Record<string, unknown>);
		const id = typeof form.request === "string" ? form.request : "";
		const pending = id ? await deps.kv.get<Pending>(requestKey(id)) : null;
		if (!pending)
			return stopPage(
				c,
				"This sign-in request has expired or was already answered.",
			);
		const decision = form.decision;
		if (decision === "deny") {
			await deps.kv.del(requestKey(id));
			return sendBack(c, pending.redirectUri, pending.state, {
				error: "access_denied",
			});
		}
		const user = await deps.sessionUser(c);
		if (!user)
			return approvalPage(
				c,
				id,
				pending,
				undefined,
				decision === "continue" || decision === "allow"
					? "You are not signed in on this browser yet."
					: undefined,
			);
		if (decision !== "allow") return approvalPage(c, id, pending, user);
		// One code per approval, even if the form is sent twice.
		if (!(await deps.kv.setNx(`${requestKey(id)}:answered`, "1", requestTtlMs)))
			return stopPage(c, "This sign-in request was already answered.");
		await deps.kv.del(requestKey(id));
		const code = randomBytes(32).toString("base64url");
		const record: CodeRecord = {
			clientId: pending.clientId,
			clientName: pending.clientName,
			redirectUri: pending.redirectUri,
			codeChallenge: pending.codeChallenge,
			resource: pending.resource,
			scope: pending.scope,
			userId: user.id,
		};
		await deps.kv.set(codeKey(code), record, codeTtlMs);
		return sendBack(c, pending.redirectUri, pending.state, { code });
	});

	router.post("/research/oauth/token", async (c) => {
		const fail = (error: string, description?: string, status = 400) =>
			c.json(
				{ error, ...(description ? { error_description: description } : {}) },
				status as 400,
				{ "cache-control": "no-store", pragma: "no-cache" },
			);
		if (
			!(c.req.header("content-type") ?? "")
				.toLowerCase()
				.includes("application/x-www-form-urlencoded")
		)
			return fail("invalid_request", "Send the request form-encoded");
		const form = (await c.req.parseBody().catch(() => ({}))) as Record<
			string,
			unknown
		>;
		const field = (name: string) =>
			typeof form[name] === "string" ? (form[name] as string) : undefined;
		const clientId = field("client_id");
		if (!clientId) return fail("invalid_request", "client_id is required");
		const asked = field("resource");
		if (asked !== undefined && asked.replace(/\/$/, "") !== resource)
			return fail(
				"invalid_target",
				`This server signs in only for ${resource}`,
			);
		const issued = (tokens: {
			accessToken: string;
			refreshToken: string;
			expiresIn: number;
			scope: string;
		}) =>
			c.json(
				{
					access_token: tokens.accessToken,
					token_type: "Bearer",
					expires_in: tokens.expiresIn,
					refresh_token: tokens.refreshToken,
					scope: tokens.scope,
				},
				200,
				{ "cache-control": "no-store", pragma: "no-cache" },
			);

		const grantType = field("grant_type");
		if (grantType === "authorization_code") {
			const code = field("code") ?? "";
			const key = codeKey(code);
			const record = code ? await deps.kv.get<CodeRecord>(key) : null;
			// A code works once: the first attempt uses it up, whether or not it succeeds.
			if (!record || !(await deps.kv.setNx(`${key}:used`, "1", codeTtlMs)))
				return fail("invalid_grant", "The code is invalid, used or expired");
			await deps.kv.del(key);
			const verifier = field("code_verifier") ?? "";
			if (
				record.clientId !== clientId ||
				record.redirectUri !== field("redirect_uri") ||
				!PKCE_VERIFIER.test(verifier) ||
				sha256(verifier).toString("base64url") !== record.codeChallenge
			)
				return fail("invalid_grant", "The code does not match this request");
			return issued(
				await deps.grants.create({
					userId: record.userId,
					clientId: record.clientId,
					clientName: record.clientName,
					scope: record.scope,
					resource: record.resource,
				}),
			);
		}
		if (grantType === "refresh_token") {
			const tokens = await deps.grants.refresh(
				field("refresh_token") ?? "",
				clientId,
			);
			return tokens
				? issued(tokens)
				: fail("invalid_grant", "The refresh token is invalid or expired");
		}
		return fail("unsupported_grant_type");
	});

	return router;
}

function shell(title: string, body: string): string {
	return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>${escapeHtml(title)}</title><style>
body{margin:0;font:16px/1.5 system-ui,-apple-system,sans-serif;background:#f6f6f4;color:#151515}
main{max-width:480px;margin:12vh auto;padding:28px;background:#fff;border:1px solid #e2e2de;border-radius:12px}
h1{font-size:20px;margin:0 0 12px}
button{font:inherit;padding:9px 18px;border-radius:8px;border:1px solid #151515;background:#151515;color:#fff;cursor:pointer}
button.quiet{background:#fff;color:#151515;border-color:#c9c9c4}
.notice{padding:8px 12px;border-radius:8px;background:#fff4e5;border:1px solid #f0d2a8}
a{color:#1a4fd6}
@media (prefers-color-scheme:dark){body{background:#111;color:#eee}main{background:#1a1a1a;border-color:#333}button{background:#eee;color:#111;border-color:#eee}button.quiet{background:#1a1a1a;color:#eee;border-color:#444}.notice{background:#3a2a12;border-color:#6b4d1f}a{color:#8fb0ff}}
</style></head><body><main><h1>${escapeHtml(title)}</h1>${body}</main></body></html>`;
}
