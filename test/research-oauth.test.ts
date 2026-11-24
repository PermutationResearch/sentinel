import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";
import { Hono } from "hono";
import {
	acceptNegotiationMiddleware,
	requireJsonContentTypeMiddleware,
} from "../src/http-content-negotiation.js";
import { securityHeadersMiddleware } from "../src/middleware/security-headers.js";
import { memoryResearchCreditStore } from "../src/research-credits.js";
import { memoryResearchDeskTokenStore } from "../src/research-desk-tokens.js";
import { memoryResearchOAuthStore } from "../src/research-oauth.js";
import {
	clientIdUrl,
	createResearchOAuthClients,
	returnAddressAllowed,
} from "../src/research-oauth-clients.js";
import { createResearchAccountRouter } from "../src/routes/research-account.js";
import { createResearchMcpRouter } from "../src/routes/research-mcp.js";
import {
	createResearchOAuthRouter,
	RESEARCH_MCP_METADATA_PATH,
} from "../src/routes/research-oauth.js";
import type { HonoEnv } from "../src/types.js";
import type { User } from "../src/user-types.js";

// The authorization server, the gateway and the account routes in one app,
// behind the real security-header and content-type middleware. Client
// metadata documents and the hosted research service are stand-ins at their
// fetch boundaries; the sign-in cookie is a stand-in for the chat's session.

const BASE = "https://sentinel.test";
const RESOURCE = `${BASE}/research/mcp`;
const NATIVE = "https://native.test/oauth/client.json";
const WEB = "https://web.test/oauth/client.json";
const LOOPBACK_BACK = "http://localhost:33418/callback";
const WEB_BACK = "https://web.test/oauth/callback";
const SIGNED_IN = "session=user-1";
const VERIFIER = "verifier-0123456789-0123456789-0123456789-abcdef";
const challengeOf = (verifier: string) =>
	createHash("sha256").update(verifier).digest("base64url");
const LOOKUP = 50_000;

const DOCUMENTS: Record<string, unknown> = {
	// Claude Code's and Codex's shape: loopback return addresses, a public client.
	[NATIVE]: {
		client_id: NATIVE,
		client_name: "Native Assistant",
		redirect_uris: ["http://localhost/callback", "http://127.0.0.1/callback"],
		grant_types: ["authorization_code", "refresh_token"],
		response_types: ["code"],
		token_endpoint_auth_method: "none",
	},
	// ChatGPT's shape: private_key_jwt by default, none also supported.
	[WEB]: {
		client_id: WEB,
		client_name: "Web Assistant",
		redirect_uris: [WEB_BACK],
		token_endpoint_auth_method: "private_key_jwt",
		token_endpoint_auth_methods_supported: ["none", "private_key_jwt"],
		grant_types: ["authorization_code", "refresh_token"],
		response_types: ["code"],
	},
	"https://secret.test/client.json": {
		client_id: "https://secret.test/client.json",
		redirect_uris: ["https://secret.test/callback"],
		token_endpoint_auth_method: "client_secret_basic",
	},
	"https://other.test/client.json": {
		client_id: "https://someone-else.test/client.json",
		redirect_uris: ["https://other.test/callback"],
	},
};

function harness() {
	const clock = { now: Date.UTC(2026, 10, 24, 12) };
	const grants = memoryResearchOAuthStore({ now: () => clock.now });
	const credits = memoryResearchCreditStore();
	const fetched: string[] = [];
	const kept = new Map<string, unknown>();
	const sentToService: Record<string, unknown>[] = [];
	const user: User = { id: "user-1", email: "person@example.test" } as User;
	const sessionUser = async (c: {
		req: { header(name: string): string | undefined };
	}) => ((c.req.header("cookie") ?? "").includes(SIGNED_IN) ? user : undefined);

	const app = new Hono<HonoEnv>();
	app.use("*", securityHeadersMiddleware(true));
	app.use("*", acceptNegotiationMiddleware);
	app.use("*", requireJsonContentTypeMiddleware);
	app.route(
		"/",
		createResearchOAuthRouter({
			baseUrl: BASE,
			grants,
			clients: createResearchOAuthClients({
				allowLoopbackHttp: false,
				fetchDocument: async (url) => {
					fetched.push(url.href);
					if (!(url.href in DOCUMENTS)) throw new Error("not found");
					return DOCUMENTS[url.href];
				},
			}),
			kv: {
				get: async <T>(key: string) => (kept.get(key) as T) ?? null,
				set: async (key, value) => void kept.set(key, value),
				setNx: async (key, value) => {
					if (kept.has(key)) return false;
					kept.set(key, value);
					return true;
				},
				del: async (key) => void kept.delete(key),
			},
			sessionUser: sessionUser as never,
			signInUrl: `${BASE}/chat`,
		}),
	);
	app.route(
		"/research/mcp",
		createResearchMcpRouter({
			credits,
			tokens: memoryResearchDeskTokenStore(),
			oauth: {
				grants,
				resource: RESOURCE,
				resourceMetadataUrl: `${BASE}${RESEARCH_MCP_METADATA_PATH}`,
				scope: "research",
			},
			upstream: {
				url: "https://research-mcp.test/mcp",
				secret: "s".repeat(40),
			},
			lookupPriceMicros: LOOKUP,
			allowCall: async () => true,
			topUpUrl: `${BASE}/research/v1/credits/checkout`,
			maxRequestBytes: 10_000,
			fetchImpl: async (_input, init) => {
				const body = JSON.parse(String(init?.body));
				sentToService.push(body);
				return Response.json(
					body.method === "research/tool_classes"
						? {
								jsonrpc: "2.0",
								id: body.id,
								result: { classes: { get_trading_halts: "lookup" } },
							}
						: {
								jsonrpc: "2.0",
								id: body.id,
								result: { content: [], isError: false },
							},
				);
			},
		}),
	);
	app.use("/research/v1/*", async (c, next) => {
		if ((c.req.header("cookie") ?? "").includes(SIGNED_IN)) c.set("user", user);
		return next();
	});
	app.route(
		"/research/v1",
		createResearchAccountRouter({
			credits,
			tokens: memoryResearchDeskTokenStore(),
			oauth: grants,
			devMode: true,
			baseUrl: BASE,
		}),
	);

	const authorizeUrl = (params: Record<string, string | undefined>) => {
		const q = new URLSearchParams();
		const all: Record<string, string | undefined> = {
			response_type: "code",
			client_id: NATIVE,
			redirect_uri: LOOPBACK_BACK,
			code_challenge: challengeOf(VERIFIER),
			code_challenge_method: "S256",
			state: "state-1",
			resource: RESOURCE,
			scope: "research",
			...params,
		};
		for (const [k, v] of Object.entries(all)) if (v !== undefined) q.set(k, v);
		return `/research/oauth/authorize?${q}`;
	};
	const open = (
		params: Record<string, string | undefined> = {},
		cookie?: string,
	) =>
		app.request(authorizeUrl(params), {
			headers: { accept: "text/html", ...(cookie ? { cookie } : {}) },
		});
	const answer = (request: string, decision: string, cookie?: string) =>
		app.request("/research/oauth/authorize", {
			method: "POST",
			headers: {
				accept: "text/html",
				"content-type": "application/x-www-form-urlencoded",
				...(cookie ? { cookie } : {}),
			},
			body: new URLSearchParams({ request, decision }),
		});
	const requestOf = async (page: Response) => {
		const found = /name="request" value="([^"]+)"/.exec(await page.text());
		assert.ok(found, "the page carries its request");
		return found[1];
	};
	/** Opens the page as another site's link would (no cookie), signs in, allows; the app's callback. */
	const approve = async (params: Record<string, string | undefined> = {}) => {
		const page = await open(params);
		const back = await answer(await requestOf(page), "allow", SIGNED_IN);
		assert.equal(back.status, 303, "allowed");
		return new URL(back.headers.get("location") as string);
	};
	const token = (fields: Record<string, string>) =>
		app.request("/research/oauth/token", {
			method: "POST",
			headers: {
				accept: "application/json",
				"content-type": "application/x-www-form-urlencoded",
			},
			body: new URLSearchParams(fields),
		});
	const exchange = (code: string, fields: Record<string, string> = {}) =>
		token({
			grant_type: "authorization_code",
			code,
			client_id: NATIVE,
			redirect_uri: LOOPBACK_BACK,
			code_verifier: VERIFIER,
			resource: RESOURCE,
			...fields,
		});
	const signIn = async () => {
		const code = (await approve()).searchParams.get("code") as string;
		return (await (await exchange(code)).json()) as {
			access_token: string;
			refresh_token: string;
			expires_in: number;
			scope: string;
		};
	};
	const mcp = (accessToken: string | null, body: unknown) =>
		app.request("/research/mcp", {
			method: "POST",
			headers: {
				"content-type": "application/json",
				accept: "application/json, text/event-stream",
				...(accessToken ? { authorization: `Bearer ${accessToken}` } : {}),
			},
			body: JSON.stringify(body),
		});
	const callTool = (accessToken: string) =>
		mcp(accessToken, {
			jsonrpc: "2.0",
			id: 3,
			method: "tools/call",
			params: { name: "get_trading_halts", arguments: {} },
		});
	return {
		app,
		clock,
		grants,
		credits,
		fetched,
		sentToService,
		open,
		answer,
		requestOf,
		approve,
		token,
		exchange,
		signIn,
		mcp,
		callTool,
	};
}

test("a request without a token is told where to sign in, and the metadata leads to this server's CIMD, S256 sign-in", async () => {
	const h = harness();
	const refused = await h.mcp(null, {
		jsonrpc: "2.0",
		id: 1,
		method: "initialize",
	});
	assert.equal(refused.status, 401);
	const challenge = refused.headers.get("www-authenticate") ?? "";
	const metadataUrl = /resource_metadata="([^"]+)"/.exec(challenge)?.[1];
	assert.equal(
		metadataUrl,
		`${BASE}/.well-known/oauth-protected-resource/research/mcp`,
	);
	assert.match(challenge, /scope="research"/);
	assert.doesNotMatch(
		challenge,
		/error=/,
		"no token was presented, so no error",
	);

	const resource = await (
		await h.app.request(new URL(metadataUrl).pathname)
	).json();
	assert.equal(
		resource.resource,
		RESOURCE,
		"the resource is the address people enter",
	);
	assert.deepEqual(resource.authorization_servers, [BASE]);
	assert.deepEqual(
		await (await h.app.request("/.well-known/oauth-protected-resource")).json(),
		resource,
		"the root document is the same, for clients that look there",
	);
	const server = await (
		await h.app.request("/.well-known/oauth-authorization-server")
	).json();
	assert.equal(server.issuer, BASE);
	assert.deepEqual(server.code_challenge_methods_supported, ["S256"]);
	assert.deepEqual(server.token_endpoint_auth_methods_supported, ["none"]);
	assert.equal(server.client_id_metadata_document_supported, true);
	assert.equal(server.authorization_response_iss_parameter_supported, true);
	assert.equal(server.registration_endpoint, undefined, "no open registration");
});

test("an app a signed-in person allows gets a code with state and iss, and its tokens call a tool, charged to the account", async () => {
	const h = harness();
	await h.credits.purchase("user-1", 1_000_000, "cs_start");
	const back = await h.approve();
	assert.equal(
		`${back.origin}${back.pathname}`,
		LOOPBACK_BACK,
		"back to the port it listens on",
	);
	assert.equal(back.searchParams.get("state"), "state-1");
	assert.equal(back.searchParams.get("iss"), BASE);
	const reply = await h.exchange(back.searchParams.get("code") as string);
	assert.equal(reply.status, 200);
	assert.equal(reply.headers.get("cache-control"), "no-store");
	const tokens = await reply.json();
	assert.equal(tokens.token_type, "Bearer");
	assert.equal(tokens.expires_in, 3600);
	assert.equal(tokens.scope, "research");
	assert.match(tokens.access_token, /^rmo_/);
	assert.match(tokens.refresh_token, /^rmr_/);

	const called = await h.callTool(tokens.access_token);
	assert.equal(called.status, 200);
	assert.equal(called.headers.get("x-research-charge-micros"), String(LOOKUP));
	assert.equal(
		(await h.credits.balance("user-1")).balanceMicros,
		1_000_000 - LOOKUP,
	);
});

test("the page opened from another site asks to Continue, and only a signed-in answer from this site approves", async () => {
	const h = harness();
	const page = await h.open();
	assert.equal(page.status, 200);
	const html = await page.clone().text();
	assert.match(html, /Native Assistant<\/strong>, from <strong>native\.test/);
	assert.match(html, /go back to <strong>localhost:33418/);
	assert.match(html, /href="https:\/\/sentinel\.test\/chat" target="_blank"/);
	assert.doesNotMatch(html, /value="allow"/, "nothing to allow before sign-in");
	assert.match(
		page.headers.get("content-security-policy") ?? "",
		/form-action 'self' http:\/\/localhost:33418;/,
		"the form may lead back to the app, and nowhere else",
	);
	const request = await h.requestOf(page);

	const notYet = await h.answer(request, "allow");
	assert.equal(notYet.status, 200, "no cookie: no approval");
	assert.match(await notYet.text(), /not signed in on this browser yet/);

	const consent = await h.answer(request, "continue", SIGNED_IN);
	const consentHtml = await consent.text();
	assert.match(consentHtml, /Signed in as <strong>person@example\.test/);
	assert.match(consentHtml, /value="allow"/);

	assert.equal((await h.answer(request, "allow", SIGNED_IN)).status, 303);
	const again = await h.answer(request, "allow", SIGNED_IN);
	assert.equal(again.status, 400, "one code per approval");
	assert.equal(again.headers.get("location"), null);
});

test("an approval sent twice at once gives one code", async () => {
	const h = harness();
	const request = await h.requestOf(await h.open());
	const answers = await Promise.all([
		h.answer(request, "allow", SIGNED_IN),
		h.answer(request, "allow", SIGNED_IN),
	]);
	assert.deepEqual(answers.map((a) => a.status).sort(), [303, 400]);
});

test("Deny sends the app access_denied with state and iss", async () => {
	const h = harness();
	const denied = await h.answer(await h.requestOf(await h.open()), "deny");
	assert.equal(denied.status, 303);
	const back = new URL(denied.headers.get("location") as string);
	assert.equal(back.searchParams.get("error"), "access_denied");
	assert.equal(back.searchParams.get("state"), "state-1");
	assert.equal(back.searchParams.get("iss"), BASE);
	assert.equal(back.searchParams.get("code"), null);
});

test("an app that cannot be checked, or a return address its metadata does not list, stops here and is never sent back", async () => {
	const h = harness();
	const cases: [string, Record<string, string>][] = [
		["http client id", { client_id: "http://native.test/oauth/client.json" }],
		["unpublished document", { client_id: "https://missing.test/client.json" }],
		[
			"secret-only client",
			{
				client_id: "https://secret.test/client.json",
				redirect_uri: "https://secret.test/callback",
			},
		],
		[
			"document for another client id",
			{
				client_id: "https://other.test/client.json",
				redirect_uri: "https://other.test/callback",
			},
		],
		[
			"unlisted https address",
			{ redirect_uri: "https://attacker.test/callback" },
		],
		[
			"loopback with another path",
			{ redirect_uri: "http://localhost:33418/elsewhere" },
		],
		[
			"https in place of loopback http",
			{ redirect_uri: "https://localhost:33418/callback" },
		],
		["listed address of another app", { redirect_uri: WEB_BACK }],
	];
	for (const [name, params] of cases) {
		const page = await h.open(params);
		assert.equal(page.status, 400, name);
		assert.equal(page.headers.get("location"), null, name);
		assert.match(
			page.headers.get("content-security-policy") ?? "",
			/form-action 'none'/,
			name,
		);
		assert.doesNotMatch(await page.text(), /name="request"/, name);
	}
});

test("missing PKCE, a short challenge, another response type or another resource go back to the app as errors with iss", async () => {
	const h = harness();
	const cases: [Record<string, string | undefined>, string][] = [
		[{ code_challenge: undefined }, "invalid_request"],
		[{ code_challenge_method: "plain" }, "invalid_request"],
		[{ code_challenge: "too-short" }, "invalid_request"],
		[{ response_type: "token" }, "unsupported_response_type"],
		[{ resource: "https://sentinel.test/research/model" }, "invalid_target"],
	];
	for (const [params, error] of cases) {
		const page = await h.open(params);
		assert.equal(page.status, 303, error);
		const back = new URL(page.headers.get("location") as string);
		assert.equal(`${back.origin}${back.pathname}`, LOOPBACK_BACK);
		assert.equal(back.searchParams.get("error"), error, JSON.stringify(params));
		assert.equal(back.searchParams.get("iss"), BASE);
		assert.equal(back.searchParams.get("state"), "state-1");
	}
	const noResource = await h.approve({ resource: undefined });
	assert.ok(
		noResource.searchParams.get("code"),
		"a client that names no resource gets this one",
	);
});

test("a code buys tokens once, and only with its client, its return address, its verifier and this resource", async () => {
	const h = harness();
	const mismatches: Record<string, string>[] = [
		{ client_id: WEB },
		{ redirect_uri: "http://localhost:9999/callback" },
		{ code_verifier: "another-verifier-0123456789-0123456789-0123" },
	];
	for (const fields of mismatches) {
		const code = (await h.approve()).searchParams.get("code") as string;
		const refused = await h.exchange(code, fields);
		assert.equal(refused.status, 400, JSON.stringify(fields));
		assert.equal((await refused.json()).error, "invalid_grant");
		assert.equal(
			(await h.exchange(code)).status,
			400,
			"a refused attempt uses the code up",
		);
	}
	const code = (await h.approve()).searchParams.get("code") as string;
	const elsewhere = await h.exchange(code, {
		resource: "https://elsewhere.test/mcp",
	});
	assert.equal((await elsewhere.json()).error, "invalid_target");
	const fresh = (await h.approve()).searchParams.get("code") as string;
	assert.equal((await h.exchange(fresh)).status, 200);
	assert.equal(
		(await (await h.exchange(fresh)).json()).error,
		"invalid_grant",
		"used once",
	);
	const raced = (await h.approve()).searchParams.get("code") as string;
	const both = await Promise.all([h.exchange(raced), h.exchange(raced)]);
	assert.deepEqual(
		both.map((r) => r.status).sort(),
		[200, 400],
		"two exchanges at once: one wins",
	);
	const json = await h.app.request("/research/oauth/token", {
		method: "POST",
		headers: { "content-type": "application/json" },
		body: JSON.stringify({ grant_type: "authorization_code", code: fresh }),
	});
	assert.equal(
		(await json.json()).error,
		"invalid_request",
		"the token request is form-encoded",
	);
});

test("ChatGPT-shaped metadata (private_key_jwt by default, none supported) signs in as a public client", async () => {
	const h = harness();
	const back = await h.approve({ client_id: WEB, redirect_uri: WEB_BACK });
	const reply = await h.exchange(back.searchParams.get("code") as string, {
		client_id: WEB,
		redirect_uri: WEB_BACK,
	});
	assert.equal(reply.status, 200);
	assert.match((await reply.json()).access_token, /^rmo_/);
});

test("a refresh replaces both tokens; the replaced refresh token is refused, and presented after the grace it ends the sign-in", async () => {
	const h = harness();
	const first = await h.signIn();
	const refresh = (refreshToken: string, clientId = NATIVE) =>
		h.token({
			grant_type: "refresh_token",
			refresh_token: refreshToken,
			client_id: clientId,
		});

	assert.equal(
		(await (await refresh(first.refresh_token, WEB)).json()).error,
		"invalid_grant",
		"only its own client",
	);
	const second = await (await refresh(first.refresh_token)).json();
	assert.match(second.access_token, /^rmo_/);
	assert.notEqual(second.refresh_token, first.refresh_token);
	assert.equal(
		(await h.callTool(first.access_token)).status,
		401,
		"the old access token stops",
	);
	assert.equal((await h.callTool(second.access_token)).status, 200);

	assert.equal(
		(await (await refresh(first.refresh_token)).json()).error,
		"invalid_grant",
		"within the grace: refused",
	);
	assert.equal(
		(await h.callTool(second.access_token)).status,
		200,
		"within the grace the sign-in stays",
	);
	h.clock.now += 61_000;
	assert.equal(
		(await (await refresh(first.refresh_token)).json()).error,
		"invalid_grant",
	);
	assert.equal(
		(await h.callTool(second.access_token)).status,
		401,
		"a copied refresh token ends the sign-in",
	);
	assert.equal(
		(await (await refresh(second.refresh_token)).json()).error,
		"invalid_grant",
	);
});

test("an access token stops after its hour, and a token for another resource is refused here", async () => {
	const h = harness();
	const tokens = await h.signIn();
	h.clock.now += 3_600_000;
	const expired = await h.callTool(tokens.access_token);
	assert.equal(expired.status, 401);
	assert.match(
		expired.headers.get("www-authenticate") ?? "",
		/error="invalid_token"/,
	);
	const other = await h.grants.create({
		userId: "user-1",
		clientId: NATIVE,
		clientName: "Native Assistant",
		scope: "research",
		resource: "https://elsewhere.test/mcp",
	});
	assert.equal((await h.callTool(other.accessToken)).status, 401);
});

test("a person sees their connections, and disconnecting one stops its tokens at once", async () => {
	const h = harness();
	const tokens = await h.signIn();
	const list = await h.app.request("/research/v1/connections", {
		headers: { cookie: SIGNED_IN },
	});
	const { connections } = await list.json();
	assert.equal(connections.length, 1);
	assert.equal(connections[0].clientName, "Native Assistant");
	assert.equal(connections[0].clientId, NATIVE);
	assert.equal(
		connections[0].accessHash,
		undefined,
		"no token material is listed",
	);
	const gone = await h.app.request(
		`/research/v1/connections/${connections[0].id}`,
		{
			method: "DELETE",
			headers: { cookie: SIGNED_IN },
		},
	);
	assert.equal(gone.status, 200);
	assert.equal((await h.callTool(tokens.access_token)).status, 401);
	const refreshed = await h.token({
		grant_type: "refresh_token",
		refresh_token: tokens.refresh_token,
		client_id: NATIVE,
	});
	assert.equal((await refreshed.json()).error, "invalid_grant");
});

test("client ids are fetched only as canonical https addresses, and documents are kept for their five minutes", async () => {
	assert.ok(clientIdUrl(NATIVE, false));
	for (const bad of [
		"http://native.test/client.json",
		"https://native.test/",
		"https://native.test/a/../client.json",
		"https://user@native.test/client.json",
		"https://native.test/client.json#x",
		"https://native.test:8443/client.json",
		"native.test/client.json",
	])
		assert.equal(clientIdUrl(bad, false), null, bad);
	assert.equal(clientIdUrl("http://127.0.0.1:4000/client.json", false), null);
	assert.ok(
		clientIdUrl("http://127.0.0.1:4000/client.json", true),
		"development may use this machine",
	);
	assert.equal(clientIdUrl("http://10.0.0.5/client.json", true), null);

	let now = 0;
	let fetches = 0;
	const clients = createResearchOAuthClients({
		allowLoopbackHttp: false,
		now: () => now,
		fetchDocument: async () => {
			fetches++;
			return DOCUMENTS[NATIVE];
		},
	});
	const native = await clients.get(NATIVE);
	await clients.get(NATIVE);
	assert.equal(fetches, 1);
	now += 5 * 60_000 + 1;
	await clients.get(NATIVE);
	assert.equal(fetches, 2);
	assert.equal(
		returnAddressAllowed(native, "http://127.0.0.1:51000/callback"),
		true,
	);
	assert.equal(
		returnAddressAllowed(native, "http://127.0.0.1:51000/callback?x=1"),
		false,
	);
	assert.equal(
		returnAddressAllowed(native, "http://[::1]:51000/callback"),
		false,
		"only the hosts it lists",
	);
});
