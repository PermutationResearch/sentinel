/**
 * doc-fetcher.ts — Fetches and parses API documentation from a URL.
 *
 * Supports:
 *   - OpenAPI 3.x JSON/YAML specs (direct or via docs URL)
 *   - llms.txt / llms-full.txt (Mintlify-style machine-readable docs)
 *   - Plain HTML docs pages (extracts endpoints via pattern matching)
 *
 * All network calls are read-only GET/HEAD — no mutation of the target.
 */

export type EndpointInfo = {
	method: string;
	path: string;
	summary?: string;
	bodyFields?: string[];
	authRequired?: boolean;
	tags?: string[];
};

export type ApiDocResult = {
	baseUrl: string;
	title: string;
	description: string;
	authSchemes: string[];
	endpoints: EndpointInfo[];
	rateLimits: string[];
	securityNotes: string[];
	rawText: string;
	sourceUrl: string;
	openApiVersion?: string;
};

// ─── Candidate URL probers ────────────────────────────────────────────────────

const OPENAPI_CANDIDATES = [
	"/openapi.json",
	"/openapi.yaml",
	"/api-docs",
	"/api/openapi.json",
	"/v1/openapi.json",
	"/swagger.json",
	"/docs/openapi.json",
];

const LLMS_CANDIDATES = [
	"/llms.txt",
	"/llms-full.txt",
	"/api-reference/llms.txt",
];

import { fetchPinnedProbeText } from "../helpers/dns-safety.js";

const DOC_FETCH_MAX_BYTES = 512 * 1024;

/**
 * SSRF-safe fetch for probe/doc-fetcher outbound requests.
 * Validates the URL resolves to a public IP before connecting.
 */
async function tryFetch(
	url: string,
	timeoutMs = 8_000,
): Promise<string | null> {
	try {
		const res = await fetchPinnedProbeText(url, {
			headers: {
				"User-Agent": "Sentinel-SecurityProbe/1.0 (passive-assessment)",
			},
			timeoutMs,
			maxBytes: DOC_FETCH_MAX_BYTES,
		});
		if (!res.ok) return null;
		return res.body;
	} catch {
		return null;
	}
}

// ─── OpenAPI parser ───────────────────────────────────────────────────────────

function parseOpenApi(spec: Record<string, unknown>): Partial<ApiDocResult> {
	const info = (spec.info ?? {}) as Record<string, unknown>;
	const paths = (spec.paths ?? {}) as Record<string, Record<string, unknown>>;
	const servers = (spec.servers ?? []) as Array<{ url?: string }>;
	const components = (spec.components ?? {}) as Record<string, unknown>;
	const secSchemes = (components.securitySchemes ?? {}) as Record<
		string,
		{ type?: string; scheme?: string }
	>;

	const baseUrl = servers[0]?.url ?? "";
	const title = String(info.title ?? "Unknown API");
	const description = String(info.description ?? "");
	const openApiVersion = String(spec.openapi ?? spec.swagger ?? "");

	const authSchemes: string[] = Object.values(secSchemes).map((s) =>
		[s.type, s.scheme].filter(Boolean).join(" "),
	);

	const endpoints: EndpointInfo[] = [];
	for (const [path, methods] of Object.entries(paths)) {
		for (const [method, op] of Object.entries(methods)) {
			if (!["get", "post", "put", "patch", "delete"].includes(method)) continue;
			const operation = op as Record<string, unknown>;
			const security = operation.security as unknown[] | undefined;
			const authRequired = security !== undefined ? security.length > 0 : true;

			// Extract body fields from requestBody schema
			const bodyFields: string[] = [];
			const requestBody = operation.requestBody as
				| Record<string, unknown>
				| undefined;
			if (requestBody) {
				const content = requestBody.content as
					| Record<string, unknown>
					| undefined;
				const jsonContent = content?.["application/json"] as
					| Record<string, unknown>
					| undefined;
				const schema = jsonContent?.schema as
					| Record<string, unknown>
					| undefined;
				const props = schema?.properties as Record<string, unknown> | undefined;
				if (props) bodyFields.push(...Object.keys(props));
			}

			endpoints.push({
				method: method.toUpperCase(),
				path,
				summary: String(operation.summary ?? operation.description ?? ""),
				bodyFields,
				authRequired,
				tags: (operation.tags as string[] | undefined) ?? [],
			});
		}
	}

	return {
		baseUrl,
		title,
		description,
		authSchemes,
		endpoints,
		openApiVersion,
	};
}

// ─── llms.txt / plain text parser ────────────────────────────────────────────

function parseTextDocs(text: string, sourceUrl: string): Partial<ApiDocResult> {
	const endpoints: EndpointInfo[] = [];
	const authSchemes: string[] = [];
	const rateLimits: string[] = [];
	const securityNotes: string[] = [];

	// Extract endpoints: lines like "POST /v1/messages" or "`GET /v1/agents`"
	const endpointRe =
		/`?(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(\/[^\s`)]+)`?/gi;
	const seen = new Set<string>();
	for (const match of text.matchAll(endpointRe)) {
		const key = `${match[1].toUpperCase()} ${match[2]}`;
		if (!seen.has(key)) {
			seen.add(key);
			// Grab a snippet of context around this match for summary
			const idx = match.index ?? 0;
			const ctx = text
				.slice(Math.max(0, idx - 10), idx + 120)
				.replace(/\n/g, " ")
				.trim();
			endpoints.push({
				method: match[1].toUpperCase(),
				path: match[2],
				summary: ctx,
			});
		}
	}

	// Extract body fields from multiple patterns:
	//   `content` (string)   `text` –   `prompt` :
	//   `content` or `text`  (compound "or" declarations)
	const fieldRe = /[`'](\w+)[`']\s*(?:\(string\)|\(required\)|\(enum\)| –|:)/g;
	const bodyFields = new Set<string>();
	for (const m of text.matchAll(fieldRe)) bodyFields.add(m[1]);
	// Also catch compound: `content` or `text`
	const orFieldRe = /[`'](\w+)[`']\s+or\s+[`'](\w+)[`']/g;
	for (const m of text.matchAll(orFieldRe)) {
		bodyFields.add(m[1]);
		bodyFields.add(m[2]);
	}

	// Inject body fields into message endpoints
	const messageFields = [...bodyFields].filter((f) =>
		["content", "text", "message", "prompt", "body", "query"].includes(f),
	);
	for (const ep of endpoints) {
		if (ep.path.includes("message") || ep.method === "POST") {
			ep.bodyFields = messageFields;
		}
	}

	// Auth
	if (/bearer/i.test(text)) authSchemes.push("Bearer token");
	if (/api.?key/i.test(text)) authSchemes.push("API Key");
	if (/oauth/i.test(text)) authSchemes.push("OAuth 2.0");
	if (/basic auth/i.test(text)) authSchemes.push("Basic Auth");

	// Rate limits
	const rateRe =
		/(\d+)\s+requests?\s+(?:per|\/)\s+(?:second|minute|hour|day)/gi;
	for (const m of text.matchAll(rateRe)) rateLimits.push(m[0]);
	const coldRe = /\d+\s+(?:distinct\s+)?threads?[^.]+/gi;
	for (const m of text.matchAll(coldRe)) rateLimits.push(m[0].trim());

	// Security-relevant keywords
	if (/no.*captcha|captcha.*not/i.test(text))
		securityNotes.push("No CAPTCHA mentioned on registration");
	if (/immutable|no.*delete.*everyone/i.test(text))
		securityNotes.push("Messages are immutable — no delete-for-all");
	if (/presigned.*url/i.test(text))
		securityNotes.push("Presigned upload URLs in use");
	if (/anonymous|no auth required/i.test(text))
		securityNotes.push("Some endpoints accessible without authentication");
	if (/otp|one.time/i.test(text))
		securityNotes.push("OTP-based authentication");

	// Detect base URL — prefer explicit API base (api.* /v\d+) over docs origin
	const apiBaseMatch =
		text.match(/https?:\/\/api\.[^\s'"]+\/v\d+/) ??
		text.match(/Base URL[^:]*:\s*(https?:\/\/[^\s'"]+)/i) ??
		text.match(/`(https?:\/\/[^\s`'"]+\/v\d+)`/);
	const baseUrl =
		apiBaseMatch?.[1] ?? apiBaseMatch?.[0] ?? new URL(sourceUrl).origin;

	// Title
	const titleMatch =
		text.match(/^#\s+(.+)/m) ?? text.match(/^([A-Z][^\n]{5,60})\n/m);
	const title = titleMatch?.[1]?.trim() ?? "Unknown API";

	return { baseUrl, title, endpoints, authSchemes, rateLimits, securityNotes };
}

// ─── Main entry ───────────────────────────────────────────────────────────────

export async function fetchApiDocs(inputUrl: string): Promise<ApiDocResult> {
	const base = new URL(inputUrl);
	const origin = base.origin;

	// 1. Try the input URL directly (may be an OpenAPI spec or llms.txt)
	const direct = await tryFetch(inputUrl);

	// 2. Try to parse as OpenAPI JSON
	if (direct) {
		try {
			const parsed = JSON.parse(direct) as Record<string, unknown>;
			if (parsed.openapi || parsed.swagger) {
				const result = parseOpenApi(parsed);
				return {
					baseUrl: result.baseUrl ?? origin,
					title: result.title ?? "Unknown API",
					description: result.description ?? "",
					authSchemes: result.authSchemes ?? [],
					endpoints: result.endpoints ?? [],
					rateLimits: [],
					securityNotes: [],
					rawText: direct,
					sourceUrl: inputUrl,
					openApiVersion: result.openApiVersion,
				};
			}
		} catch {
			/* not JSON */
		}
	}

	// 3. Try llms.txt candidates on the origin
	for (const candidate of LLMS_CANDIDATES) {
		const url = `${origin}${candidate}`;
		const text = await tryFetch(url);
		if (text && text.length > 500) {
			const result = parseTextDocs(text, url);
			return {
				baseUrl: result.baseUrl ?? origin,
				title: result.title ?? "Unknown API",
				description: "",
				authSchemes: result.authSchemes ?? [],
				endpoints: result.endpoints ?? [],
				rateLimits: result.rateLimits ?? [],
				securityNotes: result.securityNotes ?? [],
				rawText: text.slice(0, 50_000),
				sourceUrl: url,
			};
		}
	}

	// 4. Try OpenAPI spec candidates on the origin
	for (const candidate of OPENAPI_CANDIDATES) {
		const url = `${origin}${candidate}`;
		const text = await tryFetch(url);
		if (!text) continue;
		try {
			const parsed = JSON.parse(text) as Record<string, unknown>;
			if (parsed.openapi || parsed.swagger) {
				const result = parseOpenApi(parsed);
				return {
					baseUrl: result.baseUrl ?? origin,
					title: result.title ?? "Unknown API",
					description: result.description ?? "",
					authSchemes: result.authSchemes ?? [],
					endpoints: result.endpoints ?? [],
					rateLimits: [],
					securityNotes: [],
					rawText: text,
					sourceUrl: url,
					openApiVersion: result.openApiVersion,
				};
			}
		} catch {
			/* not JSON */
		}
	}

	// 5. Fall back: parse whatever the original URL returned as plain text
	if (direct) {
		const result = parseTextDocs(direct, inputUrl);
		return {
			baseUrl: result.baseUrl ?? origin,
			title: result.title ?? "Unknown API",
			description: "",
			authSchemes: result.authSchemes ?? [],
			endpoints: result.endpoints ?? [],
			rateLimits: result.rateLimits ?? [],
			securityNotes: result.securityNotes ?? [],
			rawText: direct.slice(0, 50_000),
			sourceUrl: inputUrl,
		};
	}

	return {
		baseUrl: origin,
		title: "Unknown API",
		description: "",
		authSchemes: [],
		endpoints: [],
		rateLimits: [],
		securityNotes: [],
		rawText: "",
		sourceUrl: inputUrl,
	};
}
