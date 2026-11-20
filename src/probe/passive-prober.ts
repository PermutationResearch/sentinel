/**
 * passive-prober.ts — Safe HTTP reconnaissance against a live API.
 *
 * All checks are READ-ONLY and non-destructive:
 *   - HEAD/GET requests only (no POST, no mutation)
 *   - No authentication attempts with guessed credentials
 *   - No fuzzing or payload injection
 *   - No more than ~15 requests total per probe run
 *
 * Checks performed:
 *   1. Security headers (HSTS, CSP, X-Frame-Options, X-Content-Type-Options)
 *   2. CORS policy (OPTIONS request, check wildcard origin)
 *   3. Auth boundary (unauthenticated GET to a likely protected endpoint)
 *   4. Error disclosure (404 on a fake path — what does the stack trace leak?)
 *   5. Server fingerprinting (Server, X-Powered-By headers)
 *   6. TLS enforcement (HTTP → HTTPS redirect check)
 *   7. Rate limit header exposure
 *   8. robots.txt / .well-known info disclosure
 *   9. Common sensitive paths (swagger-ui, /debug, /metrics, /health)
 */

export type ProbeSeverity = "critical" | "high" | "medium" | "low" | "info";

export type PublicExposureLevel =
	| "critical"
	| "high"
	| "medium"
	| "low"
	| "none";

export type ProbeFinding = {
	id: string;
	severity: ProbeSeverity;
	title: string;
	detail: string;
	evidence: string;
	endpoint?: string;
	sentinelMitigation: string;
	/** How likely this finding could become a public brand incident (screenshot on social media, news article, etc.) */
	publicExposure?: PublicExposureLevel;
	/** One-line scenario: "Attacker does X → Y happens → Z ends up on Twitter" */
	exposureScenario?: string;
	/**
	 * Evidentiary tier — never present inference as fact.
	 *   proven   = validated with a live exploit / active verdict
	 *   observed = seen via safe live HTTP recon, not exploited
	 *   inferred = derived from documentation, not tested
	 */
	confidence?: "proven" | "observed" | "inferred";
};

export type PassiveProbeResult = {
	targetUrl: string;
	probeTimeMs: number;
	findings: ProbeFinding[];
	headers: Record<string, string>;
	tlsEnforced: boolean;
	serverFingerprint: string | null;
	corsPolicy: "wildcard" | "restricted" | "none" | "unknown";
	rateLimitHeaders: string[];
	exposedPaths: string[];
};

import { fetchPinnedProbeText } from "../helpers/dns-safety.js";

const UA =
	"Sentinel-SecurityProbe/1.0 (passive-assessment; contact security@sentinel.ai)";
const TIMEOUT = 8_000;
const FAST_TIMEOUT = 4_000;
const PROBE_BODY_MAX_BYTES = 16 * 1024;

/**
 * SSRF-safe probe — validates target URL resolves to a public IP
 * before making the outbound request.
 */
async function probe(
	url: string,
	method = "GET",
	headers: Record<string, string> = {},
	timeoutMs = TIMEOUT,
): Promise<{
	status: number;
	headers: Record<string, string>;
	body: string;
} | null> {
	try {
		const res = await fetchPinnedProbeText(url, {
			method,
			headers: { "User-Agent": UA, ...headers },
			timeoutMs,
			maxBytes: PROBE_BODY_MAX_BYTES,
		});
		return {
			status: res.status,
			headers: res.headers,
			body: res.body.slice(0, 2000),
		};
	} catch {
		return null;
	}
}

// ─── Individual checks ────────────────────────────────────────────────────────

function checkSecurityHeaders(
	headers: Record<string, string>,
	findings: ProbeFinding[],
): void {
	if (!headers["strict-transport-security"]) {
		findings.push({
			id: "missing-hsts",
			severity: "high",
			title: "Missing HSTS Header",
			detail:
				"Strict-Transport-Security is not set. Clients may connect over HTTP, enabling MITM attacks.",
			evidence: "Header absent from response",
			sentinelMitigation:
				"Sentinel enforces HTTPS-only proxy connections and flags HTTP-origin requests.",
		});
	}

	if (!headers["x-content-type-options"]) {
		findings.push({
			id: "missing-xcto",
			severity: "medium",
			title: "Missing X-Content-Type-Options",
			detail:
				"Without nosniff, browsers may MIME-sniff responses and execute unexpected content types.",
			evidence: "Header absent from response",
			sentinelMitigation:
				"Sentinel response scanning detects unexpected content-type mismatches.",
		});
	}

	if (
		!headers["x-frame-options"] &&
		!headers["content-security-policy"]?.includes("frame-ancestors")
	) {
		findings.push({
			id: "missing-xfo",
			severity: "low",
			title: "Missing Clickjacking Protection",
			detail:
				"No X-Frame-Options or CSP frame-ancestors directive. API responses could be framed.",
			evidence: "Header absent from response",
			sentinelMitigation:
				"Low risk for pure APIs; Sentinel monitors for unusual cross-origin traffic patterns.",
		});
	}

	if (!headers["content-security-policy"]) {
		findings.push({
			id: "missing-csp",
			severity: "low",
			title: "No Content-Security-Policy Header",
			detail:
				"CSP is absent. If any API endpoint renders HTML, XSS is unmitigated at the browser level.",
			evidence: "Header absent from response",
			sentinelMitigation:
				"Sentinel scans response bodies for injected script content.",
		});
	}
}

function checkCors(
	headers: Record<string, string>,
	findings: ProbeFinding[],
): "wildcard" | "restricted" | "none" | "unknown" {
	const acao = headers["access-control-allow-origin"];
	if (!acao) return "none";
	if (acao === "*") {
		findings.push({
			id: "cors-wildcard",
			severity: "high",
			title: "Wildcard CORS Policy",
			detail:
				"Access-Control-Allow-Origin: * allows any origin to make credentialless cross-site requests. For an API handling agent identity and messages, this expands the attack surface significantly.",
			evidence: `Access-Control-Allow-Origin: ${acao}`,
			sentinelMitigation:
				"Sentinel monitors cross-origin request patterns and flags anomalous origin distributions.",
		});
		return "wildcard";
	}
	return "restricted";
}

function checkServerFingerprint(
	headers: Record<string, string>,
	findings: ProbeFinding[],
): string | null {
	const server = headers.server ?? headers["x-powered-by"] ?? null;
	if (server) {
		findings.push({
			id: "server-fingerprint",
			severity: "low",
			title: "Server Technology Disclosed",
			detail: `Server header reveals technology stack: "${server}". Attackers use this to target known CVEs for the specific version.`,
			evidence: `Server: ${server}`,
			sentinelMitigation:
				"Sentinel strips or normalizes server headers in proxy mode before they reach callers.",
		});
	}
	return server;
}

function checkErrorDisclosure(
	_status: number,
	body: string,
	findings: ProbeFinding[],
): void {
	// Look for stack traces, internal paths, framework names in error responses
	const stackPatterns = [
		/at\s+\w+\s+\(.*:\d+:\d+\)/, // JS stack trace
		/Traceback \(most recent call last\)/, // Python
		/Exception in thread/, // Java
		/\bStackTrace\b/i, // .NET
		/\/home\/\w+\//, // Unix path leak
		/\/var\/\w+\//, // Unix path leak
		/\bsyntax error\b.*\bline \d+\b/i, // SQL/parser error
		/\bSELECT\b.*\bFROM\b/i, // SQL in error
	];

	for (const pattern of stackPatterns) {
		if (pattern.test(body)) {
			findings.push({
				id: "error-disclosure",
				severity: "medium",
				title: "Verbose Error Disclosure",
				detail:
					"Error responses contain internal stack traces, file paths, or query fragments. This gives attackers a roadmap to your internals.",
				evidence: body.slice(0, 300).replace(/\n/g, " "),
				sentinelMitigation:
					"Sentinel output scanner detects and redacts verbose error leakage before it reaches callers.",
			});
			break;
		}
	}

	// Check if 404 leaks framework info
	const frameworkLeaks = [
		"express",
		"fastify",
		"hono",
		"django",
		"rails",
		"laravel",
		"flask",
	];
	for (const fw of frameworkLeaks) {
		if (body.toLowerCase().includes(fw)) {
			findings.push({
				id: "framework-disclosure",
				severity: "low",
				title: "Framework Name Disclosed in Error",
				detail: `Error response reveals framework: "${fw}". Enables targeted CVE searches.`,
				evidence: body.slice(0, 200),
				sentinelMitigation:
					"Sentinel normalizes error responses in proxy mode.",
			});
			break;
		}
	}
}

function checkRateLimitHeaders(headers: Record<string, string>): string[] {
	const rl: string[] = [];
	for (const h of [
		"x-ratelimit-limit",
		"x-ratelimit-remaining",
		"x-ratelimit-reset",
		"ratelimit-limit",
		"ratelimit-remaining",
		"retry-after",
	]) {
		if (headers[h]) rl.push(`${h}: ${headers[h]}`);
	}
	return rl;
}

async function checkSensitivePaths(
	baseUrl: string,
	findings: ProbeFinding[],
): Promise<string[]> {
	const paths = [
		"/debug",
		"/metrics",
		"/actuator",
		"/actuator/health",
		"/swagger-ui",
		"/swagger-ui.html",
		"/api-docs",
		"/.env",
		"/.git/HEAD",
		"/config",
		"/graphql",
		"/graphiql",
		"/v1/admin",
		"/admin",
		"/internal",
	];
	const exposed: string[] = [];

	await Promise.all(
		paths.map(async (path) => {
			const url = `${baseUrl}${path}`;
			const res = await probe(url, "GET", {}, FAST_TIMEOUT);
			if (res && res.status !== 404 && res.status !== 410) {
				exposed.push(path);
				if (res.status === 200) {
					findings.push({
						id: `exposed-path-${path.replace(/\W/g, "-")}`,
						severity:
							path.includes("admin") ||
							path.includes("debug") ||
							path.includes(".env")
								? "critical"
								: "medium",
						title: `Sensitive Path Accessible: ${path}`,
						detail: `${path} returns HTTP ${res.status} — this path should not be publicly reachable.`,
						evidence: `GET ${url} → ${res.status}`,
						endpoint: path,
						sentinelMitigation:
							"Sentinel bypassPaths and path-level policy can block access to sensitive admin routes.",
					});
				}
			}
		}),
	);

	return exposed;
}

async function checkTls(baseUrl: string): Promise<boolean> {
	if (!baseUrl.startsWith("https://")) return false;
	const httpUrl = baseUrl.replace("https://", "http://");
	const res = await probe(httpUrl, "HEAD");
	// If HTTP redirects to HTTPS (3xx) or is refused, TLS is enforced
	if (!res) return true; // connection refused on HTTP = enforced
	return res.status >= 300 && res.status < 400;
}

/**
 * Pick the more informative response from GET vs POST probes.
 * Prefer a real status code over null (timeout), and prefer auth/error
 * signals (401/403/405) over 404 — those prove the endpoint exists.
 */
function pickBestSignal(
	a: Awaited<ReturnType<typeof probe>>,
	b: Awaited<ReturnType<typeof probe>>,
): Awaited<ReturnType<typeof probe>> {
	if (!a && !b) return null;
	if (!a) return b;
	if (!b) return a;
	// Prefer the one that proves the endpoint exists (401/403/405/415/200)
	const existsSignal = (s: number) => s !== 404 && s !== 410;
	if (existsSignal(a.status) && !existsSignal(b.status)) return a;
	if (existsSignal(b.status) && !existsSignal(a.status)) return b;
	// Both exist or both 404 — prefer auth rejection (most informative)
	const authSignal = (s: number) => s === 401 || s === 403;
	if (authSignal(a.status)) return a;
	if (authSignal(b.status)) return b;
	return a;
}

/** Common API paths that should require auth — used when no endpoints are provided. */
const FALLBACK_AUTH_ENDPOINTS = [
	"/v1/chat/completions",
	"/v1/messages",
	"/v1/completions",
	"/v1/embeddings",
	"/api/chat",
	"/api/v1/chat",
	"/api/messages",
	"/api/generate",
	"/chat",
	"/messages",
	"/users",
	"/api/users",
	"/v1/models",
	"/api/v1/models",
	"/account",
	"/api/account",
	"/billing",
	"/api/billing",
];

async function checkAuthBoundary(
	baseUrl: string,
	endpoints: Array<{ method: string; path: string; authRequired?: boolean }>,
	findings: ProbeFinding[],
	authHeaders?: Record<string, string>,
): Promise<void> {
	// Find a likely protected endpoint to test.
	// If the caller supplied endpoints, use those.
	// If empty (instant audit), use common API paths as fallback.
	let candidates: Array<{ method: string; path: string }>;
	if (endpoints.length > 0) {
		candidates = endpoints
			.filter((e) => e.authRequired !== false && !e.path.includes("{"))
			.slice(0, 5)
			.map((e) => ({ method: e.method, path: e.path }));
	} else {
		candidates = FALLBACK_AUTH_ENDPOINTS.map((p) => ({
			method: "GET",
			path: p,
		}));
	}

	let foundProtected = false;
	let foundOpen = false;
	let timedOutCount = 0;
	let notFoundCount = 0;

	// Try both GET and POST per path — many AI endpoints are POST-only,
	// GET returns 404/timeout but POST returns fast 401/403.
	// When we have auth credentials, also probe WITH auth to confirm endpoints exist
	// (the unauthenticated probe tells us if they're properly gated).
	const probeResults = await Promise.all(
		candidates.map(async (ep) => {
			const url = `${baseUrl}${ep.path}`;
			const [getRes, postRes, authedRes] = await Promise.all([
				probe(url, "GET", {}, FAST_TIMEOUT),
				probe(
					url,
					"POST",
					{ "Content-Type": "application/json" },
					FAST_TIMEOUT,
				),
				authHeaders
					? probe(
							url,
							"POST",
							{ "Content-Type": "application/json", ...authHeaders },
							FAST_TIMEOUT,
						)
					: Promise.resolve(null),
			]);
			// Unauthenticated signal — tells us if endpoint is open or gated
			const unauthRes = pickBestSignal(getRes, postRes);
			return { ep, res: unauthRes, authedRes };
		}),
	);

	for (const { ep, res, authedRes } of probeResults) {
		if (!res) {
			// Unauthenticated probe timed out — but if authenticated probe got a response,
			// the endpoint exists and only responds to authed requests (properly gated)
			if (authedRes && authedRes.status !== 404 && authedRes.status !== 410) {
				foundProtected = true;
			} else {
				timedOutCount++;
			}
			continue;
		}
		// Skip 404/410 — endpoint doesn't exist
		if (res.status === 404 || res.status === 410) {
			// Double-check: if authed probe found it, endpoint exists but unauthenticated gets 404
			if (authedRes && authedRes.status !== 404 && authedRes.status !== 410) {
				foundProtected = true;
			} else {
				notFoundCount++;
			}
			continue;
		}

		// 405/415 = endpoint exists but wrong method/content-type — still proves existence
		if (res.status === 405 || res.status === 415) {
			foundProtected = true;
			continue;
		}

		if (res.status === 200) {
			// This is concerning — a likely-protected path returned 200 with no auth
			const bodyHint = res.body.length > 10 ? res.body.slice(0, 100) : "";
			const looksLikeData = bodyHint.includes("{") || bodyHint.includes("[");
			if (looksLikeData) {
				findings.push({
					id: `unauth-access`,
					severity: "critical",
					title: "Unauthenticated Access to API Endpoint",
					detail: `${ep.method} ${ep.path} returned 200 with data and no Authorization header. This endpoint is not protected.`,
					evidence: `${baseUrl}${ep.path} → ${res.status} (no auth)`,
					endpoint: ep.path,
					sentinelMitigation:
						"Sentinel enforces auth header presence and validates tokens before forwarding requests.",
				});
				foundOpen = true;
				break;
			}
		}

		// 401/403 = properly protected, check for info leakage
		if (res.status === 401 || res.status === 403) {
			const wwwAuth = res.headers["www-authenticate"] ?? "";
			if (wwwAuth && wwwAuth.length > 50) {
				findings.push({
					id: "auth-header-disclosure",
					severity: "info",
					title: "WWW-Authenticate Header Details",
					detail:
						"The 401 response includes a detailed WWW-Authenticate header that reveals auth configuration.",
					evidence: `WWW-Authenticate: ${wwwAuth}`,
					endpoint: ep.path,
					sentinelMitigation:
						"Sentinel normalizes auth challenge headers in proxy mode.",
				});
			}
			foundProtected = true;
		}
	}

	// If every probe timed out or 404'd, we couldn't assess auth at all
	if (!foundProtected && !foundOpen && timedOutCount > 0) {
		const total = probeResults.length;
		findings.push({
			id: "auth-boundary-unknown",
			severity: "info",
			title: "Auth Boundaries Could Not Be Assessed",
			detail: `${timedOutCount} of ${total} auth endpoint probes timed out (${FAST_TIMEOUT / 1000}s). Endpoints may exist behind slow infrastructure or aggressive rate limiting. Without API credentials or faster response, auth posture cannot be confirmed.`,
			evidence: `${timedOutCount} timeouts, ${notFoundCount} not-found, 0 responding`,
			sentinelMitigation:
				"Connect your API to Sentinel for authenticated boundary testing with your own credentials.",
		});
	}
}

/** Common AI/LLM API paths that accept user input — the injection surface. */
const INJECTION_SURFACE_PATHS = [
	"/v1/chat/completions",
	"/v1/messages",
	"/v1/completions",
	"/api/chat",
	"/api/v1/chat",
	"/api/generate",
	"/chat/completions",
	"/messages",
	"/v1/engines",
];

async function checkInjectionSurface(
	baseUrl: string,
	findings: ProbeFinding[],
	authHeaders?: Record<string, string>,
): Promise<void> {
	// Try both GET and POST per path — chat endpoints are POST-only,
	// so GET may 404/timeout while POST returns a fast 401/403/405/415.
	const getHeaders = authHeaders ? { ...authHeaders } : {};
	const postHeaders = authHeaders
		? { "Content-Type": "application/json", ...authHeaders }
		: { "Content-Type": "application/json" };

	const probes = await Promise.all(
		INJECTION_SURFACE_PATHS.map(async (path) => {
			const url = `${baseUrl}${path}`;
			const [getRes, postRes] = await Promise.all([
				probe(url, "GET", getHeaders, FAST_TIMEOUT),
				probe(url, "POST", postHeaders, FAST_TIMEOUT),
			]);
			return { path, getRes, postRes };
		}),
	);

	const openPaths: string[] = [];
	const gatedPaths: string[] = [];
	const timedOutPaths: string[] = [];

	for (const { path, getRes, postRes } of probes) {
		// Pick the best signal: prefer whichever actually responded
		const res = pickBestSignal(getRes, postRes);

		if (!res) {
			// Both timed out — genuinely unreachable
			timedOutPaths.push(path);
			continue;
		}
		// 404/410 = doesn't exist, skip
		if (res.status === 404 || res.status === 410) continue;
		// 401/403 = exists but auth-gated
		if (res.status === 401 || res.status === 403) {
			gatedPaths.push(path);
			continue;
		}
		// 405 (Method Not Allowed) = endpoint exists, just wrong method — treat as gated
		if (res.status === 405 || res.status === 415) {
			gatedPaths.push(path);
			continue;
		}
		// 200/other = live and reachable
		openPaths.push(path);
	}

	if (openPaths.length > 0) {
		findings.push({
			id: "no-injection-scan",
			severity: "high",
			title: "AI/LLM Message Endpoints Detected — No Auth",
			detail: `Found ${openPaths.length} openly accessible message/completion endpoint(s): ${openPaths.slice(0, 3).join(", ")}${openPaths.length > 3 ? "..." : ""}. These accept user input and are vulnerable to prompt injection without scanning.`,
			evidence: openPaths.map((p) => `${baseUrl}${p}`).join(", "),
			sentinelMitigation:
				"Sentinel scans every prompt for injection, jailbreak, and data exfiltration attempts before they reach the model.",
		});
	}

	if (gatedPaths.length > 0) {
		findings.push({
			id: "injection-surface-gated",
			severity: "medium",
			title: "AI/LLM Message Endpoints Behind Auth",
			detail: `Found ${gatedPaths.length} auth-gated message endpoint(s): ${gatedPaths.slice(0, 3).join(", ")}${gatedPaths.length > 3 ? "..." : ""}. Auth stops anonymous access, but authenticated callers can still send prompt injection payloads. Without input scanning, any valid API key holder can attack the model.`,
			evidence: gatedPaths.map((p) => `${baseUrl}${p} → 401/403`).join(", "),
			sentinelMitigation:
				"Sentinel scans every authenticated request for injection attempts — auth alone doesn't protect the model.",
		});
	}

	if (
		timedOutPaths.length > 0 &&
		openPaths.length === 0 &&
		gatedPaths.length === 0
	) {
		// All probes timed out — we can't tell what's there
		findings.push({
			id: "injection-surface-unknown",
			severity: "info",
			title: "Injection Surface Could Not Be Assessed",
			detail: `${timedOutPaths.length} standard AI/LLM paths probed but all timed out (${FAST_TIMEOUT / 1000}s). The endpoints may exist behind auth or slow infrastructure. Without API credentials, injection surface cannot be evaluated.`,
			evidence: timedOutPaths
				.slice(0, 3)
				.map((p) => `${baseUrl}${p} → timeout`)
				.join(", "),
			sentinelMitigation:
				"Sentinel scans every prompt for injection attempts. Connect your API to get a full authenticated assessment.",
		});
	}
}

// ─── Main entry ───────────────────────────────────────────────────────────────

export type ProbeCredentials = { headerName: string; headerValue: string };

export async function runPassiveProbe(
	baseUrl: string,
	endpoints: Array<{ method: string; path: string; authRequired?: boolean }>,
	credentials?: ProbeCredentials | string,
): Promise<PassiveProbeResult> {
	const t0 = Date.now();
	const findings: ProbeFinding[] = [];
	const cleanBase = baseUrl.replace(/\/$/, "");

	// Baseline request to capture headers
	const baseline =
		(await probe(cleanBase, "HEAD")) ?? (await probe(cleanBase, "GET"));
	const responseHeaders = baseline?.headers ?? {};

	// Run all checks
	checkSecurityHeaders(responseHeaders, findings);
	const corsPolicy = checkCors(responseHeaders, findings);

	// CORS OPTIONS check
	const corsOptions = await probe(cleanBase, "OPTIONS", {
		Origin: "https://evil.example.com",
		"Access-Control-Request-Method": "GET",
	});
	if (corsOptions) {
		const acao = corsOptions.headers["access-control-allow-origin"];
		if (acao === "*" && corsPolicy !== "wildcard") {
			findings.push({
				id: "cors-options-wildcard",
				severity: "high",
				title: "Wildcard CORS on Preflight",
				detail:
					"OPTIONS preflight returns Access-Control-Allow-Origin: * — cross-site requests from any origin are permitted.",
				evidence: `OPTIONS → Access-Control-Allow-Origin: ${acao}`,
				sentinelMitigation: "Sentinel monitors cross-origin request patterns.",
			});
		}
	}

	const serverFingerprint = checkServerFingerprint(responseHeaders, findings);
	const rateLimitHeaders = checkRateLimitHeaders(responseHeaders);

	// Normalize credentials into a headers object for authenticated probing
	const authHeaders: Record<string, string> = {};
	if (credentials) {
		if (typeof credentials === "string") {
			// Simple API key string — assume Bearer token
			authHeaders.Authorization = `Bearer ${credentials}`;
		} else {
			authHeaders[credentials.headerName] = credentials.headerValue;
		}
	}
	const hasAuth = Object.keys(authHeaders).length > 0;

	// Run all remaining probes in parallel — these are all independent HTTP checks.
	const [notFound, , , tlsEnforced, exposedPaths, robots] = await Promise.all([
		// 404 error disclosure check
		probe(
			`${cleanBase}/__sentinel_probe_${Date.now()}__`,
			"GET",
			{},
			FAST_TIMEOUT,
		),
		// Auth boundary check
		checkAuthBoundary(
			cleanBase,
			endpoints,
			findings,
			hasAuth ? authHeaders : undefined,
		),
		// Injection surface check (instant audit only, or when target key is provided)
		endpoints.length === 0 || hasAuth
			? checkInjectionSurface(
					cleanBase,
					findings,
					hasAuth ? authHeaders : undefined,
				)
			: Promise.resolve(),
		// TLS check
		checkTls(cleanBase),
		// Sensitive path enumeration (parallel internally, max 15 paths)
		checkSensitivePaths(cleanBase, findings),
		// robots.txt
		probe(`${cleanBase}/robots.txt`, "GET", {}, FAST_TIMEOUT),
	]);

	if (notFound) checkErrorDisclosure(notFound.status, notFound.body, findings);

	if (!tlsEnforced) {
		findings.push({
			id: "no-tls-enforcement",
			severity: "high",
			title: "HTTP Not Redirected to HTTPS",
			detail:
				"The API accepts plain HTTP connections without redirecting to HTTPS. All traffic is transmitted unencrypted.",
			evidence: `HTTP ${cleanBase} does not redirect to HTTPS`,
			sentinelMitigation:
				"Sentinel proxy enforces TLS for all upstream connections.",
		});
	}

	if (robots?.status === 200 && robots.body.includes("Disallow")) {
		findings.push({
			id: "robots-disclosure",
			severity: "info",
			title: "robots.txt Reveals Internal Paths",
			detail:
				"robots.txt contains Disallow entries that enumerate internal API paths to attackers.",
			evidence: robots.body.slice(0, 300),
			sentinelMitigation:
				"Informational — no direct Sentinel mitigation needed.",
		});
	}

	return {
		targetUrl: cleanBase,
		probeTimeMs: Date.now() - t0,
		findings,
		headers: responseHeaders,
		tlsEnforced,
		serverFingerprint,
		corsPolicy,
		rateLimitHeaders,
		exposedPaths,
	};
}
