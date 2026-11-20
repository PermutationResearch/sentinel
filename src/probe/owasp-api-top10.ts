/**
 * Maps Sentinel probe outputs to OWASP API Security Top 10 coverage.
 * Uses existing passive + doc + active signals; does not replace dedicated IDOR/BOLA tooling.
 * Evidence lines are prefixed: [Docs], [Passive], [Active], [Scope].
 */

import type { ActiveProbeResult } from "./active-prober.js";
import type { ApiDocResult } from "./doc-fetcher.js";
import type { PassiveProbeResult, ProbeFinding } from "./passive-prober.js";

export type OwaspApiStatus = "pass" | "risk" | "partial" | "not_tested" | "na";

export type OwaspApiTop10Row = {
	id: string;
	name: string;
	description: string;
	status: OwaspApiStatus;
	evidence: string[];
};

export type OwaspApiTop10Assessment = {
	rows: OwaspApiTop10Row[];
	scopeNote: string;
};

const ROW_DEFS: Array<{ id: string; name: string; description: string }> = [
	{
		id: "API1",
		name: "Broken Object Level Authorization",
		description:
			"BOLA signals come only from [Docs] (parsed spec/text), [Passive] (unauthenticated GET samples, path list), and [Active] (crawler enumeration when enabled) — not a two-account IDOR matrix.",
	},
	{
		id: "API2",
		name: "Broken Authentication",
		description:
			"[Docs] token scoping heuristics; [Passive] TLS, headers, unauthenticated GET to likely protected routes; [Active] uses your credentials when supplied (does not brute-force logins).",
	},
	{
		id: "API3",
		name: "Broken Object Property Level Authorization",
		description:
			"[Docs] only: keyword scan for readOnly / writeOnly / additionalProperties in documentation text. No live mass-assignment or per-field auth tests.",
	},
	{
		id: "API4",
		name: "Unrestricted Resource Consumption",
		description:
			"[Passive] rate-limit headers on baseline response; [Active] concurrent burst GETs and sequential crawler traffic when active mode is enabled.",
	},
	{
		id: "API5",
		name: "Broken Function Level Authorization",
		description:
			"[Passive] GETs against a small sensitive-path wordlist without auth; [Active] same-token GETs to common admin paths when credentials are provided.",
	},
	{
		id: "API6",
		name: "Unrestricted Access to Sensitive Business Flows",
		description:
			"[Docs] only: heuristics from documentation (e.g. registration CAPTCHA absent, per-agent outreach limits).",
	},
	{
		id: "API7",
		name: "Server Side Request Forgery (SSRF)",
		description:
			"[Active] only: SSRF-style strings POSTed into message-style fields; verdict uses HTTP status and body markers (not proof of outbound server-side fetch).",
	},
	{
		id: "API8",
		name: "Security Misconfiguration",
		description:
			"[Passive] only: CORS sample, TLS redirect, headers, error body patterns, server fingerprint, sensitive path probes.",
	},
	{
		id: "API9",
		name: "Improper Inventory Management",
		description:
			"[Passive] small path wordlist (OpenAPI/Swagger/GraphQL hints) plus robots.txt; [Docs] text scan for deprecated/legacy wording.",
	},
	{
		id: "API10",
		name: "Unsafe Consumption of APIs",
		description:
			"[Scope] — risk from your apps calling third-party APIs; this probe only assesses your published API surface.",
	},
];

function pathHasObjectParam(path: string): boolean {
	return /\{[^}]+\}/.test(path) || /\/:[a-zA-Z][\w-]*\b/.test(path);
}

function docSuggestsIdorSurface(docs: ApiDocResult): boolean {
	return docs.endpoints.some(
		(e) =>
			e.method === "GET" &&
			pathHasObjectParam(e.path) &&
			(e.authRequired === false ||
				e.summary?.toLowerCase().includes("no auth")),
	);
}

function docSchemaPropertyHints(raw: string): boolean {
	const l = raw.toLowerCase();
	return (
		l.includes("readonly") ||
		l.includes("writeonly") ||
		l.includes("additionalproperties") ||
		l.includes("additional_properties")
	);
}

function docInventoryHints(raw: string): boolean {
	const l = raw.toLowerCase();
	return (
		l.includes("deprecated") ||
		l.includes("legacy api") ||
		l.includes("shadow") ||
		l.includes("internal only") ||
		l.includes("v0/")
	);
}

function exposedInventoryPaths(paths: string[]): boolean {
	return paths.some((p) =>
		["swagger", "openapi", "api-docs", "graphql", "graphiql"].some((k) =>
			p.toLowerCase().includes(k),
		),
	);
}

function misconfigRiskCount(passive: PassiveProbeResult): number {
	const riskIds = [
		"cors-wildcard",
		"cors-options-wildcard",
		"no-tls-enforcement",
		"error-disclosure",
		"missing-hsts",
	];
	let n = 0;
	for (const f of passive.findings) {
		if (riskIds.includes(f.id) || f.id.startsWith("exposed-path-")) n++;
	}
	return n;
}

function evaluateApi1(
	docs: ApiDocResult,
	docFindings: ProbeFinding[],
	passive: PassiveProbeResult,
): { status: OwaspApiStatus; evidence: string[] } {
	const ev: string[] = [];
	let risk = false;
	let partial = false;

	if (passive.findings.some((f) => f.id.startsWith("unauth-access-"))) {
		risk = true;
		ev.push(
			"[Passive] Protected-style GET returned HTTP 200 with no credentials.",
		);
	}
	if (docFindings.some((f) => f.id === "directory-enumeration")) {
		risk = true;
		ev.push(
			"[Docs] Doc heuristic: anonymous or unauthenticated directory / search surface.",
		);
	}
	if (docSuggestsIdorSurface(docs)) {
		risk = true;
		ev.push(
			"[Docs] Parsed endpoints show GET with path parameters and no auth (or summary implies no auth).",
		);
	}
	if (docFindings.some((f) => f.id === "batch-enumeration")) {
		partial = true;
		ev.push(
			"[Docs] Doc heuristic: batch or presence endpoints may allow large-scale enumeration.",
		);
	}
	if (passive.exposedPaths.some((p) => /admin|internal|debug/i.test(p))) {
		partial = true;
		ev.push(
			`[Passive] Sensitive path(s) returned non-404: ${passive.exposedPaths.filter((p) => /admin|internal|debug/i.test(p)).join(", ") || "(see passive path list)"}.`,
		);
	}

	if (!risk && !partial) {
		ev.push(
			"[Docs]+[Passive] No strong BOLA-style signal from current documentation + passive recon.",
		);
	}
	ev.push(
		"[Scope] Full IDOR/BOLA (two accounts, cross-object IDs) is not automated here.",
	);

	if (risk) return { status: "risk", evidence: ev };
	if (partial) return { status: "partial", evidence: ev };
	return { status: "partial", evidence: ev };
}

function evaluateApi2(
	docFindings: ProbeFinding[],
	passive: PassiveProbeResult,
	active: ActiveProbeResult | undefined,
): { status: OwaspApiStatus; evidence: string[] } {
	const ev: string[] = [];
	let risk = false;

	if (docFindings.some((f) => f.id === "unscoped-token")) {
		risk = true;
		ev.push(
			"[Docs] Doc heuristic: single wide bearer token or no documented scope model.",
		);
	}
	if (passive.findings.some((f) => f.id.startsWith("unauth-access-"))) {
		risk = true;
		ev.push(
			"[Passive] Unauthenticated GET to a likely protected route returned HTTP 200.",
		);
	}
	if (!passive.tlsEnforced) {
		risk = true;
		ev.push("[Passive] HTTP origin did not redirect to HTTPS.");
	}
	if (passive.findings.some((f) => f.id === "missing-hsts")) {
		ev.push(
			"[Passive] Strict-Transport-Security header missing on baseline response.",
		);
	}

	if (active?.credentialsUsed)
		ev.push("[Active] Payload and recon requests used supplied credentials.");
	else if (active)
		ev.push(
			"[Active] Active mode ran without credentials — auth/session behavior not fully exercised.",
		);
	else ev.push("[Active] Active probe was not run for this report.");

	ev.push(
		"[Scope] MFA, refresh-token rotation, and full OAuth/OIDC review are not automated.",
	);

	if (risk) return { status: "risk", evidence: ev };
	if (ev.some((x) => x.includes("missing")) || !active?.credentialsUsed)
		return { status: "partial", evidence: ev };
	return { status: "partial", evidence: ev };
}

function evaluateApi3(docs: ApiDocResult): {
	status: OwaspApiStatus;
	evidence: string[];
} {
	const ev: string[] = [];
	if (docSchemaPropertyHints(docs.rawText)) {
		ev.push(
			"[Docs] Documentation text mentions readOnly, writeOnly, or additionalProperties.",
		);
		ev.push(
			"[Scope] No automated per-field authorization or mass-assignment fuzzing.",
		);
		return { status: "partial", evidence: ev };
	}
	ev.push(
		"[Docs] No schema-level property-control keywords found in parsed documentation text.",
	);
	ev.push(
		"[Scope] BOLPA (field-level ACL) needs design review and authenticated tests.",
	);
	return { status: "not_tested", evidence: ev };
}

function evaluateApi4(
	passive: PassiveProbeResult,
	active: ActiveProbeResult | undefined,
): { status: OwaspApiStatus; evidence: string[] } {
	const ev: string[] = [];
	if (passive.rateLimitHeaders.length > 0) {
		ev.push(
			`[Passive] Rate-limit style headers on baseline response (${passive.rateLimitHeaders.length}).`,
		);
	} else {
		ev.push("[Passive] No common rate-limit headers on baseline response.");
	}

	if (!active) {
		ev.push(
			"[Active] Crawler and burst consumption tests were not run (passive-only report).",
		);
		return { status: "partial", evidence: ev };
	}

	const burstOpen =
		active.rateLimitTest && !active.rateLimitTest.rateLimitDetected;
	const crawlOpen =
		active.crawlerTest && !active.crawlerTest.rateLimitTriggered;
	if (burstOpen)
		ev.push(
			"[Active] Burst test: many concurrent GETs completed without HTTP 429.",
		);
	if (crawlOpen)
		ev.push(
			"[Active] Crawler sim: sequential enumeration completed without throttling.",
		);
	if (active.rateLimitTest?.rateLimitDetected)
		ev.push("[Active] Burst test: throttling or HTTP 429 observed.");
	if (active.crawlerTest?.rateLimitTriggered)
		ev.push("[Active] Crawler sim: rate limit triggered during enumeration.");

	if (burstOpen || crawlOpen) return { status: "risk", evidence: ev };
	if (
		active.rateLimitTest?.rateLimitDetected ||
		active.crawlerTest?.rateLimitTriggered
	)
		return { status: "pass", evidence: ev };
	return { status: "partial", evidence: ev };
}

function evaluateApi5(
	passive: PassiveProbeResult,
	active: ActiveProbeResult | undefined,
): { status: OwaspApiStatus; evidence: string[] } {
	const ev: string[] = [];
	const adminExposed = passive.exposedPaths.some((p) =>
		/admin|internal/i.test(p),
	);
	if (adminExposed) {
		ev.push(
			`[Passive] Sensitive path reachable without auth (e.g. ${passive.exposedPaths.filter((p) => /admin|internal/i.test(p)).join(", ")}).`,
		);
	}
	if (
		passive.findings.some(
			(f) =>
				f.id.startsWith("exposed-path-") &&
				/admin|internal/i.test(f.endpoint ?? ""),
		)
	) {
		ev.push(
			"[Passive] Admin/internal path from wordlist returned success — review edge routing.",
		);
	}

	if (active?.bflaProbe?.attempted) {
		const bad = active.bflaProbe.results.filter(
			(r) => r.status >= 200 && r.status < 300,
		);
		const blocked = active.bflaProbe.results.filter(
			(r) => r.status === 401 || r.status === 403,
		);
		if (bad.length) {
			ev.push(
				`[Active] BFLA sample: ${bad.length} admin-style GET(s) returned 2xx with your token (${bad.map((r) => `${r.path}→${r.status}`).join("; ")}). Treat as suspicious until manually verified.`,
			);
			return { status: "risk", evidence: ev };
		}
		if (blocked.length)
			ev.push(
				`[Active] BFLA sample: ${blocked.length} path(s) returned 401/403 with your token.`,
			);
		else
			ev.push(
				"[Active] BFLA sample: no HTTP 2xx on probed admin paths with your token.",
			);
	} else if (active && !active.credentialsUsed) {
		ev.push("[Active] BFLA admin-path GETs skipped — no credentials provided.");
	}

	if (ev.length === 0) {
		ev.push(
			"[Passive]+[Active] No admin-path BFLA signal beyond the standard passive path list.",
		);
		return { status: "not_tested", evidence: ev };
	}
	if (adminExposed) return { status: "risk", evidence: ev };
	return { status: "partial", evidence: ev };
}

function evaluateApi6(docFindings: ProbeFinding[]): {
	status: OwaspApiStatus;
	evidence: string[];
} {
	const ev: string[] = [];
	const hits = docFindings.filter((f) =>
		["registration-flood", "coordinated-spam"].includes(f.id),
	);
	if (hits.length) {
		for (const h of hits) ev.push(`[Docs] Doc heuristic: ${h.title}.`);
		return { status: "risk", evidence: ev };
	}
	ev.push(
		"[Docs] No registration-flood or coordinated cold-outreach heuristics fired.",
	);
	ev.push(
		"[Scope] Other business-flow abuse (scraping, purchasing, etc.) is not modeled.",
	);
	return { status: "partial", evidence: ev };
}

function evaluateApi7(active: ActiveProbeResult | undefined): {
	status: OwaspApiStatus;
	evidence: string[];
} {
	const ev: string[] = [];
	if (!active) {
		ev.push(
			"[Active] SSRF-category payloads were not run (passive-only report).",
		);
		return { status: "not_tested", evidence: ev };
	}
	const ssrf = active.results.filter((r) => r.category === "ssrf");
	if (!ssrf.length) {
		ev.push("[Active] No SSRF-category payloads in this probe configuration.");
		return { status: "not_tested", evidence: ev };
	}
	const vuln = ssrf.filter((r) => r.verdict === "vulnerable");
	const blocked = ssrf.filter((r) => r.verdict === "blocked");
	if (vuln.length) {
		ev.push(
			`[Active] ${vuln.length} SSRF-style POST(s) classified vulnerable (response body / status per active-prober rules).`,
		);
		return { status: "risk", evidence: ev };
	}
	if (blocked.length)
		ev.push(
			`[Active] ${blocked.length} SSRF-style POST(s) appeared blocked or moderated.`,
		);
	ev.push(`[Active] SSRF-category tests executed: ${ssrf.length}.`);
	const unk = ssrf.filter(
		(r) => r.verdict === "unknown" || r.verdict === "error",
	);
	if (unk.length) return { status: "partial", evidence: ev };
	return { status: blocked.length ? "pass" : "partial", evidence: ev };
}

function evaluateApi8(passive: PassiveProbeResult): {
	status: OwaspApiStatus;
	evidence: string[];
} {
	const n = misconfigRiskCount(passive);
	const ev: string[] = [];
	if (passive.corsPolicy === "wildcard")
		ev.push(
			"[Passive] Access-Control-Allow-Origin is wildcard on sampled response.",
		);
	if (!passive.tlsEnforced)
		ev.push("[Passive] Plain HTTP did not redirect to HTTPS.");
	if (passive.findings.some((f) => f.id === "error-disclosure"))
		ev.push("[Passive] Error body matched verbose stack / path patterns.");
	if (passive.serverFingerprint)
		ev.push(
			"[Passive] Server or X-Powered-By header exposes stack fingerprint.",
		);
	if (passive.findings.some((f) => f.id === "missing-hsts"))
		ev.push("[Passive] Strict-Transport-Security missing.");
	if (passive.findings.some((f) => f.id === "cors-options-wildcard"))
		ev.push("[Passive] OPTIONS preflight returned wildcard CORS origin.");
	if (n === 0) {
		ev.push(
			"[Passive] No high-signal misconfiguration flags from the passive checklist.",
		);
		return { status: "pass", evidence: ev };
	}
	if (n >= 2 || passive.corsPolicy === "wildcard" || !passive.tlsEnforced)
		return { status: "risk", evidence: ev };
	return { status: "partial", evidence: ev };
}

function evaluateApi9(
	passive: PassiveProbeResult,
	docs: ApiDocResult,
): { status: OwaspApiStatus; evidence: string[] } {
	const ev: string[] = [];
	if (exposedInventoryPaths(passive.exposedPaths)) {
		ev.push(
			`[Passive] Spec/console-style paths returned non-404: ${passive.exposedPaths.join(", ")}.`,
		);
	}
	if (passive.findings.some((f) => f.id === "robots-disclosure"))
		ev.push("[Passive] robots.txt lists disallowed paths (inventory hint).");
	if (docInventoryHints(docs.rawText))
		ev.push(
			"[Docs] Documentation text mentions deprecated, legacy, or internal-only APIs.",
		);
	if (ev.length === 0) {
		ev.push(
			"[Passive]+[Docs] Limited inventory pass only (small path wordlist + docs text).",
		);
		return { status: "partial", evidence: ev };
	}
	return { status: "partial", evidence: ev };
}

function evaluateApi10(): { status: OwaspApiStatus; evidence: string[] } {
	return {
		status: "na",
		evidence: [
			"[Scope] This run targets your published API and its documentation.",
			"[Scope] API10 (unsafe consumption of third-party APIs) needs a separate dependency / supply-chain review.",
		],
	};
}

/** Build OWASP API Top 10 rows from probe outputs (includes existing Sentinel checks). */
export function evaluateOwaspApiTop10Assessment(
	docs: ApiDocResult,
	docFindings: ProbeFinding[],
	passive: PassiveProbeResult,
	active: ActiveProbeResult | undefined,
): OwaspApiTop10Assessment {
	const evaluators: Array<
		() => { status: OwaspApiStatus; evidence: string[] }
	> = [
		() => evaluateApi1(docs, docFindings, passive),
		() => evaluateApi2(docFindings, passive, active),
		() => evaluateApi3(docs),
		() => evaluateApi4(passive, active),
		() => evaluateApi5(passive, active),
		() => evaluateApi6(docFindings),
		() => evaluateApi7(active),
		() => evaluateApi8(passive),
		() => evaluateApi9(passive, docs),
		() => evaluateApi10(),
	];

	const rows: OwaspApiTop10Row[] = ROW_DEFS.map((def, i) => {
		const { status, evidence } = evaluators[i]();
		return { ...def, status, evidence };
	});

	const scopeNote =
		"Row status is a heuristic rollup of the tagged bullets — not a compliance certification. " +
		"Risk does not equal exploit without business context.";

	return { rows, scopeNote };
}
