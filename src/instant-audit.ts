/**
 * instant-audit.ts — Self-serve API security audit tool.
 *
 * "Give us your URL, see what's wrong in 60 seconds."
 *
 * Orchestrates a passive probe + optional doc fetch, maps findings into
 * six security categories, computes a letter grade, and renders a
 * self-contained HTML scorecard in the Nothing-design dark aesthetic.
 *
 * Zero external dependencies — imports only from ./probe/passive-prober.js.
 */

import { fetchPinnedProbeText } from "./helpers/dns-safety.js";
import {
	type PassiveProbeResult,
	type ProbeSeverity,
	runPassiveProbe,
} from "./probe/passive-prober.js";

// ─── Types ───────────────────────────────────────────────────────────────────

export type AuditGrade = "A" | "B" | "C" | "D" | "F";

export type AuditCategory = {
	name: string;
	status: "pass" | "warn" | "fail";
	score: number;
	findings: string[];
	sentinelFixes: string;
};

export type AuditScorecard = {
	url: string;
	grade: AuditGrade;
	score: number;
	scanTimeMs: number;
	categories: AuditCategory[];
	headline: string;
	recommendation: string;
	sentinelValue: string;
};

// ─── Constants ───────────────────────────────────────────────────────────────

const SENTINEL_VALUE: Record<string, string> = {
	"Injection Surface":
		"Sentinel scans every prompt for injection attempts, jailbreaks, and data exfiltration — before they reach your model.",
	"Auth Boundaries":
		"Sentinel tracks API key abuse patterns, detects token sharing, and blocks unauthorized access automatically.",
	"Information Disclosure":
		"Sentinel strips sensitive headers and blocks responses that leak credentials, PII, or system information.",
	"Transport Security":
		"Sentinel enforces HTTPS and adds security headers to every proxied response.",
	"Rate Limiting":
		"Sentinel adds intelligent rate limiting that adapts to caller reputation — good actors get more throughput.",
	"CORS Policy":
		"Sentinel validates CORS policies and blocks cross-origin abuse attempts.",
};

const CATEGORY_FINDING_MAP: Record<string, string[]> = {
	"Injection Surface": [
		"no-injection-scan",
		"injection-surface-gated",
		"injection-surface-unknown",
		"exposed-path--swagger-ui",
		"exposed-path--swagger-ui-html",
		"exposed-path--api-docs",
		"exposed-path--graphql",
		"exposed-path--graphiql",
	],
	"Auth Boundaries": [
		"unauth-access",
		"auth-header-disclosure",
		"auth-boundary-unknown",
		"exposed-path--v1-admin",
		"exposed-path--admin",
		"exposed-path--internal",
	],
	"Information Disclosure": [
		"server-fingerprint",
		"error-disclosure",
		"framework-disclosure",
		"robots-disclosure",
		"exposed-path--debug",
		"exposed-path--metrics",
		"exposed-path---env",
		"exposed-path---git-HEAD",
		"exposed-path--config",
		"exposed-path--actuator",
		"exposed-path--actuator-health",
	],
	"Transport Security": [
		"missing-hsts",
		"no-tls-enforcement",
		"missing-xcto",
		"missing-xfo",
		"missing-csp",
	],
	"Rate Limiting": [],
	"CORS Policy": ["cors-wildcard", "cors-options-wildcard"],
};

const SEVERITY_WEIGHT: Record<ProbeSeverity, number> = {
	critical: 30,
	high: 20,
	medium: 10,
	low: 4,
	info: 0,
};

const DOC_CANDIDATES = [
	"/docs",
	"/openapi.json",
	"/api-docs",
	"/swagger.json",
	"/v1/openapi.json",
];
const DOC_DISCOVERY_MAX_BYTES = 128 * 1024;

// ─── URL validation ──────────────────────────────────────────────────────────

function isValidUrl(raw: string): boolean {
	try {
		const u = new URL(raw);
		return u.protocol === "https:" || u.protocol === "http:";
	} catch {
		return false;
	}
}

// ─── Doc discovery (non-blocking) ────────────────────────────────────────────

async function discoverDocs(
	baseUrl: string,
): Promise<{ hasMessageEndpoints: boolean; hasInjectionDocs: boolean }> {
	const clean = baseUrl.replace(/\/$/, "");
	let hasMessageEndpoints = false;
	let hasInjectionDocs = false;

	const fetches = DOC_CANDIDATES.map(async (path) => {
		try {
			const candidateUrl = `${clean}${path}`;
			const res = await fetchPinnedProbeText(candidateUrl, {
				headers: {
					"User-Agent": "Sentinel-SecurityProbe/1.0 (passive-assessment)",
				},
				timeoutMs: 5_000,
				maxBytes: DOC_DISCOVERY_MAX_BYTES,
			});
			if (!res.ok) return;
			const text = res.body;
			const lower = text.toLowerCase();

			// Check for message/chat endpoints
			if (
				lower.includes("/message") ||
				lower.includes("/chat") ||
				lower.includes("/send") ||
				lower.includes("/completions")
			) {
				hasMessageEndpoints = true;
			}

			// Check for injection protection documentation
			if (
				lower.includes("injection") ||
				lower.includes("content scan") ||
				lower.includes("prompt guard") ||
				lower.includes("content filter")
			) {
				hasInjectionDocs = true;
			}
		} catch {
			/* timeout or network error — skip */
		}
	});

	await Promise.allSettled(fetches);
	return { hasMessageEndpoints, hasInjectionDocs };
}

// ─── Finding → category mapping ──────────────────────────────────────────────

function matchesCategory(findingId: string, categoryIds: string[]): boolean {
	return categoryIds.some(
		(cid) => findingId === cid || findingId.startsWith(cid),
	);
}

function buildCategories(
	probe: PassiveProbeResult,
	docSignals: { hasMessageEndpoints: boolean; hasInjectionDocs: boolean },
): AuditCategory[] {
	const categories: AuditCategory[] = [];

	for (const [name, mappedIds] of Object.entries(CATEGORY_FINDING_MAP)) {
		const matched = probe.findings.filter((f) =>
			matchesCategory(f.id, mappedIds),
		);
		const findings: string[] = matched.map((f) => f.title);
		let deductions = 0;

		for (const f of matched) {
			deductions += SEVERITY_WEIGHT[f.severity];
		}

		// Special handling per category
		if (name === "Injection Surface") {
			const hasGatedEndpoints = matched.some(
				(f) => f.id === "injection-surface-gated",
			);
			const hasUnknown = matched.some(
				(f) => f.id === "injection-surface-unknown",
			);

			if (docSignals.hasMessageEndpoints && !docSignals.hasInjectionDocs) {
				findings.push(
					"Message endpoints found with no documented injection protection",
				);
				deductions += 25;
			}
			// GraphQL is a major injection surface
			const graphqlExposed = probe.exposedPaths.some((p) =>
				/graphi?ql/.test(p),
			);
			if (graphqlExposed) {
				findings.push(
					"GraphQL endpoint publicly accessible — high injection surface",
				);
				deductions += 20;
			}
			// Auth-gated endpoints: auth alone doesn't protect against injection from
			// authenticated callers, but the prober already deducts via SEVERITY_WEIGHT.
			// Unknown/timed-out: we genuinely can't tell — cap the score, don't give 100
			if (hasUnknown && !hasGatedEndpoints) {
				// All probes timed out — we have zero signal. Cap at 50 ("warn").
				const unknownPenalty = Math.max(0, 50 - deductions);
				deductions += unknownPenalty;
			}
			if (
				!docSignals.hasMessageEndpoints &&
				matched.length === 0 &&
				!graphqlExposed
			) {
				findings.push(
					"No OpenAPI/Swagger docs found — injection surface could not be fully assessed",
				);
			}
		}

		if (name === "Auth Boundaries") {
			const hasUnknownAuth = matched.some(
				(f) => f.id === "auth-boundary-unknown",
			);

			// The passive prober only checks auth on provided endpoints.
			// For instant audit (no endpoints), infer from exposed sensitive paths.
			const adminExposed = probe.exposedPaths.some((p) =>
				/\/(admin|internal|debug|config|actuator)/.test(p),
			);
			if (adminExposed && matched.length === 0) {
				// Sensitive paths returned non-404 — that's an auth issue
				findings.push("Administrative paths accessible without authentication");
				deductions += 20;
			}
			if (!adminExposed && !hasUnknownAuth && matched.length === 0) {
				findings.push("No unauthenticated admin access detected");
			}
			// All probes timed out — can't confirm auth works. Cap at 50.
			if (hasUnknownAuth && !adminExposed) {
				const unknownPenalty = Math.max(0, 50 - deductions);
				deductions += unknownPenalty;
			}
		}

		if (name === "Rate Limiting") {
			if (probe.rateLimitHeaders.length === 0) {
				findings.push("No rate limit headers detected in responses");
				deductions += 15;
			} else {
				findings.push(
					`Rate limit headers present: ${probe.rateLimitHeaders.length} header(s)`,
				);
			}
		}

		const rawScore = Math.max(0, 100 - deductions);
		const status: AuditCategory["status"] =
			rawScore >= 80 ? "pass" : rawScore >= 50 ? "warn" : "fail";

		categories.push({
			name,
			status,
			score: rawScore,
			findings,
			sentinelFixes: SENTINEL_VALUE[name] ?? "",
		});
	}

	return categories;
}

// ─── Scoring ─────────────────────────────────────────────────────────────────

function computeOverallScore(categories: AuditCategory[]): number {
	if (categories.length === 0) return 100;
	const sum = categories.reduce((acc, c) => acc + c.score, 0);
	return Math.round(sum / categories.length);
}

function scoreToGrade(score: number): AuditGrade {
	if (score >= 90) return "A";
	if (score >= 75) return "B";
	if (score >= 50) return "C";
	if (score >= 25) return "D";
	return "F";
}

// ─── Headline generation ─────────────────────────────────────────────────────

function generateHeadline(categories: AuditCategory[]): string {
	const failCount = categories.filter((c) => c.status === "fail").length;
	const warnCount = categories.filter((c) => c.status === "warn").length;

	if (failCount === 0 && warnCount === 0) {
		return "Your API passed all security checks";
	}
	if (failCount > 0) {
		const plural = failCount === 1 ? "exposure" : "exposures";
		return `Your API has ${failCount} critical ${plural}`;
	}
	const plural = warnCount === 1 ? "area" : "areas";
	return `Your API has ${warnCount} ${plural} that need attention`;
}

function generateRecommendation(categories: AuditCategory[]): string {
	const failNames = categories
		.filter((c) => c.status === "fail")
		.map((c) => c.name);
	if (failNames.length === 0) {
		return "Your API looks well-hardened. Sentinel can add defense-in-depth and continuous monitoring.";
	}
	if (failNames.length === 1) {
		return `Sentinel would automatically fix your ${failNames[0].toLowerCase()} issue and continuously monitor for regressions.`;
	}
	return `Sentinel would block injection attempts, enforce auth boundaries, and hide your server fingerprint — all without code changes.`;
}

function generateSentinelValue(categories: AuditCategory[]): string {
	const issueCount = categories.filter((c) => c.status !== "pass").length;
	const totalCount = categories.length;
	if (issueCount === 0) {
		return "Sentinel adds defense-in-depth monitoring to maintain your strong security posture.";
	}
	return `Sentinel would have caught ${issueCount} of ${totalCount} issues automatically`;
}

// ─── Main orchestrator ───────────────────────────────────────────────────────

export async function runInstantAudit(
	url: string,
	targetApiKey?: string,
): Promise<AuditScorecard> {
	// Convert bare key to credentials object for the passive prober
	const credentials = targetApiKey
		? { headerName: "Authorization", headerValue: `Bearer ${targetApiKey}` }
		: undefined;
	const t0 = Date.now();

	if (!isValidUrl(url)) {
		throw new Error(
			`Invalid URL: must be http:// or https:// — received "${url}"`,
		);
	}

	const cleanUrl = url.replace(/\/$/, "");

	// Run probe and doc discovery in parallel — doc discovery is non-blocking
	const [probeResult, docSignals] = await Promise.all([
		runPassiveProbe(cleanUrl, [], credentials),
		discoverDocs(cleanUrl).catch(() => ({
			hasMessageEndpoints: false,
			hasInjectionDocs: false,
		})),
	]);

	const categories = buildCategories(probeResult, docSignals);
	const score = computeOverallScore(categories);
	const grade = scoreToGrade(score);
	const scanTimeMs = Date.now() - t0;

	return {
		url: cleanUrl,
		grade,
		score,
		scanTimeMs,
		categories,
		headline: generateHeadline(categories),
		recommendation: generateRecommendation(categories),
		sentinelValue: generateSentinelValue(categories),
	};
}

// ─── HTML scorecard renderer ─────────────────────────────────────────────────

function esc(s: string): string {
	return s
		.replace(/&/g, "&amp;")
		.replace(/</g, "&lt;")
		.replace(/>/g, "&gt;")
		.replace(/"/g, "&quot;");
}

function gradeColor(grade: AuditGrade): string {
	switch (grade) {
		case "A":
			return "#00d26a";
		case "B":
			return "#4a9e5c";
		case "C":
			return "#ffa600";
		case "D":
			return "#ff6b00";
		case "F":
			return "#ff0f0f";
	}
}

function statusIcon(status: AuditCategory["status"]): string {
	switch (status) {
		case "pass":
			return `<span style="color:#00d26a;font-size:18px;font-weight:700">&#10003;</span>`;
		case "warn":
			return `<span style="color:#ffa600;font-size:18px;font-weight:700">&#9888;</span>`;
		case "fail":
			return `<span style="color:#ff0f0f;font-size:18px;font-weight:700">&#10005;</span>`;
	}
}

function statusColor(status: AuditCategory["status"]): string {
	switch (status) {
		case "pass":
			return "#00d26a";
		case "warn":
			return "#ffa600";
		case "fail":
			return "#ff0f0f";
	}
}

export function renderAuditScorecardHtml(scorecard: AuditScorecard): string {
	const {
		url,
		grade,
		score,
		scanTimeMs,
		categories,
		headline,
		recommendation,
		sentinelValue,
	} = scorecard;

	const gc = gradeColor(grade);
	const timestamp = new Date().toISOString();
	const dateStr = new Date().toLocaleDateString("en-US", {
		year: "numeric",
		month: "long",
		day: "numeric",
		hour: "2-digit",
		minute: "2-digit",
	});

	// Score bar gradient stop position
	const barPercent = Math.max(0, Math.min(100, score));

	// Category cards
	const categoryCards = categories
		.map((cat) => {
			const sc = statusColor(cat.status);
			const findingsHtml =
				cat.findings.length > 0
					? cat.findings
							.map(
								(f) =>
									`<li style="margin-bottom:6px;color:var(--text);font-size:13px;line-height:1.5">${esc(f)}</li>`,
							)
							.join("")
					: `<li style="color:var(--text-dim);font-size:13px">No issues detected</li>`;

			return `
		<div class="cat-card">
			<div class="cat-header">
				<div style="display:flex;align-items:center;gap:10px">
					${statusIcon(cat.status)}
					<span class="cat-name">${esc(cat.name)}</span>
				</div>
				<span class="cat-score" style="color:${sc}">${cat.score}</span>
			</div>
			<ul class="cat-findings">${findingsHtml}</ul>
			<div class="cat-sentinel">${esc(cat.sentinelFixes)}</div>
		</div>`;
		})
		.join("");

	return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>API Security Scorecard — ${esc(url)}</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&family=JetBrains+Mono:wght@300;400;500;600&display=swap" rel="stylesheet">
<style>
:root {
  --bg: #0a0a0a;
  --bg-card: #111111;
  --bg-card-hover: #161616;
  --border: #1e1e1e;
  --border-hover: #2a2a2a;
  --text: #e5e5e5;
  --text-dim: #737373;
  --text-muted: #525252;
  --accent: #ff0f0f;
  --accent-dim: rgba(255,15,15,0.12);
  --green: #00d26a;
  --green-dim: rgba(0,210,106,0.12);
  --amber: #ffa600;
  --amber-dim: rgba(255,166,0,0.12);
  --mono: 'JetBrains Mono', 'SF Mono', 'Fira Code', monospace;
  --sans: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
  --radius: 12px;
  --radius-sm: 8px;
}

* { box-sizing: border-box; margin: 0; padding: 0; }

body {
  font-family: var(--sans);
  background: var(--bg);
  color: var(--text);
  line-height: 1.5;
  -webkit-font-smoothing: antialiased;
  -moz-osx-font-smoothing: grayscale;
}

.mono { font-family: var(--mono); letter-spacing: -0.02em; }
.dim { color: var(--text-dim); }

/* ─── Shell ────────────────────────────── */

.shell {
  max-width: 960px;
  margin: 0 auto;
  padding: 48px 24px 80px;
}

/* ─── Header ───────────────────────────── */

.audit-header {
  display: flex;
  align-items: center;
  gap: 32px;
  margin-bottom: 40px;
  padding-bottom: 32px;
  border-bottom: 1px solid var(--border);
}

.grade-circle {
  width: 96px;
  height: 96px;
  border-radius: 50%;
  border: 3px solid ${gc};
  display: flex;
  align-items: center;
  justify-content: center;
  flex-shrink: 0;
  box-shadow: 0 0 24px ${gc}33;
}

.grade-letter {
  font-family: var(--mono);
  font-size: 48px;
  font-weight: 600;
  color: ${gc};
  line-height: 1;
}

.header-info {
  flex: 1;
  min-width: 0;
}

.header-info h1 {
  font-size: 20px;
  font-weight: 600;
  letter-spacing: -0.03em;
  color: var(--text);
  margin-bottom: 4px;
}

.header-url {
  font-family: var(--mono);
  font-size: 13px;
  color: var(--text-dim);
  word-break: break-all;
}

.header-meta {
  display: flex;
  gap: 16px;
  margin-top: 10px;
  font-size: 12px;
  color: var(--text-muted);
  font-family: var(--mono);
}

/* ─── Score bar ────────────────────────── */

.score-section {
  margin-bottom: 32px;
}

.score-label-row {
  display: flex;
  justify-content: space-between;
  align-items: baseline;
  margin-bottom: 10px;
}

.score-num {
  font-family: var(--mono);
  font-size: 32px;
  font-weight: 600;
  letter-spacing: -0.03em;
  color: var(--text);
}

.score-max {
  font-family: var(--mono);
  font-size: 14px;
  color: var(--text-muted);
}

.score-track {
  width: 100%;
  height: 8px;
  background: var(--border);
  border-radius: 4px;
  overflow: hidden;
}

.score-fill {
  height: 100%;
  border-radius: 4px;
  background: linear-gradient(90deg, #ff0f0f 0%, #ff6b00 25%, #ffa600 50%, #00d26a 85%);
  background-size: 400% 100%;
  transition: width 0.6s ease-out;
}

/* ─── Glyph label ──────────────────────── */

.glyph {
  font-size: 11px;
  letter-spacing: 0.15em;
  color: var(--text-muted);
  font-family: var(--mono);
  text-transform: uppercase;
  margin-bottom: 16px;
  display: flex;
  align-items: center;
  gap: 8px;
}

.glyph::before {
  content: '';
  display: inline-block;
  width: 6px;
  height: 6px;
  border-radius: 50%;
  background: var(--accent);
  opacity: 0.6;
}

/* ─── Headline card ────────────────────── */

.headline-card {
  background: linear-gradient(135deg, var(--accent-dim) 0%, transparent 60%);
  border: 1px solid rgba(255,15,15,0.15);
  border-radius: var(--radius);
  padding: 28px 32px;
  margin-bottom: 32px;
}

.headline-text {
  font-size: 18px;
  font-weight: 600;
  letter-spacing: -0.02em;
  color: var(--text);
  margin-bottom: 10px;
  line-height: 1.3;
}

.headline-rec {
  font-size: 14px;
  color: var(--text-dim);
  line-height: 1.6;
  max-width: 640px;
}

/* ─── Category grid ────────────────────── */

.cat-grid {
  display: grid;
  grid-template-columns: repeat(2, 1fr);
  gap: 12px;
  margin-bottom: 40px;
}

.cat-card {
  background: var(--bg-card);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 20px;
  transition: border-color 0.2s, background 0.2s;
}

.cat-card:hover {
  border-color: var(--border-hover);
  background: var(--bg-card-hover);
}

.cat-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-bottom: 14px;
  padding-bottom: 12px;
  border-bottom: 1px solid var(--border);
}

.cat-name {
  font-size: 14px;
  font-weight: 600;
  color: var(--text);
  letter-spacing: -0.01em;
}

.cat-score {
  font-family: var(--mono);
  font-size: 22px;
  font-weight: 600;
  letter-spacing: -0.03em;
}

.cat-findings {
  list-style: none;
  padding: 0;
  margin-bottom: 14px;
  min-height: 28px;
}

.cat-findings li::before {
  content: '\\203A\\00a0';
  color: var(--text-muted);
}

.cat-sentinel {
  font-size: 12px;
  color: var(--text-muted);
  line-height: 1.5;
  padding-top: 12px;
  border-top: 1px solid var(--border);
  font-style: italic;
}

/* ─── CTA section ──────────────────────── */

.cta {
  background: var(--bg-card);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 32px;
  text-align: center;
  margin-bottom: 32px;
}

.cta-value {
  font-family: var(--mono);
  font-size: 16px;
  font-weight: 500;
  color: var(--text);
  margin-bottom: 16px;
  letter-spacing: -0.01em;
}

.cta-link {
  display: inline-flex;
  align-items: center;
  gap: 8px;
  font-family: var(--mono);
  font-size: 13px;
  font-weight: 600;
  letter-spacing: 0.04em;
  text-transform: uppercase;
  color: var(--bg);
  background: var(--text);
  padding: 12px 28px;
  border-radius: 999px;
  text-decoration: none;
  transition: opacity 0.2s;
  min-height: 44px;
}

.cta-link:hover {
  opacity: 0.85;
}

/* ─── Footer ───────────────────────────── */

.footer {
  text-align: center;
  padding-top: 24px;
  border-top: 1px solid var(--border);
  font-size: 12px;
  color: var(--text-muted);
  font-family: var(--mono);
  line-height: 1.8;
}

.footer strong {
  color: var(--text-dim);
  font-weight: 500;
}

/* ─── Responsive ───────────────────────── */

@media (max-width: 640px) {
  .audit-header { flex-direction: column; align-items: flex-start; gap: 20px; }
  .cat-grid { grid-template-columns: 1fr; }
  .header-meta { flex-direction: column; gap: 4px; }
  .grade-circle { width: 72px; height: 72px; }
  .grade-letter { font-size: 36px; }
}
</style>
</head>
<body>
<div class="shell">

  <!-- Header: Grade + URL + scan time -->
  <div class="audit-header">
    <div class="grade-circle">
      <span class="grade-letter">${grade}</span>
    </div>
    <div class="header-info">
      <h1>API Security Scorecard</h1>
      <div class="header-url">${esc(url)}</div>
      <div class="header-meta">
        <span>scanned in ${(scanTimeMs / 1000).toFixed(1)}s</span>
        <span>${dateStr}</span>
      </div>
    </div>
  </div>

  <!-- Score bar -->
  <div class="score-section">
    <div class="score-label-row">
      <span class="score-num">${score}</span>
      <span class="score-max">/ 100</span>
    </div>
    <div class="score-track">
      <div class="score-fill" style="width:${barPercent}%;background-position:${100 - barPercent}% 0"></div>
    </div>
  </div>

  <!-- Headline card -->
  <div class="glyph">Assessment</div>
  <div class="headline-card">
    <div class="headline-text">${esc(headline)}</div>
    <div class="headline-rec">${esc(recommendation)}</div>
  </div>

  <!-- Category grid -->
  <div class="glyph">Security Categories</div>
  <div class="cat-grid">
    ${categoryCards}
  </div>

  <!-- CTA section -->
  <div class="cta">
    <div class="cta-value">${esc(sentinelValue)}</div>
    <a href="https://sentinel.ai" class="cta-link">Start protecting your API &#8594;</a>
  </div>

  <!-- Footer -->
  <div class="footer">
    Scanned by <strong>Sentinel</strong> &middot; ${esc(timestamp)} &middot; Passive scan only &mdash; no data was modified
  </div>

</div>
</body>
</html>`;
}
