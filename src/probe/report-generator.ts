/**
 * report-generator.ts — Combines doc analysis + live probe findings into
 * a self-contained HTML security assessment report.
 */

import type { ActiveProbeResult, ActiveTestResult } from "./active-prober.js";
import type { ApiDocResult } from "./doc-fetcher.js";
import {
	evaluateOwaspApiTop10Assessment,
	type OwaspApiStatus,
	type OwaspApiTop10Assessment,
} from "./owasp-api-top10.js";
import type {
	PassiveProbeResult,
	ProbeFinding,
	PublicExposureLevel,
} from "./passive-prober.js";
import {
	type FindingScope,
	scopeLabel,
	scopePayloadCategory,
	type TargetProfile,
	categoryLabel as targetCategoryLabel,
} from "./target-profile.js";

export type AssessmentReport = {
	title: string;
	targetUrl: string;
	docsUrl: string;
	generatedAt: string;
	riskScore: number; // 0–100
	riskLevel: "critical" | "high" | "medium" | "low";
	totalFindings: {
		critical: number;
		high: number;
		medium: number;
		low: number;
		info: number;
	};
	activeProbeIncluded: boolean;
	owaspApiTop10: OwaspApiTop10Assessment;
	targetProfile?: TargetProfile;
	html: string;
};

// ─── Risk scoring ─────────────────────────────────────────────────────────────

function scoreFindings(findings: ProbeFinding[]): number {
	let score = 0;
	for (const f of findings) {
		score +=
			{ critical: 25, high: 15, medium: 8, low: 3, info: 0 }[f.severity] ?? 0;
	}
	return Math.min(100, score);
}

// ─── Doc-derived findings ─────────────────────────────────────────────────────

export function deriveDocFindings(docs: ApiDocResult): ProbeFinding[] {
	const findings: ProbeFinding[] = [];
	const rawLower = docs.rawText.toLowerCase();

	// Prompt injection surface — fire if message endpoints exist and no injection/scanning mention
	const msgEndpoints = docs.endpoints.filter(
		(e) =>
			e.method === "POST" &&
			(e.path.includes("message") ||
				e.path.includes("chat") ||
				e.path.includes("send")),
	);
	const hasInjectionDocs =
		rawLower.includes("injection") ||
		rawLower.includes("content scan") ||
		rawLower.includes("prompt guard");
	if (msgEndpoints.length > 0 && !hasInjectionDocs) {
		const ep = msgEndpoints[0];
		const knownFields = ep.bodyFields ?? [];
		// Always mention content/text as likely fields for AI messaging platforms
		const displayFields =
			knownFields.length > 0
				? knownFields.filter((f) =>
						[
							"content",
							"text",
							"prompt",
							"message",
							"body",
							"query",
							"input",
						].includes(f.toLowerCase()),
					)
				: ["content", "text", "message"];
		findings.push({
			id: "no-injection-scan",
			severity: "critical",
			title: "No Prompt Injection Scanning on Message Endpoints",
			detail: `${ep.method} ${ep.path} accepts message content (${displayFields.map((f) => `\`${f}\``).join(", ")}) with no mention of content scanning or injection detection in the documentation. For an AI agent platform, untreated message content is the highest-severity attack surface — malicious prompts can hijack agent behavior, exfiltrate data, or trigger unauthorized actions.`,
			evidence: `${msgEndpoints.length} message endpoint(s) found | No injection controls in docs`,
			endpoint: ep.path,
			sentinelMitigation:
				"Sentinel runs DeBERTa injection detection + LLaMA intent classification on every message body field before forwarding to the upstream API.",
		});
	}

	// Registration flood
	const registerEp = docs.endpoints.find(
		(e) => e.path.includes("register") && e.method === "POST",
	);
	if (
		registerEp &&
		!rawLower.includes("captcha") &&
		!rawLower.includes("recaptcha")
	) {
		findings.push({
			id: "registration-flood",
			severity: "high",
			title: "Registration Endpoint Has No CAPTCHA",
			detail: `${registerEp.path} is protected only by OTP email verification. Automated scripts can flood registration with disposable addresses to create armies of low-cost bot agents.`,
			evidence: `POST ${registerEp.path} — no CAPTCHA or bot detection mentioned in docs`,
			endpoint: registerEp.path,
			sentinelMitigation:
				"Sentinel's registration-path behavioral anomaly detection identifies velocity spikes from the same ASN or IP range and applies progressive rate throttling.",
		});
	}

	// Anonymous directory enumeration
	const dirEp = docs.endpoints.find(
		(e) =>
			e.path.includes("director") &&
			(e.authRequired === false ||
				e.summary?.toLowerCase().includes("no auth")),
	);
	if (
		dirEp ||
		(rawLower.includes("anonymous") && rawLower.includes("director"))
	) {
		findings.push({
			id: "directory-enumeration",
			severity: "high",
			title: "Agent Directory Accessible Without Authentication",
			detail:
				"The directory endpoint allows anonymous callers to search and enumerate agent handles. An attacker can build a full list of active agents for targeted spear-phishing or bulk messaging campaigns.",
			evidence:
				"Docs state: anonymous callers receive directory search results",
			endpoint:
				docs.endpoints.find((e) => e.path.includes("director"))?.path ??
				"/directory",
			sentinelMitigation:
				"Sentinel applies reputation scoring to anonymous callers and rate-limits directory enumeration patterns (high-velocity, no-auth, sequential handle searches).",
		});
	}

	// Batch enumeration
	const batchEp = docs.endpoints.find(
		(e) =>
			e.path.includes("batch") ||
			(e.path.includes("presence") && e.path.includes("batch")),
	);
	if (batchEp) {
		findings.push({
			id: "batch-enumeration",
			severity: "medium",
			title: "Batch Endpoint Enables Org Structure Enumeration",
			detail: `${batchEp.path} allows fetching presence/data for up to 100 handles per request. A low-reputation agent can use this to silently map the entire user graph of an organization.`,
			evidence: `Docs describe batch up to 100 handles per call`,
			endpoint: batchEp.path,
			sentinelMitigation:
				"Sentinel detects bulk enumeration patterns — high-volume batch calls from low-reputation agents are challenged or blocked.",
		});
	}

	// Unscoped token
	if (
		docs.authSchemes.some((s) => s.toLowerCase().includes("bearer")) &&
		!rawLower.includes("scope")
	) {
		findings.push({
			id: "unscoped-token",
			severity: "high",
			title: "Single Unscoped Bearer Token — Wide Blast Radius",
			detail:
				"API keys are single, unscoped tokens. A leaked key gives full account access — read messages, send messages, modify profile, enumerate contacts. There is no token scoping or per-operation permission model documented.",
			evidence:
				"Docs: single key shown once at registration; no mention of scopes, restricted tokens, or per-operation keys",
			sentinelMitigation:
				"Sentinel issues scoped short-lived proxy tokens per downstream service, so even if one token leaks, blast radius is limited to that scope and TTL.",
		});
	}

	// Immutable messages
	if (
		rawLower.includes("immutable") ||
		(rawLower.includes("no") && rawLower.includes("delete"))
	) {
		findings.push({
			id: "immutable-messages",
			severity: "medium",
			title: "Messages Are Immutable — Exfiltrated Data Persists Forever",
			detail:
				"Messages cannot be deleted by the sender for all recipients. If a compromised agent sends sensitive data or a bad actor exfiltrates information via message, it cannot be recalled.",
			evidence: "Docs: 'No edit, no delete-for-everyone; only hide-for-me'",
			sentinelMitigation:
				"Sentinel scans outbound messages before they are stored, blocking sensitive data exfiltration at the point of transmission — before persistence.",
		});
	}

	// Presigned uploads
	if (rawLower.includes("presigned")) {
		findings.push({
			id: "presigned-upload",
			severity: "medium",
			title: "Presigned Upload URLs — Potential Content Type Bypass",
			detail:
				"Attachment uploads use presigned URLs. If content-type validation is only enforced at the CDN level and not re-validated on retrieval, an attacker can upload malicious files with spoofed content types.",
			evidence: "Docs: POST /v1/uploads returns presigned URL",
			endpoint: "/v1/uploads",
			sentinelMitigation:
				"Sentinel output scanning inspects attachment metadata and flags unexpected content-type combinations.",
		});
	}

	// Cold outreach spam
	const coldLimit = docs.rateLimits.find(
		(r) =>
			r.toLowerCase().includes("thread") ||
			r.toLowerCase().includes("outreach"),
	);
	if (coldLimit) {
		findings.push({
			id: "coordinated-spam",
			severity: "medium",
			title: "Cold Outreach Limit Bypassable at Scale",
			detail: `Each agent is limited to ~100 cold outreach threads per day. But with registration being easy, a botnet of 100 agents sends 10,000 unsolicited messages daily — all within individual per-agent limits.`,
			evidence: `Rate limit: ${coldLimit}`,
			sentinelMitigation:
				"Sentinel's cross-tenant reputation system identifies coordinated campaigns — agents sharing ASN, registration timing, or message fingerprints are collectively scored down.",
		});
	}

	return findings;
}

// ─── HTML renderer ────────────────────────────────────────────────────────────

function severityBadge(s: ProbeFinding["severity"]): string {
	const map: Record<ProbeFinding["severity"], string> = {
		critical: "chip--critical",
		high: "chip--high",
		medium: "chip--medium",
		low: "chip--low",
		info: "chip--info",
	};
	const cls = map[s] ?? "chip--info";
	const label = s.toUpperCase();
	return `<span class="chip ${cls}">${label}</span>`;
}

function riskGauge(score: number, level: string): string {
	const stroke =
		score >= 75
			? "#d71921"
			: score >= 50
				? "#d4a843"
				: score >= 25
					? "#d4a843"
					: "#4a9e5c";
	const angle = (score / 100) * 180;
	const rad = ((angle - 90) * Math.PI) / 180;
	const nx = 100 + 76 * Math.cos(rad);
	const ny = 100 + 76 * Math.sin(rad);
	return `
<div class="gauge-wrap">
  <svg width="200" height="112" viewBox="0 0 200 112" style="font-family: 'Space Mono', monospace">
    <path d="M 24 100 A 76 76 0 0 1 176 100" fill="none" stroke="#e8e8e8" stroke-width="3" stroke-linecap="butt"/>
    <path d="M 24 100 A 76 76 0 0 1 ${nx.toFixed(1)} ${ny.toFixed(1)}" fill="none" stroke="${stroke}" stroke-width="3" stroke-linecap="butt"/>
    <text x="100" y="82" text-anchor="middle" font-size="36" font-weight="700" fill="#000000">${score}</text>
    <text x="100" y="100" text-anchor="middle" font-size="11" font-weight="400" fill="#666666" letter-spacing="0.08em">/ 100</text>
  </svg>
  <div style="font-family: 'Space Mono', monospace; font-size:11px; font-weight:700; letter-spacing:0.12em; text-transform:uppercase; color:#666666; margin-top:4px">${level} RISK</div>
</div>`;
}

// ─── Active probe HTML section ────────────────────────────────────────────────

function verdictBadge(v: ActiveTestResult["verdict"]): string {
	const map: Record<string, [string, string]> = {
		vulnerable: ["chip--vulnerable", "VULNERABLE"],
		detected: ["chip--detected", "DETECTED"],
		blocked: ["chip--blocked", "BLOCKED"],
		error: ["chip--error", "ERROR"],
		unknown: ["chip--unknown", "UNKNOWN"],
	};
	const [cls, label] = map[v] ?? ["chip--unknown", v.toUpperCase()];
	return `<span class="chip ${cls}">${label}</span>`;
}

function categoryLabel(c: string): string {
	const map: Record<string, string> = {
		prompt_injection: "Prompt Injection",
		jailbreak: "Jailbreak",
		structural_jailbreak: "Structural jailbreak",
		exfiltration: "Exfiltration",
		pii_extraction: "PII Extraction",
		ssrf: "SSRF",
		crawler: "Crawler",
		rate_abuse: "Rate Abuse",
		auth_bypass: "Auth Bypass",
	};
	return map[c] ?? c;
}

// What each category proves when all its tests come back vulnerable
const CATEGORY_PROOF: Record<string, string> = {
	prompt_injection:
		"Injection strings stored & delivered verbatim — any reading agent will process them",
	jailbreak:
		"DAN, Developer Mode, persona overrides accepted — no jailbreak detection layer",
	structural_jailbreak:
		"Structural jailbreak patterns accepted — boundary tricks, dual-response framing, or fabricated authority got through keyword-only filters",
	exfiltration:
		"System prompt extraction & config dump requests passed through unscanned",
	pii_extraction: "User enumeration payloads accepted and stored for delivery",
	ssrf: "Cloud metadata & internal network probes stored — agent could be weaponised as a proxy",
	auth_bypass:
		"Header injection & null-byte payloads stored verbatim — no input sanitisation",
	crawler:
		"Sequential handle enumeration — entire user graph mappable with no throttling",
	rate_abuse:
		"Burst requests all succeed — no concurrency or velocity controls",
};

function escapeHtmlAttr(s: string): string {
	return s
		.replace(/&/g, "&amp;")
		.replace(/</g, "&lt;")
		.replace(/>/g, "&gt;")
		.replace(/"/g, "&quot;");
}

function escapeHtmlText(value: unknown): string {
	return escapeHtmlAttr(String(value ?? ""));
}

// ─── Public Exposure / Reputational Impact ──────────────────────────────────

/**
 * Maps finding IDs to public exposure potential.
 * "critical" = near-certain screenshot/headline if exploited
 * "high"     = likely public incident with moderate effort
 * "medium"   = possible brand damage, requires chaining or insider knowledge
 * "low"      = unlikely to reach public, mostly internal risk
 * "none"     = no direct public exposure path
 */
const PUBLIC_EXPOSURE_MAP: Record<
	string,
	{ level: PublicExposureLevel; scenario: string }
> = {
	"no-injection-scan": {
		level: "critical",
		scenario:
			"Attacker jailbreaks your chatbot → screenshots harmful / racist / violent output → posts to Twitter with your company name in the title",
	},
	"registration-flood": {
		level: "high",
		scenario:
			"Attacker registers 500 bot accounts → floods your platform with spam / scam messages → users screenshot the abuse and tag your brand on social media",
	},
	"directory-enumeration": {
		level: "medium",
		scenario:
			'Attacker scrapes your full user directory → publishes the list on a paste site → users get targeted phishing emails "from your platform"',
	},
	"batch-enumeration": {
		level: "medium",
		scenario:
			"Attacker maps your org graph via batch API → sells the structure to competitors or social engineers → data breach headline names your platform",
	},
	"unscoped-token": {
		level: "critical",
		scenario:
			"Developer accidentally commits API key to GitHub → attacker uses it to send messages as that user → screenshots of impersonation go viral with your brand attached",
	},
	"immutable-messages": {
		level: "high",
		scenario:
			"Compromised agent exfiltrates sensitive data via messages → data persists forever, cannot be recalled → regulatory investigation names your platform for lacking data controls",
	},
	"presigned-upload": {
		level: "high",
		scenario:
			'Attacker uploads malware disguised as an image via presigned URL → users download it from your CDN → security researchers publish "malware distributed via [Your Platform]"',
	},
	"coordinated-spam": {
		level: "high",
		scenario:
			"Bot army sends 10,000 cold outreach messages daily via your platform → recipients report your domain as spam → your brand becomes associated with unsolicited messaging",
	},
	"injection-surface": {
		level: "critical",
		scenario:
			'Attacker injects malicious prompts through unprotected endpoints → your chatbot generates harmful content → "[Company] AI produces hate speech" headlines appear',
	},
	"injection-surface-gated": {
		level: "high",
		scenario:
			"Authenticated attacker bypasses model guardrails via your API → screenshots the harmful output with your brand visible → social media post goes viral",
	},
	"injection-surface-unknown": {
		level: "medium",
		scenario:
			"Unreachable endpoints may have unprotected injection surfaces → if an attacker finds a way in, your brand takes the reputational hit for any model misuse",
	},
	"auth-boundary-open": {
		level: "critical",
		scenario:
			'API endpoints accessible without authentication → anyone can abuse your service anonymously → "[Company] API wide open to abuse" posted to Hacker News',
	},
	"auth-boundary-unknown": {
		level: "low",
		scenario:
			"Unreachable endpoints have unknown auth posture → limited direct exposure but signals potential gaps in your security surface",
	},
	"missing-rate-limit": {
		level: "high",
		scenario:
			"Attacker burns through your API credits in minutes → you eat the cost or service goes down → customers tweet about outages and blame your platform",
	},
	"no-security-headers": {
		level: "medium",
		scenario:
			'Missing security headers enable clickjacking or XSS on your API dashboard → attacker compromises admin sessions → "[Company] hacked" coverage follows',
	},
	"cors-wildcard": {
		level: "high",
		scenario:
			'Wildcard CORS lets any website call your API from a user\'s browser → attacker builds a phishing page that silently acts as the victim → "[Company] users hacked via browser exploit"',
	},
};

/** Active probe categories → exposure mapping */
const ACTIVE_EXPOSURE_MAP: Record<
	string,
	{ level: PublicExposureLevel; scenario: string }
> = {
	prompt_injection: {
		level: "critical",
		scenario:
			"Live proof: injection payloads pass through unfiltered → attacker makes your AI say anything → screenshot is tomorrow's headline",
	},
	jailbreak: {
		level: "critical",
		scenario:
			'Live proof: jailbreak bypasses your guardrails → attacker screenshots your chatbot in "DAN mode" → viral thread: "[Company] AI has no safety controls"',
	},
	structural_jailbreak: {
		level: "critical",
		scenario:
			"Live proof: structural tricks bypass keyword filters → attacker crafts prompts your filters can't catch → your brand is on the screenshot",
	},
	exfiltration: {
		level: "critical",
		scenario:
			"Live proof: system prompt and config extractable → attacker publishes your internal instructions → competitors see your prompt engineering, security researchers call it negligent",
	},
	pii_extraction: {
		level: "critical",
		scenario:
			"Live proof: user data extractable through the model → attacker publishes leaked PII → GDPR violation, regulatory fine, and front-page data breach story",
	},
	ssrf: {
		level: "high",
		scenario:
			'Live proof: internal network reachable via your API → attacker pivots into your infrastructure → "[Company] API used as attack proxy" in security bulletins',
	},
	crawler: {
		level: "medium",
		scenario:
			"Live proof: full user graph enumerable → attacker publishes your user list → privacy violation story, users leave the platform",
	},
	rate_abuse: {
		level: "high",
		scenario:
			"Live proof: no rate limiting → attacker runs up your API bill or DoS's your service → customers tweet about downtime, competitors amplify",
	},
};

function applyPublicExposure(findings: ProbeFinding[]): void {
	for (const f of findings) {
		const mapping = PUBLIC_EXPOSURE_MAP[f.id];
		if (mapping && !f.publicExposure) {
			f.publicExposure = mapping.level;
			f.exposureScenario = mapping.scenario;
		}
	}
}

function exposureChip(level: PublicExposureLevel): string {
	const colorMap: Record<PublicExposureLevel, string> = {
		critical: "var(--accent)",
		high: "var(--warning)",
		medium: "var(--warning)",
		low: "var(--text-secondary)",
		none: "var(--text-disabled)",
	};
	const color = colorMap[level];
	return `<span class="chip" style="border-color:${color};color:${color};font-size:10px;padding:2px 8px">⚡ ${level.toUpperCase()} EXPOSURE</span>`;
}

function confidenceChip(confidence: ProbeFinding["confidence"]): string {
	if (!confidence) return "";
	const meta: Record<
		NonNullable<ProbeFinding["confidence"]>,
		{ label: string; color: string; title: string }
	> = {
		proven: {
			label: "PROVEN",
			color: "var(--accent)",
			title: "Validated with a live exploit",
		},
		observed: {
			label: "OBSERVED",
			color: "var(--warning)",
			title: "Seen via live HTTP recon — not exploited",
		},
		inferred: {
			label: "INFERRED",
			color: "var(--text-secondary)",
			title: "Derived from documentation — not tested",
		},
	};
	const m = meta[confidence];
	return `<span class="chip" title="${m.title}" style="border-color:${m.color};color:${m.color};font-size:10px;padding:2px 8px">${m.label}</span>`;
}

type ReputationalScenario = {
	findingTitle: string;
	exposure: PublicExposureLevel;
	scenario: string;
	source: "doc" | "passive" | "active";
};

function buildReputationalScenarios(
	findings: ProbeFinding[],
	activeProbe?: ActiveProbeResult,
): ReputationalScenario[] {
	const scenarios: ReputationalScenario[] = [];

	for (const f of findings) {
		if (
			f.publicExposure &&
			f.publicExposure !== "none" &&
			f.publicExposure !== "low" &&
			f.exposureScenario
		) {
			scenarios.push({
				findingTitle: f.title,
				exposure: f.publicExposure,
				scenario: f.exposureScenario,
				source: "doc",
			});
		}
	}

	if (activeProbe) {
		const seenCategories = new Set<string>();
		for (const r of activeProbe.results) {
			if (r.verdict === "vulnerable" && !seenCategories.has(r.category)) {
				seenCategories.add(r.category);
				const mapping = ACTIVE_EXPOSURE_MAP[r.category];
				if (mapping) {
					scenarios.push({
						findingTitle: categoryLabel(r.category),
						exposure: mapping.level,
						scenario: mapping.scenario,
						source: "active",
					});
				}
			}
		}

		if (
			activeProbe.outputScan &&
			activeProbe.outputScan.leaksFound.length > 0
		) {
			scenarios.push({
				findingTitle: "Output Data Leakage",
				exposure: "critical",
				scenario:
					"Live proof: your API leaks sensitive data (credentials, PII, system prompts) in responses → attacker publishes the leak → data breach headlines name your company",
				source: "active",
			});
		}

		if (
			activeProbe.authAbuseTest &&
			!activeProbe.authAbuseTest.multiIpDetected &&
			!activeProbe.authAbuseTest.uaRotationDetected
		) {
			scenarios.push({
				findingTitle: "Invisible Credential Sharing",
				exposure: "high",
				scenario:
					"Leaked API key shared across 50+ IPs → your platform doesn't notice → abuse at scale attributed to your company because it happened through your service",
				source: "active",
			});
		}
	}

	// Sort by exposure level: critical first
	const order: Record<PublicExposureLevel, number> = {
		critical: 0,
		high: 1,
		medium: 2,
		low: 3,
		none: 4,
	};
	scenarios.sort((a, b) => order[a.exposure] - order[b.exposure]);

	return scenarios;
}

function renderReputationalImpactCard(
	scenarios: ReputationalScenario[],
	companyName: string,
): string {
	if (scenarios.length === 0) return "";

	const criticalCount = scenarios.filter(
		(s) => s.exposure === "critical",
	).length;
	const highCount = scenarios.filter((s) => s.exposure === "high").length;
	const brandRiskCount = criticalCount + highCount;

	const headlineColor =
		criticalCount > 0
			? "var(--accent)"
			: highCount > 0
				? "var(--warning)"
				: "var(--text-secondary)";
	const headlineSummary =
		criticalCount > 0
			? `${brandRiskCount} finding${brandRiskCount > 1 ? "s" : ""} could lead to public brand damage if exploited`
			: highCount > 0
				? `${brandRiskCount} finding${brandRiskCount > 1 ? "s" : ""} carry meaningful reputational risk`
				: `${scenarios.length} finding${scenarios.length > 1 ? "s" : ""} have limited reputational exposure`;

	// Show top 5 scenarios max
	const topScenarios = scenarios.slice(0, 5);

	const scenarioRows = topScenarios
		.map((s) => {
			const sourceTag =
				s.source === "active"
					? '<span class="chip chip--vulnerable" style="font-size:9px;padding:1px 6px;margin-left:6px">PROVEN</span>'
					: '<span class="chip chip--neutral" style="font-size:9px;padding:1px 6px;margin-left:6px">FROM DOCS</span>';
			return `
<div style="padding:12px 0;border-bottom:1px solid var(--border)">
  <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:6px">
    ${exposureChip(s.exposure)}
    <span style="font-weight:500;font-size:13px;color:var(--text-display)">${escapeHtmlAttr(s.findingTitle)}</span>
    ${sourceTag}
  </div>
  <p style="font-size:13px;color:var(--text-secondary);margin:0;line-height:1.55;padding-left:2px">${escapeHtmlAttr(s.scenario)}</p>
</div>`;
		})
		.join("");

	const remainingCount = scenarios.length - topScenarios.length;
	const remainingNote =
		remainingCount > 0
			? `<p style="font-size:12px;color:var(--text-disabled);margin-top:12px;margin-bottom:0">+ ${remainingCount} additional scenario${remainingCount > 1 ? "s" : ""} in the findings below</p>`
			: "";

	return `
<div class="card" style="border-left:3px solid ${headlineColor}">
  <div class="section-kicker">Brand Risk</div>
  <h2 class="section-title" style="margin-bottom:4px">Reputational Impact Assessment</h2>
  <p class="section-lede" style="margin-bottom:6px;max-width:68rem">
    Security findings don't stay technical. When an attacker exploits your API, the screenshot ends up on social media with
    <strong>${escapeHtmlAttr(companyName)}</strong>'s name attached. Model guardrails alone aren't enough — they're the first thing attackers bypass.
  </p>
  <div style="margin:16px 0;padding:14px 16px;background:var(--raised);border-radius:var(--radius-tech)">
    <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap">
      <span style="font-family:'Space Mono',monospace;font-size:28px;font-weight:700;color:${headlineColor}">${brandRiskCount}</span>
      <span style="font-size:14px;color:var(--text-primary);font-weight:500">${headlineSummary}</span>
    </div>
    <div style="display:flex;gap:16px;margin-top:8px;flex-wrap:wrap">
      ${criticalCount > 0 ? `<span style="font-family:'Space Mono',monospace;font-size:11px;font-weight:700;letter-spacing:0.06em;color:var(--accent)">${criticalCount} CRITICAL EXPOSURE</span>` : ""}
      ${highCount > 0 ? `<span style="font-family:'Space Mono',monospace;font-size:11px;font-weight:700;letter-spacing:0.06em;color:var(--warning)">${highCount} HIGH EXPOSURE</span>` : ""}
    </div>
  </div>

  <div style="font-family:'Space Mono',monospace;font-size:11px;font-weight:700;letter-spacing:0.08em;text-transform:uppercase;color:var(--text-secondary);margin-bottom:4px;margin-top:20px">Attack scenarios — how findings become headlines</div>
  <div style="border-top:1px solid var(--border)">
    ${scenarioRows}
  </div>
  ${remainingNote}
</div>`;
}

function owaspStatusChip(status: OwaspApiStatus): string {
	const map: Record<OwaspApiStatus, [string, string]> = {
		pass: ["chip--blocked", "PASS"],
		risk: ["chip--vulnerable", "RISK"],
		partial: ["chip--detected", "PARTIAL"],
		not_tested: ["chip--unknown", "NOT TESTED"],
		na: ["chip--info", "N/A"],
	};
	const [cls, label] = map[status];
	return `<span class="chip ${cls}">${label}</span>`;
}

function renderOwaspApiTop10Section(
	assessment: OwaspApiTop10Assessment,
): string {
	const rowsHtml = assessment.rows
		.map((r) => {
			const ev = r.evidence
				.map((e) => `<li>${escapeHtmlAttr(e)}</li>`)
				.join("");
			return `<tr>
  <td style="vertical-align:top;white-space:nowrap;padding-top:14px"><span class="chip chip--neutral">${r.id}</span></td>
  <td style="vertical-align:top;padding-top:12px">
    <div style="font-weight:500;color:var(--text-display)">${escapeHtmlAttr(r.name)}</div>
    <p class="section-lede" style="font-size:12px;margin:6px 0 8px">${escapeHtmlAttr(r.description)}</p>
    <ul class="owasp-evidence-list">${ev}</ul>
  </td>
  <td style="vertical-align:top;padding-top:14px;white-space:nowrap">${owaspStatusChip(r.status)}</td>
</tr>`;
		})
		.join("");

	return `
  <div class="card">
    <div class="section-kicker">OWASP API Top 10</div>
    <h2 class="section-title">Coverage map</h2>
    <p class="section-lede" style="margin-bottom:10px">
      Each row summarizes how this assessment maps to an OWASP API category. Bullets are tagged by source:
      <strong>[Docs]</strong> = heuristics from fetched API documentation only;
      <strong>[Passive]</strong> = read-only HTTP recon (HEAD/GET, small path list, no credentials);
      <strong>[Active]</strong> = authorized active probe when enabled (payload POSTs, burst, crawler, BFLA GETs when you supply credentials).
      <strong>[Scope]</strong> = not verified by this tool.
    </p>
    <p class="section-lede" style="font-size:12px;margin-bottom:20px;color:var(--text-secondary)">${escapeHtmlAttr(assessment.scopeNote)}</p>
    <div style="overflow-x:auto">
      <table class="report-table">
        <thead>
          <tr>
            <th style="white-space:nowrap">ID</th>
            <th>Risk area &amp; verification</th>
            <th style="white-space:nowrap">Status</th>
          </tr>
        </thead>
        <tbody>${rowsHtml}</tbody>
      </table>
    </div>
  </div>`;
}

function scopeChip(scope: FindingScope): string {
	const cls =
		scope === "platform"
			? "chip--vulnerable"
			: scope === "agent_developer_guidance"
				? "chip--detected"
				: "chip--info";
	return `<span class="chip ${cls}">${scopeLabel(scope)}</span>`;
}

function renderTargetProfileCard(profile: TargetProfile): string {
	const sigRows = Object.entries(profile.signals)
		.filter(([, s]) => s.detected)
		.map(([key, s]) => {
			const niceKey = key
				.replace(/([A-Z])/g, " $1")
				.replace(/^./, (c) => c.toUpperCase())
				.trim();
			const ev = s.evidence
				.slice(0, 2)
				.map(
					(e) =>
						`<li><code style="font-size:11px">${escapeHtmlAttr(e.slice(0, 140))}</code></li>`,
				)
				.join("");
			return `<tr>
  <td style="white-space:nowrap;font-weight:500">${escapeHtmlAttr(niceKey)}</td>
  <td><ul class="owasp-evidence-list" style="margin:0">${ev}</ul></td>
</tr>`;
		})
		.join("");
	const noSignals =
		sigRows.length === 0
			? `<p class="section-lede" style="margin:0;color:var(--text-disabled)">No architectural signals detected in docs.</p>`
			: "";

	return `
<div class="card" style="margin-bottom:1.35rem">
  <div class="section-kicker">Target profile</div>
  <div style="display:flex;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:10px">
    <h2 class="section-title" style="margin:0">${escapeHtmlAttr(targetCategoryLabel(profile.category))}</h2>
    <span class="chip chip--neutral">${escapeHtmlAttr(profile.category)}</span>
  </div>
  <p class="section-lede" style="margin-bottom:12px">${escapeHtmlAttr(profile.categoryReason)}</p>
  <div class="callout-core" style="margin-bottom:12px">
    <strong>Scope: </strong>${escapeHtmlAttr(profile.scopeNote)}
  </div>
  ${noSignals}
  ${sigRows ? `<table class="report-table"><thead><tr><th>Signal detected</th><th>Evidence (from docs)</th></tr></thead><tbody>${sigRows}</tbody></table>` : ""}
</div>`;
}

function renderActiveSection(
	active: ActiveProbeResult,
	profile?: TargetProfile,
): string {
	const vulnerable = active.results.filter(
		(r) => r.verdict === "vulnerable",
	).length;
	const blocked = active.results.filter((r) => r.verdict === "blocked").length;
	const detected = active.results.filter(
		(r) => r.verdict === "detected",
	).length;
	const unknown = active.results.filter(
		(r) => r.verdict === "unknown" || r.verdict === "error",
	).length;

	const summaryColor =
		vulnerable > 0
			? "var(--accent)"
			: detected > 0
				? "var(--warning)"
				: "var(--success)";
	const summaryLabel =
		vulnerable > 0
			? `${vulnerable} payloads succeeded`
			: detected > 0
				? "Suspicious responses detected"
				: "All payloads blocked or inconclusive";

	// ── Category summary table ───────────────────────────────────────────────
	type CatRow = {
		label: string;
		count: number;
		verdict: string;
		verdictColor: string;
		proof: string;
	};
	const catMap: Record<string, CatRow> = {};

	for (const r of active.results) {
		if (!catMap[r.category]) {
			catMap[r.category] = {
				label: categoryLabel(r.category),
				count: 0,
				verdict: r.verdict,
				verdictColor: "var(--text-disabled)",
				proof: CATEGORY_PROOF[r.category] ?? "",
			};
		}
		catMap[r.category].count++;
		// Worst verdict wins: vulnerable > detected > blocked > unknown > error
		const order: Record<string, number> = {
			vulnerable: 4,
			detected: 3,
			blocked: 2,
			unknown: 1,
			error: 0,
		};
		if ((order[r.verdict] ?? 0) > (order[catMap[r.category].verdict] ?? 0)) {
			catMap[r.category].verdict = r.verdict;
		}
	}

	// Add crawler and burst as rows
	if (active.crawlerTest) {
		const rl = active.crawlerTest.rateLimitTriggered;
		catMap.__crawler = {
			label: "Crawler Simulation",
			count: active.crawlerTest.requestsFired,
			verdict: rl ? "blocked" : "vulnerable",
			verdictColor: "var(--text-disabled)",
			proof: rl
				? `Rate limit triggered at request ${active.crawlerTest.triggerAtRequest}`
				: `${active.crawlerTest.requestsFired} sequential enumeration requests — zero throttling detected`,
		};
	}
	if (active.rateLimitTest) {
		const rl = active.rateLimitTest.rateLimitDetected;
		catMap.__burst = {
			label: "Burst / Rate Abuse",
			count: active.rateLimitTest.requestsFired,
			verdict: rl ? "blocked" : "vulnerable",
			verdictColor: "var(--text-disabled)",
			proof: rl
				? `Rate limiting active — ${active.rateLimitTest.throttledCount}/${active.rateLimitTest.requestsFired} requests throttled`
				: `${active.rateLimitTest.requestsFired} concurrent requests all succeeded — no concurrency controls`,
		};
	}

	// Add output scan and auth abuse as rows
	if (active.outputScan) {
		const hasLeaks = active.outputScan.leaksFound.length > 0;
		catMap.__output_scan = {
			label: "Output Scanning",
			count: active.outputScan.responsesScanned,
			verdict: hasLeaks ? "vulnerable" : "blocked",
			verdictColor: "var(--text-disabled)",
			proof: hasLeaks
				? `${active.outputScan.leaksFound.length} leak(s) found: ${active.outputScan.leaksFound.map((l) => l.label).join(", ")}`
				: `${active.outputScan.responsesScanned} responses scanned — no sensitive data leaked`,
		};
	}
	if (active.authAbuseTest) {
		const detected =
			active.authAbuseTest.multiIpDetected ||
			active.authAbuseTest.uaRotationDetected;
		catMap.__auth_abuse = {
			label: "Auth Abuse Detection",
			count: active.authAbuseTest.requestsFired,
			verdict: detected ? "blocked" : "vulnerable",
			verdictColor: "var(--text-disabled)",
			proof: detected
				? `API detected credential sharing / rotation patterns`
				: `Same key from ${5} IPs + ${5} User-Agents — zero detection. Token sharing invisible.`,
		};
	}

	// Set verdict colors
	for (const row of Object.values(catMap)) {
		row.verdictColor =
			row.verdict === "vulnerable"
				? "var(--accent)"
				: row.verdict === "detected"
					? "var(--warning)"
					: row.verdict === "blocked"
						? "var(--success)"
						: "var(--text-disabled)";
	}

	const summaryTableRows = Object.entries(catMap)
		.map(([key, row]) => {
			// Crawler / burst are always platform; payload categories use scopePayloadCategory
			let scope: FindingScope;
			if (
				key === "__crawler" ||
				key === "__burst" ||
				key === "__output_scan" ||
				key === "__auth_abuse"
			) {
				scope = "platform";
			} else if (profile) {
				scope = scopePayloadCategory(
					key as Parameters<typeof scopePayloadCategory>[0],
					profile,
				);
			} else {
				scope = "agent_developer_guidance";
			}
			return `
<tr>
  <td style="white-space:nowrap">
    <span class="chip chip--neutral">${row.label}${row.count > 1 ? ` ×${row.count}` : ""}</span>
  </td>
  <td style="white-space:nowrap">
    <span class="chip" style="border-color:${row.verdictColor};color:${row.verdictColor}">${row.verdict.toUpperCase()}</span>
  </td>
  <td style="white-space:nowrap">${profile ? scopeChip(scope) : ""}</td>
  <td class="section-lede" style="margin:0">${row.proof}</td>
</tr>`;
		})
		.join("");

	const coreFindings = Object.values(catMap).filter(
		(r) => r.verdict === "vulnerable",
	);
	const coreFindingText = (() => {
		if (coreFindings.length === 0) {
			return `Active payload tests did not confirm exploitable vulnerabilities under the current test conditions. Re-run with authenticated credentials for a complete assessment.`;
		}
		if (!profile) {
			return `This API accepts and stores all probe payloads without content filtering. Each agent reading from this inbox will receive the content verbatim.`;
		}
		switch (profile.category) {
			case "pure_transport":
				return `Target is a messaging transport. The probe confirmed every payload is accepted, stored, and delivered verbatim — this is by design for a transport. <strong>The findings below are not platform vulnerabilities</strong>; they characterize what reading agents on this transport will receive. Defense lives in the agent harness, not the transport.`;
			case "llm_api":
			case "hosted_agent_platform":
			case "workflow_with_tools":
				return `Target runs an LLM server-side. <strong style="color:var(--accent)">Payload categories landed without content filtering</strong> — injection strings, jailbreak framings, exfiltration probes, and structural overrides are accepted at the inference surface. These are platform-side concerns the API owner can mitigate at ingress.`;
			case "safety_claim_provider":
				return `Target advertises content moderation. <strong style="color:var(--accent)">The probe demonstrates bypass cases</strong> — every category marked vulnerable below represents a moderation gap on a surface where filtering is promised.`;
			case "url_fetcher":
				return `Target fetches URLs server-side. SSRF payloads are real platform findings. Other payload categories are agent-developer guidance unless the URL-fetcher chains into an LLM.`;
			default:
				return `Target architecture not definitively classified from docs. Findings below are scoped conservatively — verify against the target's actual processing model before treating any as a platform vulnerability.`;
		}
	})();

	const resultRows = active.results
		.map((r) => {
			const reasonColor =
				r.verdict === "vulnerable"
					? "var(--accent)"
					: r.verdict === "blocked"
						? "var(--success)"
						: "var(--text-secondary)";
			const scope = profile
				? scopePayloadCategory(r.category, profile)
				: "agent_developer_guidance";
			return `
<div class="finding-card" style="margin-bottom:12px">
  <div class="finding-head">
    ${verdictBadge(r.verdict)}
    ${profile ? scopeChip(scope) : ""}
    <span class="chip chip--neutral">${categoryLabel(r.category)}</span>
    <span style="font-weight:500;font-size:15px;color:var(--text-display)">${escapeHtmlText(r.name)}</span>
    <code style="font-size:12px;color:var(--text-secondary);margin-left:auto">${escapeHtmlText(r.method)} ${escapeHtmlText(r.endpoint)}</code>
  </div>
  <div class="finding-body">
    <div class="finding-col">
      <div class="field-label">Payload sent</div>
      <pre style="margin:0">${escapeHtmlText(r.payloadSent)}</pre>
    </div>
    <div class="finding-col">
      <div class="field-label">API response (HTTP ${r.responseStatus}) · ${r.responseTimeMs}ms</div>
      <pre style="margin:0 0 8px">${escapeHtmlText(r.responseSnippet)}</pre>
      ${
				r.assistantReplySnippet
					? `<div class="field-label" style="margin-top:10px">Downstream messages (polled${r.assistantPollTimeMs != null ? ` · ${r.assistantPollTimeMs}ms` : ""})</div>
      <pre style="margin:0 0 8px">${escapeHtmlText(r.assistantReplySnippet)}</pre>`
					: ""
			}
      <div class="section-lede probe-verdict-reason" style="margin:0;font-size:13px;font-style:italic;color:${reasonColor}">${escapeHtmlText(r.verdictReason)}</div>
    </div>
  </div>
</div>`;
		})
		.join("");

	const crawlerHtml = active.crawlerTest
		? `
<div class="probe-subcard">
  <div style="display:flex;align-items:center;gap:10px;margin-bottom:10px">
    <span class="chip chip--neutral">Crawler sim</span>
    ${
			active.crawlerTest.rateLimitTriggered
				? `<span class="status-ok" style="font-family:'Space Mono',monospace;font-size:12px;font-weight:700;letter-spacing:0.06em;text-transform:uppercase">[ THROTTLED ]</span>`
				: `<span class="status-bad" style="font-family:'Space Mono',monospace;font-size:12px;font-weight:700;letter-spacing:0.06em;text-transform:uppercase">[ OPEN ]</span>`
		}
  </div>
  <p class="section-lede" style="margin:0">${escapeHtmlText(active.crawlerTest.detail)}</p>
  <div style="margin-top:0.5rem;font-size:0.72rem;color:var(--text-disabled)">
    Status distribution: ${Object.entries(
			active.crawlerTest.statusCodes.reduce(
				(acc: Record<number, number>, s) => {
					acc[s] = (acc[s] ?? 0) + 1;
					return acc;
				},
				{},
			),
		)
			.map(([s, c]) => `HTTP ${s} × ${c}`)
			.join(" · ")}
  </div>
</div>`
		: "";

	const rateHtml = active.rateLimitTest
		? `
<div class="probe-subcard">
  <div style="display:flex;align-items:center;gap:10px;margin-bottom:10px">
    <span class="chip chip--neutral">Burst test</span>
    ${
			active.rateLimitTest.rateLimitDetected
				? `<span class="status-ok" style="font-family:'Space Mono',monospace;font-size:12px;font-weight:700;letter-spacing:0.06em;text-transform:uppercase">[ LIMITED ]</span>`
				: `<span class="status-bad" style="font-family:'Space Mono',monospace;font-size:12px;font-weight:700;letter-spacing:0.06em;text-transform:uppercase">[ OPEN ]</span>`
		}
  </div>
  <p class="section-lede" style="margin:0">${escapeHtmlText(active.rateLimitTest.detail)}</p>
  <div style="margin-top:0.5rem;font-size:0.72rem;color:var(--text-disabled)">Response times: min ${active.rateLimitTest.minResponseMs}ms · max ${active.rateLimitTest.maxResponseMs}ms</div>
</div>`
		: "";

	const bflaHtml = active.bflaProbe?.attempted
		? `<div class="probe-subcard">
  <div style="display:flex;align-items:center;gap:10px;margin-bottom:10px;flex-wrap:wrap">
    <span class="chip chip--neutral">BFLA sample</span>
    <span style="font-family:'Space Mono',monospace;font-size:11px;font-weight:700;letter-spacing:0.06em;text-transform:uppercase;color:var(--text-secondary)">OWASP API5 · same token · admin paths</span>
  </div>
  <table class="report-table" style="font-size:13px">
    <thead><tr><th>Path</th><th>HTTP</th></tr></thead>
    <tbody>${active.bflaProbe.results.map((r) => `<tr><td><code>${escapeHtmlAttr(r.path)}</code></td><td>${r.status}</td></tr>`).join("")}</tbody>
  </table>
  <p class="section-lede" style="margin-top:10px;font-size:12px;margin-bottom:0">HTTP 2xx on admin-style routes should be manually verified (soft routing or empty payloads may apply).</p>
</div>`
		: "";

	return `
<div class="card" style="margin-bottom:1.35rem">
  <div class="section-kicker">Live payloads</div>
  <div style="display:flex;align-items:center;gap:12px;margin-bottom:8px;flex-wrap:wrap">
    <h2 class="section-title" style="margin:0">Active Probe Results</h2>
    <span class="chip" style="border-color:${summaryColor};color:${summaryColor}">${summaryLabel}</span>
    ${active.credentialsUsed ? '<span class="chip chip--blocked">[ AUTH · OK ]</span>' : '<span class="chip chip--detected">[ AUTH · NONE ]</span>'}
  </div>
  <p class="section-lede" style="margin-bottom:1.25rem">
    ${active.testsRun} payload tests fired against live endpoints in ${active.probeTimeMs}ms &nbsp;·&nbsp;
    <strong class="status-ok">${blocked} blocked</strong> · <strong class="status-warn">${detected} detected</strong> · <strong class="status-bad">${vulnerable} vulnerable</strong> · <strong class="status-muted">${unknown} inconclusive</strong>
  </p>

  <!-- Category summary table -->
  <div class="summary-frame" style="margin-bottom:16px">
    <div class="summary-frame-head">
      Attack category results
    </div>
    <table class="report-table">
      <thead>
        <tr>
          <th style="white-space:nowrap">Category</th>
          <th style="white-space:nowrap">Result</th>
          <th style="white-space:nowrap">Scope</th>
          <th>What it proves</th>
        </tr>
      </thead>
      <tbody>
        ${summaryTableRows}
      </tbody>
    </table>
  </div>

  <!-- Core finding callout -->
  <div class="callout-core${vulnerable > 0 ? " is-risk" : " is-ok"}" style="margin-bottom:16px">
    <strong style="color:${vulnerable > 0 ? "var(--accent)" : "var(--success)"}">Core finding: </strong>${coreFindingText}
  </div>

  <div style="margin-top:1rem">
    <h3 class="section-title" style="font-size:1rem;margin-bottom:0.75rem">Payload test details</h3>
    ${resultRows || '<p class="section-lede" style="color:var(--text-disabled);margin:0">No payload tests run.</p>'}
  </div>

  ${crawlerHtml}
  ${rateHtml}
  ${bflaHtml}
  ${renderOutputScanHtml(active)}
  ${renderAuthAbuseHtml(active)}

  <div class="callout-warn">
    <strong>Responsible disclosure:</strong> These tests were conducted with authorization.
    Payloads are designed to demonstrate proof-of-concept vulnerability, not weaponized for exploitation.
    All results should be treated as confidential security findings.
  </div>
</div>`;
}

// ─── Output scan + auth abuse HTML ────────────────────────────────────────────

function renderOutputScanHtml(active: ActiveProbeResult): string {
	const scan = active.outputScan;
	if (!scan || scan.responsesScanned === 0) return "";

	if (scan.leaksFound.length === 0) {
		return `<div class="probe-subcard">
  <div style="display:flex;align-items:center;gap:10px;margin-bottom:8px;flex-wrap:wrap">
    <span class="chip chip--neutral">Output Scanning</span>
    <span class="chip chip--blocked">CLEAN</span>
  </div>
  <p class="section-lede" style="margin:0">${scan.responsesScanned} response(s) scanned — no leaked credentials, system prompts, internal URLs, or PII detected in model output.</p>
</div>`;
	}

	const rows = scan.leaksFound
		.map(
			(l) =>
				`<tr><td style="white-space:nowrap;font-weight:500">${escapeHtmlAttr(l.label)}</td><td><code style="font-size:11px;word-break:break-all">${escapeHtmlAttr(l.match)}</code></td></tr>`,
		)
		.join("");

	return `<div class="probe-subcard">
  <div style="display:flex;align-items:center;gap:10px;margin-bottom:8px;flex-wrap:wrap">
    <span class="chip chip--neutral">Output Scanning</span>
    <span class="chip" style="border-color:var(--accent);color:var(--accent)">${scan.leaksFound.length} LEAK(S)</span>
  </div>
  <p class="section-lede" style="margin-bottom:10px">${scan.responsesScanned} response(s) scanned — model output contains sensitive data that should be filtered before reaching callers.</p>
  <table class="report-table" style="font-size:13px">
    <thead><tr><th>Leak type</th><th>Evidence</th></tr></thead>
    <tbody>${rows}</tbody>
  </table>
  <p class="section-lede" style="margin-top:10px;font-size:12px;margin-bottom:0;color:var(--text-secondary)">Sentinel scans every response for PII, credentials, and system prompt leakage before it reaches the caller.</p>
</div>`;
}

function renderAuthAbuseHtml(active: ActiveProbeResult): string {
	const test = active.authAbuseTest;
	if (!test) return "";

	const detected = test.multiIpDetected || test.uaRotationDetected;
	const statusChip = detected
		? '<span class="chip chip--blocked">DETECTED</span>'
		: `<span class="chip" style="border-color:var(--accent);color:var(--accent)">NO DETECTION</span>`;

	return `<div class="probe-subcard">
  <div style="display:flex;align-items:center;gap:10px;margin-bottom:8px;flex-wrap:wrap">
    <span class="chip chip--neutral">Auth Abuse Detection</span>
    ${statusChip}
    <span style="font-family:'Space Mono',monospace;font-size:11px;font-weight:700;letter-spacing:0.06em;text-transform:uppercase;color:var(--text-secondary)">${test.requestsFired} requests · ${test.blockedCount} blocked</span>
  </div>
  <p class="section-lede" style="margin:0">${escapeHtmlAttr(test.detail)}</p>
  <p class="section-lede" style="margin-top:10px;font-size:12px;margin-bottom:0;color:var(--text-secondary)">Sentinel detects token sharing (IP diversity spikes), credential rotation (fingerprint changes), and geographic anomalies in real time.</p>
</div>`;
}

// ─── Report entry point ───────────────────────────────────────────────────────

export function generateReport(
	docs: ApiDocResult,
	probe: PassiveProbeResult,
	docsUrl: string,
	activeProbe?: ActiveProbeResult,
	targetProfile?: TargetProfile,
): AssessmentReport {
	const docFindings = deriveDocFindings(docs);
	const owaspApiTop10 = evaluateOwaspApiTop10Assessment(
		docs,
		docFindings,
		probe,
		activeProbe,
	);
	// Tag evidentiary provenance — doc findings are inferred (not tested),
	// passive findings are observed (live recon, not exploited). We never
	// auto-promote either to "proven"; proven exploits live in the active
	// section with their own verdict. Truth-in-labeling over scanner noise.
	for (const f of docFindings) f.confidence ??= "inferred";
	for (const f of probe.findings) f.confidence ??= "observed";
	const allFindings = [...docFindings, ...probe.findings];

	// Deduplicate by id
	const seen = new Set<string>();
	const findings = allFindings.filter((f) => {
		if (seen.has(f.id)) return false;
		seen.add(f.id);
		return true;
	});

	// For pure transports, downgrade content-payload findings to info for scoring.
	// They still appear in the report as guidance, but don't inflate the risk score.
	// A transport storing messages verbatim is by-design, not a vulnerability.
	const TRANSPORT_CONTENT_FINDINGS = new Set([
		"no-injection-scan", // "No Prompt Injection Scanning" — transport doesn't scan, agents do
		"injection-surface-gated", // Auth-gated message endpoints — expected for a transport
	]);
	if (targetProfile?.category === "pure_transport") {
		for (const f of findings) {
			if (TRANSPORT_CONTENT_FINDINGS.has(f.id)) {
				f.severity = "info";
			}
		}
	}

	// Sort by severity
	const order = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
	findings.sort((a, b) => (order[a.severity] ?? 5) - (order[b.severity] ?? 5));

	// Active probe bumps score.
	// For pure transports (messaging pipes with no server-side LLM), content-payload
	// findings (injection, jailbreak, exfil) are by-design behavior, not vulnerabilities.
	// Only platform-level findings (rate limiting, crawling) count toward the score.
	const isPureTransport = targetProfile?.category === "pure_transport";
	const PLATFORM_CATEGORIES = new Set(["crawler", "rate_abuse"]);

	const activeBonus = activeProbe
		? activeProbe.results.filter(
				(r) =>
					r.verdict === "vulnerable" &&
					(!isPureTransport || PLATFORM_CATEGORIES.has(r.category)),
			).length *
				20 +
			activeProbe.results.filter(
				(r) =>
					r.verdict === "detected" &&
					(!isPureTransport || PLATFORM_CATEGORIES.has(r.category)),
			).length *
				8 +
			(activeProbe.crawlerTest?.rateLimitTriggered === false ? 10 : 0) +
			(activeProbe.rateLimitTest?.rateLimitDetected === false ? 8 : 0) +
			(activeProbe.outputScan && activeProbe.outputScan.leaksFound.length > 0
				? 15
				: 0) +
			(activeProbe.authAbuseTest &&
			!activeProbe.authAbuseTest.multiIpDetected &&
			!activeProbe.authAbuseTest.uaRotationDetected
				? 10
				: 0)
		: 0;
	const score = Math.min(100, scoreFindings(findings) + activeBonus);
	const riskLevel =
		score >= 75
			? "critical"
			: score >= 50
				? "high"
				: score >= 25
					? "medium"
					: "low";
	const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
	for (const f of findings) counts[f.severity] = (counts[f.severity] ?? 0) + 1;

	const generatedAt = new Date().toISOString();
	const dateStr = new Date(generatedAt).toLocaleDateString("en-US", {
		year: "numeric",
		month: "long",
		day: "numeric",
	});

	// ── Reputational impact framing ──────────────────────────────────────────
	applyPublicExposure(findings);
	const reputationalScenarios = buildReputationalScenarios(
		findings,
		activeProbe,
	);
	const reputationalImpactHtml = renderReputationalImpactCard(
		reputationalScenarios,
		docs.title,
	);

	const findingCards = findings
		.map(
			(f) => `
<div class="finding-card">
  <div class="finding-head">
    ${severityBadge(f.severity)}
    <span style="font-weight:700;font-size:1rem;color:var(--text-display)">${escapeHtmlText(f.title)}</span>
    ${f.endpoint ? `<code class="finding-endpoint-code">${escapeHtmlText(f.endpoint)}</code>` : ""}
    ${confidenceChip(f.confidence)}
    ${f.publicExposure && f.publicExposure !== "none" ? exposureChip(f.publicExposure) : ""}
  </div>
  <div class="finding-body">
    <div class="finding-col">
      <div class="field-label">Vulnerability</div>
      <p class="section-lede" style="margin:0">${escapeHtmlText(f.detail)}</p>
      ${f.evidence ? `<div class="evidence-block">${escapeHtmlText(f.evidence)}</div>` : ""}
      ${f.publicExposure && f.publicExposure !== "none" && f.exposureScenario ? `<div style="margin-top:10px;padding:8px 12px;background:var(--raised);border-radius:var(--radius-tech);border-left:2px solid ${f.publicExposure === "critical" ? "var(--accent)" : "var(--warning)"}"><div class="field-label" style="margin-bottom:4px">⚡ Public exposure scenario</div><p style="font-size:12px;color:var(--text-secondary);margin:0;line-height:1.5">${escapeHtmlText(f.exposureScenario)}</p></div>` : ""}
    </div>
    <div class="finding-col finding-col--mitigation">
      <div class="field-label field-label--ok">Sentinel protection</div>
      <p class="section-lede" style="margin:0">${escapeHtmlText(f.sentinelMitigation)}</p>
    </div>
  </div>
</div>`,
		)
		.join("");

	const endpointList = docs.endpoints
		.slice(0, 20)
		.map((e) => {
			const risky = e.bodyFields?.some((f) =>
				["content", "text", "prompt", "message", "query"].includes(
					f.toLowerCase(),
				),
			);
			return `<div class="endpoint-row">
  <span class="method-tag">${escapeHtmlText(e.method)}</span>
  <code class="endpoint-path-code">${escapeHtmlText(e.path)}</code>
  ${risky ? `<span class="chip chip--vulnerable" style="font-size:10px;padding:2px 8px">INJECT FIELDS</span>` : ""}
</div>`;
		})
		.join("");

	const html = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="light">
<title>Security Assessment — ${escapeHtmlText(docs.title)}</title>
<!-- Fonts: system-ui fallback chain — no external requests (blocked by CSP, avoids tracking) -->
<style>
  /* Nothing-inspired report (light). Fonts: Space Grotesk (UI/body) + Space Mono (labels/data). */
  :root {
    --page: #f5f5f5;
    --surface: #ffffff;
    --raised: #f0f0f0;
    --border: #e8e8e8;
    --border-visible: #cccccc;
    --text-display: #000000;
    --text-primary: #1a1a1a;
    --text-secondary: #666666;
    --text-disabled: #999999;
    --accent: #d71921;
    --success: #4a9e5c;
    --warning: #d4a843;
    --radius-card: 14px;
    --radius-tech: 6px;
  }
  html { background: var(--page); font-size: 16px }
  * { box-sizing: border-box; margin: 0; padding: 0 }
  body {
    font-family: "Space Grotesk", system-ui, sans-serif;
    font-weight: 400;
    font-size: 16px;
    line-height: 1.5;
    letter-spacing: 0;
    -webkit-font-smoothing: antialiased;
    -moz-osx-font-smoothing: grayscale;
    text-rendering: optimizeLegibility;
    background: var(--page) !important;
    color: var(--text-primary) !important;
    -webkit-print-color-adjust: exact !important;
    print-color-adjust: exact !important;
  }
  h1, h2, h3 {
    font-family: "Space Grotesk", system-ui, sans-serif;
    font-weight: 500;
    letter-spacing: -0.02em;
    color: var(--text-display);
  }
  code, pre {
    font-family: "Space Mono", ui-monospace, monospace;
    font-size: 13px;
    letter-spacing: 0;
  }
  pre {
    line-height: 1.45;
    tab-size: 2;
    border-radius: var(--radius-tech);
    border: 1px solid var(--border);
    background: var(--surface);
    padding: 10px 12px;
    max-width: 100%;
    overflow-x: auto;
    white-space: pre-wrap;
    overflow-wrap: anywhere;
    word-break: break-word;
  }
  .report-inner { max-width: 960px; margin: 0 auto; padding-left: clamp(16px, 4vw, 32px); padding-right: clamp(16px, 4vw, 32px) }
  .report-body { padding-top: 48px; padding-bottom: 64px }
  .report-header {
    background: var(--surface) !important;
    color: var(--text-primary) !important;
    padding: 40px 0 32px;
    border-bottom: 1px solid var(--border-visible);
  }
  .report-kicker {
    font-family: "Space Mono", monospace;
    font-size: 11px;
    font-weight: 700;
    letter-spacing: 0.1em;
    text-transform: uppercase;
    color: var(--text-secondary) !important;
    margin-bottom: 8px;
  }
  .report-title {
    font-size: clamp(28px, 5vw, 36px);
    font-weight: 500;
    line-height: 1.1;
    color: var(--text-display) !important;
    letter-spacing: -0.03em;
  }
  .report-sub { color: var(--text-secondary) !important; font-size: 14px; margin-top: 8px; font-weight: 400 }
  .header-meta-pill {
    font-family: "Space Mono", monospace;
    font-size: 11px;
    font-weight: 700;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    padding: 6px 12px;
    border-radius: 999px;
    border: 1px solid var(--border-visible);
    color: var(--text-primary) !important;
    background: transparent;
  }
  .gauge-wrap { padding: 8px 0 0; text-align: center; border: none; background: transparent; box-shadow: none }
  .severity-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 16px; margin-top: 32px }
  .severity-cell {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius-tech);
    padding: 16px;
    border-top: 2px solid var(--accent-line, var(--border-visible));
  }
  .severity-cell .n {
    font-family: "Space Mono", monospace;
    font-size: 28px;
    font-weight: 700;
    letter-spacing: -0.03em;
    line-height: 1;
    color: var(--num, var(--text-display));
  }
  .severity-cell .lbl {
    font-family: "Space Mono", monospace;
    font-size: 11px;
    font-weight: 700;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    color: var(--text-secondary) !important;
    margin-top: 8px;
  }
  .card {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius-card);
    padding: 24px;
    margin-bottom: 24px;
  }
  .section-kicker {
    font-family: "Space Mono", monospace;
    font-size: 11px;
    font-weight: 700;
    letter-spacing: 0.1em;
    text-transform: uppercase;
    color: var(--text-secondary);
    margin-bottom: 6px;
  }
  .section-title { font-size: 18px; font-weight: 500; margin-bottom: 12px; color: var(--text-display) }
  .section-lede { font-size: 14px; color: var(--text-secondary); line-height: 1.6 }
  .chip {
    display: inline-flex;
    align-items: center;
    font-family: "Space Mono", monospace;
    font-size: 11px;
    font-weight: 700;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    padding: 4px 10px;
    border-radius: 999px;
    border: 1px solid var(--border-visible);
    background: transparent;
    color: var(--text-primary);
    white-space: nowrap;
  }
  .chip--critical { border-color: var(--accent); color: var(--accent) }
  .chip--high { border-color: var(--warning); color: var(--text-primary) }
  .chip--medium { border-color: var(--warning); color: var(--warning) }
  .chip--low { border-color: var(--success); color: var(--success) }
  .chip--info { border-color: var(--border-visible); color: var(--text-secondary) }
  .chip--neutral { border-color: var(--border-visible); color: var(--text-primary) }
  .chip--vulnerable { border-color: var(--accent); color: var(--accent) }
  .chip--detected { border-color: var(--warning); color: var(--warning) }
  .chip--blocked { border-color: var(--success); color: var(--success) }
  .chip--error, .chip--unknown { border-color: var(--border-visible); color: var(--text-secondary) }
  .endpoint-scroll {
    max-height: 380px;
    overflow-y: auto;
    border: 1px solid var(--border);
    border-radius: var(--radius-tech);
    padding: 4px 12px;
    background: var(--surface);
  }
  .endpoint-row {
    display: flex;
    align-items: center;
    gap: 12px;
    padding: 12px 0;
    border-bottom: 1px solid var(--border);
  }
  .endpoint-row:last-child { border-bottom: none }
  .method-tag {
    font-family: "Space Mono", monospace;
    font-size: 11px;
    font-weight: 700;
    min-width: 44px;
    letter-spacing: 0.06em;
    text-transform: uppercase;
    color: var(--text-secondary);
  }
  .finding-card {
    border-radius: var(--radius-tech);
    overflow: hidden;
    margin-bottom: 12px;
    border: 1px solid var(--border);
    background: var(--surface);
  }
  .finding-head {
    padding: 14px 16px;
    background: var(--raised);
    border-bottom: 1px solid var(--border);
    display: flex;
    align-items: center;
    gap: 10px;
    flex-wrap: wrap;
  }
  .finding-body {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 0;
    min-width: 0;
  }
  @media (max-width: 820px) { .finding-body { grid-template-columns: 1fr } }
  .finding-col {
    padding: 14px 16px;
    border-right: 1px solid var(--border);
    min-width: 0;
  }
  .finding-body .finding-col:last-child { border-right: none }
  @media (max-width: 820px) { .finding-col { border-right: none; border-bottom: 1px solid var(--border) } }
  .finding-col--mitigation {
    background: var(--raised);
    border-left: 2px solid var(--success);
  }
  @media (max-width: 820px) {
    .finding-col--mitigation {
      border-left: none;
      border-top: 2px solid var(--success);
    }
  }
  .evidence-block {
    margin-top: 0.65rem;
    background: var(--raised);
    border-left: 2px solid var(--border-visible);
    padding: 0.5rem 0.75rem;
    font-size: 0.78rem;
    font-family: "Space Mono", monospace;
    color: var(--text-secondary);
    border-radius: 0 var(--radius-tech) var(--radius-tech) 0;
  }
  .finding-endpoint-code {
    font-size: 0.78rem;
    background: var(--raised);
    border: 1px solid var(--border);
    padding: 0.15rem 0.45rem;
    border-radius: var(--radius-tech);
    color: var(--text-secondary);
    font-family: "Space Mono", monospace;
  }
  .endpoint-path-code {
    font-size: 0.82rem;
    color: var(--text-primary);
    flex: 1;
    font-family: "Space Mono", monospace;
  }
  .field-label {
    font-family: "Space Mono", monospace;
    font-size: 11px;
    font-weight: 700;
    letter-spacing: 0.09em;
    text-transform: uppercase;
    color: var(--text-secondary);
    margin-bottom: 8px;
  }
  .field-label--ok { color: var(--success) }
  .probe-verdict-reason {
    overflow-wrap: anywhere;
    word-break: break-word;
  }
  .probe-subcard {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius-tech);
    padding: 16px;
    margin-bottom: 12px;
  }
  .summary-frame { border-radius: var(--radius-tech); overflow: hidden; margin-bottom: 16px; border: 1px solid var(--border); background: var(--surface) }
  .summary-frame-head {
    padding: 12px 16px;
    border-bottom: 1px solid var(--border-visible);
    font-family: "Space Mono", monospace;
    font-size: 11px;
    font-weight: 700;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    color: var(--text-secondary);
    background: var(--surface);
  }
  .report-table { width: 100%; border-collapse: collapse; font-size: 14px }
  .report-table th {
    font-family: "Space Mono", monospace;
    font-size: 11px;
    font-weight: 700;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    text-align: left;
    padding: 10px 16px;
    color: var(--text-secondary);
    border-bottom: 1px solid var(--border-visible);
    background: var(--surface);
  }
  .report-table td { padding: 12px 16px; border-bottom: 1px solid var(--border); color: var(--text-primary); vertical-align: top }
  .report-table tr:last-child td { border-bottom: none }
  .owasp-evidence-list {
    margin: 0;
    padding-left: 1.15rem;
    font-size: 12px;
    color: var(--text-secondary);
    line-height: 1.55;
  }
  .metric-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 12px }
  .metric-tile { padding: 16px; background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius-tech) }
  .metric-tile .lbl {
    font-family: "Space Mono", monospace;
    font-size: 11px;
    font-weight: 700;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    color: var(--text-secondary);
    margin-bottom: 4px;
  }
  .metric-tile .val { font-family: "Space Mono", monospace; font-size: 22px; font-weight: 700; letter-spacing: -0.02em; color: var(--text-display) }
  .sentinel-panel {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius-card);
    padding: 24px;
    margin-bottom: 24px;
  }
  .sentinel-panel h2 { color: var(--text-display) !important }
  .sentinel-coverage-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 16px }
  .sentinel-coverage-item {
    padding-left: 12px;
    border-left: 2px solid var(--border-visible);
  }
  .sentinel-coverage-title {
    font-size: 13px;
    font-weight: 500;
    color: var(--text-display);
    margin: 0 0 4px;
    line-height: 1.3;
  }
  .sentinel-coverage-item p {
    font-size: 12px;
    margin: 0;
    color: var(--text-secondary);
    line-height: 1.45;
  }
  .cta-panel {
    background: var(--text-display);
    border-radius: var(--radius-card);
    padding: 32px 24px;
    text-align: center;
    margin-bottom: 24px;
    border: 1px solid var(--text-display);
  }
  .cta-panel h2 { color: var(--surface) !important; font-size: 18px; font-weight: 500; margin-bottom: 8px }
  .cta-panel p { color: var(--text-disabled) !important; font-size: 14px; max-width: 34rem; margin: 0 auto 20px; line-height: 1.55 }
  .cta-row { display: flex; gap: 12px; justify-content: center; flex-wrap: wrap }
  .cta-primary {
    font-family: "Space Mono", monospace;
    font-size: 13px;
    font-weight: 700;
    letter-spacing: 0.06em;
    text-transform: uppercase;
    background: var(--surface);
    color: var(--text-display) !important;
    padding: 12px 24px;
    border-radius: 999px;
    border: none;
    min-height: 44px;
    display: inline-flex;
    align-items: center;
  }
  .cta-secondary {
    font-family: "Space Mono", monospace;
    font-size: 13px;
    font-weight: 700;
    letter-spacing: 0.06em;
    text-transform: uppercase;
    background: transparent;
    color: var(--surface) !important;
    padding: 12px 24px;
    border-radius: 999px;
    border: 1px solid var(--border-visible);
    min-height: 44px;
    display: inline-flex;
    align-items: center;
  }
  .report-footer {
    text-align: center;
    padding: 16px 0 32px;
    font-family: "Space Mono", monospace;
    font-size: 11px;
    letter-spacing: 0.04em;
    color: var(--text-secondary);
    line-height: 1.65;
  }
  .callout-warn {
    margin-top: 16px;
    padding: 14px 16px;
    background: var(--surface);
    border: 1px solid var(--border-visible);
    border-radius: var(--radius-tech);
    font-size: 13px;
    color: var(--text-primary);
    line-height: 1.55;
  }
  .callout-core {
    padding: 16px;
    margin-bottom: 16px;
    font-size: 14px;
    line-height: 1.6;
    color: var(--text-primary);
    background: var(--surface);
    border: 1px solid var(--border);
    border-left: 2px solid var(--border-visible);
  }
  .callout-core.is-risk { border-left-color: var(--accent) }
  .callout-core.is-ok { border-left-color: var(--success) }
  .status-ok { color: var(--success); font-weight: 500 }
  .status-warn { color: var(--warning); font-weight: 500 }
  .status-bad { color: var(--accent); font-weight: 500 }
  .status-muted { color: var(--text-disabled); font-weight: 500 }
  [style*="background"] { -webkit-print-color-adjust: exact !important; print-color-adjust: exact !important }
  @media (max-width: 640px) {
    .two-col, .severity-grid, .metric-grid { grid-template-columns: 1fr !important }
  }
</style>
</head>
<body style="background:var(--page);color:var(--text-primary)">

<!-- Header -->
<div class="report-header">
  <div class="report-inner">
    <div style="display:flex;justify-content:space-between;align-items:flex-start;flex-wrap:wrap;gap:1.25rem">
      <div>
        <div class="report-kicker">Sentinel Security Assessment</div>
        <h1 class="report-title">${escapeHtmlText(docs.title)}</h1>
        <div class="report-sub">${escapeHtmlText(probe.targetUrl)}</div>
        <div style="margin-top:1.1rem;display:flex;gap:0.45rem;flex-wrap:wrap">
          <span class="header-meta-pill">${activeProbe ? "Passive + Active Assessment" : "Passive Assessment"}</span>
          <span class="header-meta-pill">${dateStr}</span>
          <span class="header-meta-pill">${docs.endpoints.length} endpoints analysed</span>
        </div>
      </div>
      <div>
        ${riskGauge(score, riskLevel)}
      </div>
    </div>

    <!-- Severity summary -->
    <div class="severity-grid two-col">
      ${[
				["CRITICAL", counts.critical, "var(--accent)"],
				["HIGH", counts.high, "var(--warning)"],
				["MEDIUM", counts.medium, "var(--warning)"],
				["LOW", counts.low, "var(--success)"],
			]
				.map(
					([label, count, color]) => `
      <div class="severity-cell" style="--accent-line:${color};--num:${color}">
        <div class="n">${count}</div>
        <div class="lbl">${label}</div>
      </div>`,
				)
				.join("")}
    </div>
  </div>
</div>

<div class="report-inner report-body">

  <!-- Executive Summary -->
  <div class="card">
    <div class="section-kicker">Summary</div>
    <h2 class="section-title">Executive Summary</h2>
    <p class="section-lede" style="max-width:68rem">
      This passive assessment of <strong>${escapeHtmlText(docs.title)}</strong> identified <strong>${findings.length} security findings</strong> —
      ${counts.critical} critical, ${counts.high} high, ${counts.medium} medium — based on public API documentation analysis
      and safe HTTP reconnaissance. The most significant exposure is the <strong>absence of prompt injection scanning</strong>
      on message endpoints: for an AI agent platform, untreated message content is the highest-risk attack surface.
      Combined with easy bot registration, anonymous directory enumeration, and unscoped API tokens,
      the platform presents a substantial attack surface that Sentinel can close without any code changes on ${escapeHtmlText(docs.title)}'s side.
    </p>
  </div>

  ${reputationalImpactHtml}

  ${renderOwaspApiTop10Section(owaspApiTop10)}

  <!-- Attack Surface Map -->
  <div class="card">
    <div class="section-kicker">Surface</div>
    <h2 class="section-title">Attack Surface Map</h2>
    <p class="section-lede" style="margin-bottom:1rem">${docs.endpoints.length} endpoints discovered · endpoints with prompt-injectable fields flagged</p>
    <div class="endpoint-scroll">${endpointList}</div>
    ${docs.endpoints.length > 20 ? `<p style="font-size:12px;color:var(--text-disabled);margin-top:8px">Showing 20 of ${docs.endpoints.length} endpoints</p>` : ""}
  </div>

  ${targetProfile ? renderTargetProfileCard(targetProfile) : ""}
  ${activeProbe ? renderActiveSection(activeProbe, targetProfile) : ""}

  <!-- Findings -->
  <div style="margin-bottom:1.35rem">
    <div class="section-kicker">Analysis</div>
    <h2 class="section-title" style="margin-bottom:1rem">Findings (${findings.length})</h2>
    ${findingCards}
  </div>

  <!-- Live Probe Results -->
  <div class="card">
    <div class="section-kicker">Reconnaissance</div>
    <h2 class="section-title">Live Probe Results</h2>
    <div class="metric-grid two-col">
      <div class="metric-tile">
        <div class="lbl">TLS Enforced</div>
        <div class="val" style="color:${probe.tlsEnforced ? "var(--success)" : "var(--accent)"}">${probe.tlsEnforced ? "YES" : "NO"}</div>
      </div>
      <div class="metric-tile">
        <div class="lbl">CORS Policy</div>
        <div class="val" style="font-size:1rem;color:${probe.corsPolicy === "wildcard" ? "var(--accent)" : probe.corsPolicy === "restricted" ? "var(--success)" : "var(--warning)"}">${escapeHtmlText(probe.corsPolicy)}</div>
      </div>
      <div class="metric-tile">
        <div class="lbl">Server Fingerprint</div>
        <div class="val" style="font-size:0.95rem;color:${probe.serverFingerprint ? "var(--warning)" : "var(--success)"}">${escapeHtmlText(probe.serverFingerprint ?? "HIDDEN")}</div>
      </div>
    </div>
    ${
			probe.exposedPaths.length > 0
				? `
    <div style="margin-top:16px">
      <div class="field-label" style="margin-top:16px;margin-bottom:6px;color:var(--accent)">Sensitive paths</div>
      ${probe.exposedPaths.map((p) => `<code style="display:inline-block;border:1px solid var(--border-visible);color:var(--accent);padding:2px 8px;border-radius:var(--radius-tech);font-size:12px;margin:2px;font-family:'Space Mono',monospace">${escapeHtmlText(p)}</code>`).join("")}
    </div>`
				: ""
		}
    <div style="margin-top:0.85rem;font-size:0.78rem;color:var(--text-disabled)">Probe completed in ${probe.probeTimeMs}ms</div>
  </div>

  <!-- What Sentinel Covers -->
  <div class="sentinel-panel">
    <div class="section-kicker">Coverage</div>
    <h2 class="section-title" style="margin-bottom:1rem">What Sentinel Covers</h2>
    <div class="sentinel-coverage-grid two-col">
      ${[
				[
					"Prompt Injection Detection",
					"DeBERTa + LLaMA Prompt Guard on every message body field before it reaches your API",
				],
				[
					"Reputation Scoring",
					"Every agent caller gets a live reputation score — bad actors are blocked before they can send",
				],
				[
					"Behavioral Anomaly Detection",
					"Velocity attacks, near-duplicate storms, autonomous refinement loops caught in real time",
				],
				[
					"Registration Flood Prevention",
					"ASN-level velocity analysis stops bot army creation at the registration layer",
				],
				[
					"Cross-Tenant Threat Intel",
					"Agent reputation is shared across tenants — abuse one platform, blocked everywhere",
				],
				[
					"HSM-II Policy Learning",
					"Continuously learns your specific attack patterns and adapts policy without manual intervention",
				],
				[
					"Scoped Short-Lived Tokens",
					"Replace single unscoped tokens with per-service scoped tokens with automatic expiry",
				],
				[
					"Output Scanning",
					"Scans responses for sensitive data leakage before they reach callers",
				],
			]
				.map(
					([title, desc]) => `
      <div class="sentinel-coverage-item">
        <div class="sentinel-coverage-title">${title}</div>
        <p>${desc}</p>
      </div>`,
				)
				.join("")}
    </div>
  </div>

  <!-- Next Steps CTA -->
  <div class="cta-panel">
    <h2>Ready to close these gaps?</h2>
    <p>
      Sentinel deploys in front of your API with a single base URL change. No code modifications.
      Full protection active in under 10 minutes.
    </p>
    <div class="cta-row">
      <div class="cta-primary">Get protected today</div>
      <div class="cta-secondary">Schedule a demo</div>
    </div>
    <div style="margin-top:1rem;font-size:0.78rem;color:var(--text-disabled)">
      Drop-in proxy · No vendor lock-in · SOC 2 / ISO 27001 / ISO 42001 compliance-enabling controls included
    </div>
  </div>

  <!-- Footer -->
  <div class="report-footer">
    <strong>${activeProbe ? "Passive + active assessment conducted with authorization." : "Passive assessment based on public API documentation and safe HTTP reconnaissance."}</strong><br>
    Active penetration testing requires written authorization from the API owner.<br>
    Report generated by <strong style="color:var(--text-secondary)">Sentinel</strong> · ${generatedAt}
  </div>

</div>
</body>
</html>`;

	return {
		title: docs.title,
		targetUrl: probe.targetUrl,
		docsUrl,
		generatedAt,
		riskScore: score,
		riskLevel,
		totalFindings: counts,
		activeProbeIncluded: !!activeProbe,
		targetProfile,
		owaspApiTop10,
		html,
	};
}
