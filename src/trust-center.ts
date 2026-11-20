/**
 * trust-center.ts — Per-tenant trust center data aggregator.
 *
 * Pulls from every live Sentinel data source and produces two outputs:
 *   1. TrustCenterData  — public-safe JSON, embeddable in a trust portal page
 *   2. TrustCenterReport — full internal report with compliance gaps and
 *      remediation steps, for admin/sales use
 *
 * Compliance mapping logic: each Sentinel control is mapped to the framework
 * controls it satisfies. The tenant never needs to know what "SOC 2 CC6.8"
 * means — they just see "Injection detection → covers these requirements."
 */

import { tenantBanditStates } from "./bandit-store.js";
import {
	iso42001ReadinessStatus,
	listComplianceAuditEvents,
	verifyComplianceAuditLog,
} from "./compliance.js";
import { recentEventsList } from "./observability.js";
import { getProxyClientAuthoritative } from "./proxy-store.js";
import { resolveTenantPolicy } from "./tenant-policy.js";

// ─── Framework control mappings ───────────────────────────────────────────────

type FrameworkControl = {
	framework: string;
	controlId: string;
	description: string;
};

const CONTROL_MAP: Record<string, FrameworkControl[]> = {
	injection_detection: [
		{
			framework: "SOC 2",
			controlId: "CC6.8",
			description: "Malicious software and unauthorized code prevention",
		},
		{
			framework: "ISO 27001",
			controlId: "A.8.23",
			description: "Web filtering and protective monitoring",
		},
		{ framework: "CIS", controlId: "CIS-10", description: "Malware defenses" },
		{
			framework: "ISO 42001",
			controlId: "6.1.2",
			description: "AI risk treatment — input validation controls",
		},
	],
	reputation_blocking: [
		{
			framework: "SOC 2",
			controlId: "CC6.1",
			description: "Logical and physical access controls",
		},
		{
			framework: "SOC 2",
			controlId: "CC6.6",
			description: "Unauthorized access prevention via network controls",
		},
		{
			framework: "ISO 27001",
			controlId: "A.5.15",
			description: "Access control policy",
		},
		{
			framework: "ISO 27001",
			controlId: "A.8.18",
			description: "Use of privileged utility programs",
		},
		{
			framework: "CIS",
			controlId: "CIS-6",
			description: "Access control management",
		},
	],
	challenge_mode: [
		{
			framework: "SOC 2",
			controlId: "CC7.2",
			description: "Monitoring for anomalies and security events",
		},
		{
			framework: "ISO 27001",
			controlId: "A.8.16",
			description: "Monitoring activities",
		},
		{
			framework: "ISO 42001",
			controlId: "9.1",
			description: "Monitoring, measurement, analysis and evaluation",
		},
	],
	rate_limiting: [
		{
			framework: "SOC 2",
			controlId: "A1.1",
			description: "Capacity and availability management",
		},
		{
			framework: "ISO 27001",
			controlId: "A.8.6",
			description: "Capacity management",
		},
		{
			framework: "CIS",
			controlId: "CIS-13",
			description: "Network monitoring and defense",
		},
		{
			framework: "HIPAA",
			controlId: "164.312(a)(1)",
			description: "Access control — technical safeguards",
		},
	],
	audit_trail: [
		{
			framework: "SOC 2",
			controlId: "CC4.1",
			description: "COSO — monitoring of controls",
		},
		{
			framework: "SOC 2",
			controlId: "CC7.3",
			description: "Incident identification via logs",
		},
		{ framework: "ISO 27001", controlId: "A.8.15", description: "Logging" },
		{
			framework: "HIPAA",
			controlId: "164.312(b)",
			description: "Audit controls",
		},
		{
			framework: "GDPR",
			controlId: "Art. 5(2)",
			description: "Accountability — demonstrate compliance",
		},
		{
			framework: "ISO 42001",
			controlId: "8.4",
			description: "AI system logging and traceability",
		},
	],
	policy_version_control: [
		{
			framework: "SOC 2",
			controlId: "CC8.1",
			description: "Change management controls",
		},
		{
			framework: "ISO 27001",
			controlId: "A.8.9",
			description: "Configuration management",
		},
		{
			framework: "ISO 42001",
			controlId: "8.5",
			description: "AI system change management",
		},
	],
	behavioral_anomaly: [
		{
			framework: "SOC 2",
			controlId: "CC7.1",
			description: "Detection and monitoring of vulnerabilities",
		},
		{
			framework: "ISO 27001",
			controlId: "A.8.16",
			description: "Monitoring activities",
		},
		{
			framework: "CIS",
			controlId: "CIS-8",
			description: "Audit log management",
		},
		{
			framework: "ISO 42001",
			controlId: "6.1.2",
			description: "AI risk treatment — behavioral controls",
		},
	],
	scoped_tokens: [
		{
			framework: "SOC 2",
			controlId: "CC6.3",
			description: "User registration and de-registration",
		},
		{
			framework: "ISO 27001",
			controlId: "A.8.2",
			description: "Privileged access rights",
		},
		{
			framework: "HIPAA",
			controlId: "164.312(a)(2)(i)",
			description: "Unique user identification",
		},
	],
	secure_mode: [
		{
			framework: "SOC 2",
			controlId: "CC6.2",
			description: "User authentication",
		},
		{
			framework: "ISO 27001",
			controlId: "A.8.5",
			description: "Secure authentication",
		},
		{
			framework: "HIPAA",
			controlId: "164.312(d)",
			description: "Person or entity authentication",
		},
	],
	data_minimization: [
		{
			framework: "GDPR",
			controlId: "Art. 5(1)(c)",
			description: "Data minimization principle",
		},
		{
			framework: "HIPAA",
			controlId: "164.514(b)",
			description: "Minimum necessary standard",
		},
		{
			framework: "ISO 27001",
			controlId: "A.5.34",
			description: "Privacy and protection of PII",
		},
	],
	surcharge_deterrence: [
		{
			framework: "SOC 2",
			controlId: "CC6.7",
			description: "Transmission and disclosure controls",
		},
		{
			framework: "ISO 42001",
			controlId: "6.1.2",
			description: "AI risk treatment — economic deterrence controls",
		},
	],
};

// ─── Types ────────────────────────────────────────────────────────────────────

export type ControlStatus = {
	id: string;
	name: string;
	description: string;
	status: "active" | "inactive" | "partial";
	category:
		| "access-control"
		| "threat-detection"
		| "monitoring"
		| "data-protection"
		| "incident-response"
		| "change-management";
	frameworks: FrameworkControl[];
};

export type FrameworkCoverage = {
	framework: string;
	status: "covered" | "partial" | "not-covered";
	coveredControls: string[];
	gaps: string[];
};

export type TrustGap = {
	severity: "critical" | "high" | "medium" | "low";
	control: string;
	issue: string;
	remediation: string;
};

export type TrustCenterData = {
	clientId: string;
	companyName: string;
	generatedAt: string;
	poweredBy: "Sentinel";
	overallStatus: "protected" | "partial" | "at-risk";
	controls: ControlStatus[];
	frameworks: FrameworkCoverage[];
	metrics: {
		threatsBlockedLast30d: number;
		injectionAttemptsLast30d: number;
		reputationBlocksLast30d: number;
		policyLastUpdated: string | null;
		auditEventsLast30d: number;
		auditChainIntact: boolean;
	};
	callerReputation: {
		trusted: number;
		questionable: number;
		risky: number;
		flagged: number;
	};
};

function escapeHtml(value: string): string {
	return value.replace(/[&<>"']/g, (ch) => {
		switch (ch) {
			case "&":
				return "&amp;";
			case "<":
				return "&lt;";
			case ">":
				return "&gt;";
			case '"':
				return "&quot;";
			case "'":
				return "&#39;";
			default:
				return ch;
		}
	});
}

export type TrustCenterReport = TrustCenterData & {
	gaps: TrustGap[];
	iso42001Readiness: Awaited<ReturnType<typeof iso42001ReadinessStatus>>;
	banditConvergence: {
		tier: string;
		totalPulls: number;
		converged: boolean;
	}[];
	auditSample: {
		at: string;
		type: string;
		actor: string;
		summary: string;
	}[];
	recommendations: string[];
};

// ─── Core aggregator ──────────────────────────────────────────────────────────

export async function buildTrustCenterData(
	clientId: string,
): Promise<TrustCenterData | null> {
	const client = await getProxyClientAuthoritative(clientId);
	if (!client) return null;

	const policy = resolveTenantPolicy(client);
	const events = recentEventsList(500).filter((e) => e.clientId === clientId);
	const [allAuditEvents, auditChain] = await Promise.all([
		listComplianceAuditEvents(200),
		verifyComplianceAuditLog(),
	]);
	const auditEvents = allAuditEvents.filter((e) => e.clientId === clientId);

	const thirtyDaysAgo = Date.now() - 30 * 24 * 60 * 60 * 1_000;
	const recentEvents = events.filter(
		(e) => new Date(e.at).getTime() > thirtyDaysAgo,
	);

	// ── Control activation ────────────────────────────────────────────────────

	const injectionActive = policy.blockOnInjection && !policy.observeOnly;
	const reputationBlockActive = policy.mode === "block" && !policy.observeOnly;
	const challengeActive = policy.challengeThreshold !== null;
	const surchargeActive =
		policy.mode === "surcharge" || policy.mode === "block";
	const observeOnlyMode = policy.observeOnly;

	const controls: ControlStatus[] = [
		{
			id: "injection_detection",
			name: "Prompt Injection Detection",
			description:
				"ML-based detection of prompt injection and jailbreak attempts on every request.",
			status: injectionActive
				? "active"
				: observeOnlyMode
					? "partial"
					: "inactive",
			category: "threat-detection",
			frameworks: CONTROL_MAP.injection_detection,
		},
		{
			id: "reputation_blocking",
			name: "Reputation-Based Access Control",
			description:
				"Every caller has a live reputation score. Low-reputation agents are blocked or surcharged.",
			status: reputationBlockActive
				? "active"
				: surchargeActive
					? "partial"
					: "inactive",
			category: "access-control",
			frameworks: CONTROL_MAP.reputation_blocking,
		},
		{
			id: "challenge_mode",
			name: "Adaptive Challenge Zone",
			description:
				"Borderline agents are degraded (latency added, responses truncated) rather than hard-blocked, reducing false positives.",
			status: challengeActive ? "active" : "inactive",
			category: "threat-detection",
			frameworks: CONTROL_MAP.challenge_mode,
		},
		{
			id: "behavioral_anomaly",
			name: "Behavioral Anomaly Detection",
			description:
				"Per-session detection of velocity attacks, near-duplicate storms, autonomous refinement loops, and topic clustering.",
			status: "active", // always on — no policy gate
			category: "monitoring",
			frameworks: CONTROL_MAP.behavioral_anomaly,
		},
		{
			id: "rate_limiting",
			name: "Rate Limiting",
			description:
				"Per-IP and per-auth-key rate limits protect against denial-of-service and burst abuse.",
			status: "active",
			category: "access-control",
			frameworks: CONTROL_MAP.rate_limiting,
		},
		{
			id: "audit_trail",
			name: "Immutable Audit Trail",
			description:
				"Every policy change and security decision is logged with a SHA-256 hash chain, tamper-evident.",
			status: auditChain.ok || auditChain.entries === 0 ? "active" : "partial",
			category: "monitoring",
			frameworks: CONTROL_MAP.audit_trail,
		},
		{
			id: "policy_version_control",
			name: "Policy Version History",
			description:
				"All policy changes are versioned, auditable, and reversible. HSM-II prevents regression to known-vulnerable states.",
			status: auditEvents.length > 0 ? "active" : "partial",
			category: "change-management",
			frameworks: CONTROL_MAP.policy_version_control,
		},
		{
			id: "scoped_tokens",
			name: "Scoped Short-Lived Tokens",
			description:
				"Proxy tokens can be issued with narrow scopes and short TTLs, reducing credential exposure.",
			status: "active",
			category: "access-control",
			frameworks: CONTROL_MAP.scoped_tokens,
		},
		{
			id: "secure_mode",
			name: "HMAC User Verification",
			description:
				"Browser and mobile clients can be bound to verified user identities via HMAC-SHA256 challenge.",
			status: client.secureMode?.enabled ? "active" : "inactive",
			category: "access-control",
			frameworks: CONTROL_MAP.secure_mode,
		},
		{
			id: "surcharge_deterrence",
			name: "Adaptive Surcharge Deterrence",
			description:
				"UCB1 bandit learns the optimal surcharge multiplier per reputation tier — bad actors pay more until they stop.",
			status: surchargeActive ? "active" : "inactive",
			category: "threat-detection",
			frameworks: CONTROL_MAP.surcharge_deterrence,
		},
		{
			id: "data_minimization",
			name: "Prompt Field Scoping",
			description:
				"Only configured fields are scanned. Data exposure is limited to what the policy requires.",
			status:
				client.promptFields && client.promptFields.length > 0
					? "active"
					: "partial",
			category: "data-protection",
			frameworks: CONTROL_MAP.data_minimization,
		},
	];

	// ── Framework coverage rollup ─────────────────────────────────────────────

	const FRAMEWORKS = [
		"SOC 2",
		"ISO 27001",
		"ISO 42001",
		"GDPR",
		"HIPAA",
		"CIS",
	];
	const frameworks: FrameworkCoverage[] = FRAMEWORKS.map((fw) => {
		const allControls = controls.flatMap((c) =>
			c.frameworks
				.filter((f) => f.framework === fw)
				.map((f) => ({
					controlId: f.controlId,
					active: c.status === "active" || c.status === "partial",
				})),
		);
		const covered = allControls.filter((c) => c.active).map((c) => c.controlId);
		const gaps = allControls.filter((c) => !c.active).map((c) => c.controlId);
		const status: FrameworkCoverage["status"] =
			gaps.length === 0
				? "covered"
				: covered.length === 0
					? "not-covered"
					: "partial";
		return { framework: fw, status, coveredControls: covered, gaps };
	});

	// ── Metrics ───────────────────────────────────────────────────────────────

	const lastPolicyEvent = auditEvents
		.filter((e) => e.type === "policy-update" && e.clientId === clientId)
		.sort((a, b) => new Date(b.at).getTime() - new Date(a.at).getTime())[0];

	const reputationCounts = {
		trusted: 0,
		questionable: 0,
		risky: 0,
		flagged: 0,
	};
	for (const e of recentEvents) {
		const tier = e.repTier ?? "trusted";
		if (tier === "trusted") reputationCounts.trusted++;
		else if (tier === "questionable") reputationCounts.questionable++;
		else if (tier === "risky") reputationCounts.risky++;
		else reputationCounts.flagged++;
	}

	const activeCount = controls.filter((c) => c.status === "active").length;
	const overallStatus =
		activeCount >= 8 ? "protected" : activeCount >= 5 ? "partial" : "at-risk";

	return {
		clientId,
		companyName: client.name,
		generatedAt: new Date().toISOString(),
		poweredBy: "Sentinel",
		overallStatus,
		controls,
		frameworks,
		metrics: {
			threatsBlockedLast30d: recentEvents.filter((e) =>
				["blocked-injection", "blocked-reputation"].includes(e.decision),
			).length,
			injectionAttemptsLast30d: recentEvents.filter((e) =>
				e.decision.includes("injection"),
			).length,
			reputationBlocksLast30d: recentEvents.filter(
				(e) => e.decision === "blocked-reputation",
			).length,
			policyLastUpdated: lastPolicyEvent?.at ?? null,
			auditEventsLast30d: auditEvents.filter(
				(e) => new Date(e.at).getTime() > thirtyDaysAgo,
			).length,
			auditChainIntact: auditChain.ok || auditChain.entries === 0,
		},
		callerReputation: reputationCounts,
	};
}

export async function buildTrustCenterReport(
	clientId: string,
): Promise<TrustCenterReport | null> {
	const base = await buildTrustCenterData(clientId);
	if (!base) return null;

	const iso42001 = await iso42001ReadinessStatus();
	const banditStates = tenantBanditStates(clientId);
	const auditEvents = (await listComplianceAuditEvents(200)).filter(
		(e) => e.clientId === clientId,
	);

	// ── Gaps ──────────────────────────────────────────────────────────────────

	const gaps: TrustGap[] = [];
	const inactiveControls = base.controls.filter((c) => c.status === "inactive");
	const partialControls = base.controls.filter((c) => c.status === "partial");

	if (inactiveControls.some((c) => c.id === "injection_detection")) {
		gaps.push({
			severity: "critical",
			control: "Prompt Injection Detection",
			issue:
				"Injection blocking is disabled. Malicious prompts can reach your upstream API unfiltered.",
			remediation:
				"Set policy.blockOnInjection = true and policy.mode = 'block'.",
		});
	}

	if (inactiveControls.some((c) => c.id === "reputation_blocking")) {
		gaps.push({
			severity: "high",
			control: "Reputation-Based Blocking",
			issue:
				"All agents are treated equally regardless of reputation. Known bad actors can access your API freely.",
			remediation:
				"Set policy.mode = 'block' or 'surcharge' to activate reputation enforcement.",
		});
	}

	if (inactiveControls.some((c) => c.id === "secure_mode")) {
		gaps.push({
			severity: "medium",
			control: "HMAC User Verification",
			issue:
				"Browser and mobile clients are not identity-bound. Any client can impersonate any user ID.",
			remediation:
				"Enable secureMode on this proxy client and distribute the HMAC secret to your frontend.",
		});
	}

	if (inactiveControls.some((c) => c.id === "challenge_mode")) {
		gaps.push({
			severity: "medium",
			control: "Challenge Zone",
			issue:
				"No challenge zone configured. Borderline agents are hard-blocked, increasing false-positive risk.",
			remediation:
				"Set policy.challengeThreshold to a value above reputationBlockThreshold.",
		});
	}

	if (partialControls.some((c) => c.id === "audit_trail")) {
		gaps.push({
			severity: "high",
			control: "Audit Trail Integrity",
			issue:
				"Compliance audit hash chain is broken or unverified. Audit evidence may not be accepted by auditors.",
			remediation:
				"Investigate the compliance audit log for tampering. Run GET /admin/compliance/verify.",
		});
	}

	if (partialControls.some((c) => c.id === "data_minimization")) {
		gaps.push({
			severity: "low",
			control: "Prompt Field Scoping",
			issue:
				"No explicit promptFields configured. All default fields are scanned, which may include more data than necessary.",
			remediation:
				"Set promptFields to only the fields your API actually uses.",
		});
	}

	// Add ISO 42001 failed checks as gaps
	for (const check of iso42001.checks.filter((c) => !c.pass)) {
		gaps.push({
			severity: "medium",
			control: `ISO 42001: ${check.name}`,
			issue: `Readiness check failed — ${check.name} (value: ${check.value}, target: ${check.target})`,
			remediation: `Evidence source: ${check.evidence}. Review ISO 42001 readiness documentation.`,
		});
	}

	// ── Recommendations ───────────────────────────────────────────────────────

	const recommendations: string[] = [];
	if (base.overallStatus === "at-risk") {
		recommendations.push(
			"Enable reputation blocking and injection detection immediately — these are table-stakes for any enterprise security review.",
		);
	}
	if (
		base.metrics.threatsBlockedLast30d === 0 &&
		base.metrics.injectionAttemptsLast30d === 0
	) {
		recommendations.push(
			"No threats detected in the last 30 days. Confirm Sentinel is receiving live traffic and not in observe-only mode.",
		);
	}
	if (banditStates.length === 0) {
		recommendations.push(
			"Surcharge bandit has no data yet. Route more traffic through Sentinel to begin adaptive deterrence learning.",
		);
	}
	if (!base.metrics.auditChainIntact) {
		recommendations.push(
			"Audit hash chain integrity check failed. Investigate before your next compliance review.",
		);
	}
	if (
		base.frameworks.some(
			(f) => f.framework === "SOC 2" && f.status === "partial",
		)
	) {
		recommendations.push(
			"Enable secure_mode and challenge_mode to complete SOC 2 coverage.",
		);
	}

	return {
		...base,
		gaps,
		iso42001Readiness: iso42001,
		banditConvergence: banditStates.map((s) => ({
			tier: s.tier,
			totalPulls: s.totalPulls,
			converged: s.totalPulls >= 50,
		})),
		auditSample: auditEvents.slice(-10).map((e) => ({
			at: e.at,
			type: e.type,
			actor: e.actor,
			summary: e.summary,
		})),
		recommendations,
	};
}

// ─── HTML renderer ────────────────────────────────────────────────────────────

export function renderTrustCenterHtml(data: TrustCenterData): string {
	const statusColor = {
		protected: "#16a34a",
		partial: "#d97706",
		"at-risk": "#dc2626",
	}[data.overallStatus];

	const statusLabel = {
		protected: "Protected",
		partial: "Partially Protected",
		"at-risk": "At Risk",
	}[data.overallStatus];

	const frameworkBadges = data.frameworks
		.map((f) => {
			const color =
				f.status === "covered"
					? "#16a34a"
					: f.status === "partial"
						? "#d97706"
						: "#9ca3af";
			const label =
				f.status === "covered" ? "✓" : f.status === "partial" ? "~" : "–";
			return `<div style="display:inline-flex;align-items:center;gap:6px;background:#f9fafb;border:1px solid #e5e7eb;border-radius:8px;padding:8px 14px;margin:4px">
				<span style="color:${color};font-weight:700;font-size:14px">${label}</span>
				<span style="font-size:13px;font-weight:600;color:#111827">${f.framework}</span>
				<span style="font-size:11px;color:#6b7280">${f.coveredControls.length} controls</span>
			</div>`;
		})
		.join("");

	const controlRows = data.controls
		.map((c) => {
			const dot =
				c.status === "active"
					? "#16a34a"
					: c.status === "partial"
						? "#d97706"
						: "#e5e7eb";
			const label =
				c.status === "active"
					? "Active"
					: c.status === "partial"
						? "Partial"
						: "Inactive";
			const fwList = [...new Set(c.frameworks.map((f) => f.framework))].join(
				", ",
			);
			return `<tr>
				<td style="padding:12px 16px;border-bottom:1px solid #f3f4f6">
					<div style="display:flex;align-items:center;gap:8px">
						<span style="width:8px;height:8px;border-radius:50%;background:${dot};flex-shrink:0;display:inline-block"></span>
						<span style="font-weight:600;color:#111827;font-size:14px">${c.name}</span>
					</div>
					<div style="color:#6b7280;font-size:13px;margin-top:2px;padding-left:16px">${c.description}</div>
				</td>
				<td style="padding:12px 16px;border-bottom:1px solid #f3f4f6;white-space:nowrap">
					<span style="font-size:12px;font-weight:600;color:${dot}">${label}</span>
				</td>
				<td style="padding:12px 16px;border-bottom:1px solid #f3f4f6;color:#6b7280;font-size:12px">${fwList}</td>
			</tr>`;
		})
		.join("");

	const date = new Date(data.generatedAt).toLocaleDateString("en-US", {
		year: "numeric",
		month: "long",
		day: "numeric",
	});
	const companyName = escapeHtml(data.companyName);
	const activeControls = data.controls.filter(
		(c) => c.status === "active",
	).length;
	const policyUpdated = data.metrics.policyLastUpdated
		? new Date(data.metrics.policyLastUpdated).toLocaleDateString("en-US", {
				year: "numeric",
				month: "short",
				day: "numeric",
			})
		: "Not recorded";

	return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
	<title>${companyName} — Trust Center</title>
<style>
  :root { color-scheme: light only }
  * { box-sizing: border-box; margin: 0; padding: 0 }
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: #f9fafb; color: #111827; }
  a { color: #2563eb; text-decoration: none }
</style>
</head>
<body>
<div style="max-width:900px;margin:0 auto;padding:40px 24px">

  <!-- Header -->
  <div style="display:flex;justify-content:space-between;align-items:flex-start;margin-bottom:40px">
    <div>
	      <h1 style="font-size:28px;font-weight:700;color:#111827">${companyName}</h1>
      <p style="color:#6b7280;margin-top:4px;font-size:15px">Security &amp; Trust Center</p>
      <p style="color:#374151;margin-top:8px;font-size:14px;max-width:520px;line-height:1.5">Sentinel is the trust layer for this AI API: controls, traffic decisions, audit proof, and policy state in one public view.</p>
    </div>
    <div style="text-align:right">
      <div style="font-size:13px;font-weight:700;color:${statusColor};background:${statusColor}1a;border:1px solid ${statusColor}33;border-radius:8px;padding:8px 16px">${statusLabel}</div>
      <div style="font-size:12px;color:#9ca3af;margin-top:6px">Updated ${date}</div>
    </div>
  </div>

  <!-- Trust layer proof -->
  <div style="background:#111827;color:#f9fafb;border-radius:12px;padding:22px 24px;margin-bottom:24px">
    <div style="font-size:11px;text-transform:uppercase;letter-spacing:.08em;color:#93c5fd;font-weight:700;margin-bottom:12px">AI API Trust Layer Proof</div>
    <div style="display:grid;grid-template-columns:repeat(5,1fr);gap:12px">
      <div><div style="font-size:22px;font-weight:800">${activeControls}/${data.controls.length}</div><div style="font-size:12px;color:#d1d5db;margin-top:4px">Controls active</div></div>
      <div><div style="font-size:22px;font-weight:800">${data.metrics.threatsBlockedLast30d.toLocaleString()}</div><div style="font-size:12px;color:#d1d5db;margin-top:4px">Threats blocked</div></div>
      <div><div style="font-size:22px;font-weight:800">${data.metrics.auditChainIntact ? "Intact" : "Review"}</div><div style="font-size:12px;color:#d1d5db;margin-top:4px">Audit chain</div></div>
      <div><div style="font-size:22px;font-weight:800">${data.metrics.auditEventsLast30d.toLocaleString()}</div><div style="font-size:12px;color:#d1d5db;margin-top:4px">Receipts available</div></div>
      <div><div style="font-size:18px;font-weight:800">${policyUpdated}</div><div style="font-size:12px;color:#d1d5db;margin-top:4px">Last policy update</div></div>
    </div>
  </div>

  <!-- Metrics row -->
  <div style="display:grid;grid-template-columns:repeat(3,1fr);gap:16px;margin-bottom:40px">
    <div style="background:#fff;border:1px solid #e5e7eb;border-radius:12px;padding:20px">
      <div style="font-size:28px;font-weight:700;color:#111827">${data.metrics.threatsBlockedLast30d.toLocaleString()}</div>
      <div style="font-size:13px;color:#6b7280;margin-top:4px">Threats blocked (30d)</div>
    </div>
    <div style="background:#fff;border:1px solid #e5e7eb;border-radius:12px;padding:20px">
      <div style="font-size:28px;font-weight:700;color:#111827">${data.metrics.injectionAttemptsLast30d.toLocaleString()}</div>
      <div style="font-size:13px;color:#6b7280;margin-top:4px">Injection attempts (30d)</div>
    </div>
    <div style="background:#fff;border:1px solid #e5e7eb;border-radius:12px;padding:20px">
      <div style="font-size:28px;font-weight:700;color:#111827">${data.metrics.auditEventsLast30d.toLocaleString()}</div>
      <div style="font-size:13px;color:#6b7280;margin-top:4px">Audit events (30d)</div>
    </div>
  </div>

  <!-- Framework coverage -->
  <div style="background:#fff;border:1px solid #e5e7eb;border-radius:12px;padding:24px;margin-bottom:24px">
    <h2 style="font-size:16px;font-weight:700;margin-bottom:16px">Compliance Framework Coverage</h2>
    <div>${frameworkBadges}</div>
  </div>

  <!-- Controls table -->
  <div style="background:#fff;border:1px solid #e5e7eb;border-radius:12px;overflow:hidden;margin-bottom:24px">
    <div style="padding:20px 24px;border-bottom:1px solid #f3f4f6">
      <h2 style="font-size:16px;font-weight:700">Security Controls</h2>
    </div>
    <table style="width:100%;border-collapse:collapse">
      <thead>
        <tr style="background:#f9fafb">
          <th style="padding:10px 16px;text-align:left;font-size:12px;font-weight:600;color:#6b7280;text-transform:uppercase;letter-spacing:.05em">Control</th>
          <th style="padding:10px 16px;text-align:left;font-size:12px;font-weight:600;color:#6b7280;text-transform:uppercase;letter-spacing:.05em;white-space:nowrap">Status</th>
          <th style="padding:10px 16px;text-align:left;font-size:12px;font-weight:600;color:#6b7280;text-transform:uppercase;letter-spacing:.05em">Frameworks</th>
        </tr>
      </thead>
      <tbody>${controlRows}</tbody>
    </table>
  </div>

  <!-- Caller reputation -->
  <div style="background:#fff;border:1px solid #e5e7eb;border-radius:12px;padding:24px;margin-bottom:24px">
    <h2 style="font-size:16px;font-weight:700;margin-bottom:16px">Caller Reputation Distribution (30d)</h2>
    <div style="display:grid;grid-template-columns:repeat(4,1fr);gap:12px">
      ${[
				["Trusted", data.callerReputation.trusted, "#16a34a"],
				["Questionable", data.callerReputation.questionable, "#d97706"],
				["Risky", data.callerReputation.risky, "#ea580c"],
				["Flagged", data.callerReputation.flagged, "#dc2626"],
			]
				.map(
					([label, count, color]) => `
        <div style="text-align:center;padding:16px;background:#f9fafb;border-radius:8px">
          <div style="font-size:22px;font-weight:700;color:${color}">${(count as number).toLocaleString()}</div>
          <div style="font-size:12px;color:#6b7280;margin-top:4px">${label}</div>
        </div>`,
				)
				.join("")}
    </div>
  </div>

  <!-- Footer -->
  <div style="text-align:center;padding:24px 0;color:#9ca3af;font-size:13px">
    Security monitoring powered by <strong style="color:#6b7280">Sentinel</strong> &nbsp;·&nbsp;
    Audit chain: <strong style="color:${data.metrics.auditChainIntact ? "#16a34a" : "#dc2626"}">${data.metrics.auditChainIntact ? "Intact ✓" : "Review Required ⚠"}</strong>
  </div>

</div>
</body>
</html>`;
}
