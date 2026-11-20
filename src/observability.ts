/**
 * Observability layer.
 *
 * Provides:
 *   - Request ID extraction / generation
 *   - Structured JSON decision logging (stdout, compatible with any log aggregator)
 *   - Per-tenant metrics counters (in-process; flush to DB via queue if needed)
 *   - Global blocked-reason counters
 *   - Full event ring buffer (last N events in memory for /admin/events)
 */

import { createHash, randomUUID } from "node:crypto";
import {
	enqueueAgentSecurityEvent,
	isDurableSecurityDecision,
} from "./agent-security-history.js";
import { recordAlertableError } from "./alerting.js";
import {
	addToGlobalFeed,
	contributeSignal,
	type FederationSignalType,
	getFederationMembership,
} from "./federation.js";
import { logger } from "./logger.js";
import type { InfluenceProvenance } from "./provenance.js";
import { enqueueSiemExport } from "./siem-export.js";
import { issueSignedReceipt, type SignedReceipt } from "./trust-receipts.js";

// ─── Types ────────────────────────────────────────────────────────────────────

export type DecisionReason =
	| "allowed"
	| "blocked-injection"
	| "blocked-reputation"
	| "blocked-output-scan"
	| "observe-injection"
	| "observe-reputation"
	| "challenge"
	| "probation-passthrough"
	| "quota-exhausted"
	| "upstream-error"
	| "rewritten-prompt"
	| "escalated"
	| "bypassed";

export type TrustReasonCode =
	| "INJ_PROMPT_DIRECT"
	| "INJ_SESSION_ACCUM"
	| "INJ_FINGERPRINT_MATCH"
	| "REP_BELOW_THRESHOLD"
	| "REP_PROBATION_REQUIRED"
	| "TOKEN_SCOPE_VIOLATION"
	| "TOKEN_SECURE_MODE_FAILED"
	| "ACTION_BOUNDARY_SECURE_MODE"
	| "RATE_BURST_VIBE_SHIELD"
	| "POLICY_PATH_BYPASS"
	| "POLICY_REWRITE"
	| "POLICY_ESCALATE"
	| "POLICY_OBSERVE_ONLY"
	| "UPSTREAM_UNREACHABLE"
	| "QUOTA_EXHAUSTED";

export type ObsEvent = {
	requestId: string;
	traceId: string;
	tenantId: string;
	clientId?: string;
	agentId?: number;
	decision: DecisionReason;
	latencyMs: number;
	trustDecisionLatencyMs?: number;
	repScore?: number;
	repTier?: string;
	threatTag?: string;
	reasonCodes?: TrustReasonCode[];
	receipt?: SignedReceipt;
	degraded?: boolean;
	details?: Record<string, unknown>;
	at: string;
};

export type TenantMetrics = {
	requests: number;
	allowed: number;
	blockedInjection: number;
	blockedReputation: number;
	observeInjection: number;
	observeReputation: number;
	bypassed: number;
	quotaExhausted: number;
	upstreamError: number;
	totalLatencyMs: number;
	latencySamples: number;
	p95LatencyMs: number;
	p99LatencyMs: number;
	totalTrustDecisionLatencyMs: number;
	trustDecisionLatencySamples: number;
	p95TrustDecisionLatencyMs: number;
	p99TrustDecisionLatencyMs: number;
};

// ─── State ────────────────────────────────────────────────────────────────────

const MAX_EVENTS = Math.max(
	20,
	Number(process.env.OBSERVABILITY_RECENT_EVENTS ?? 500),
);
const MAX_LATENCY_SAMPLES = Math.max(
	100,
	Number(process.env.OBSERVABILITY_MAX_LATENCY_SAMPLES ?? 10_000),
);
const SHADOW_RECEIPTS_ENABLED =
	(process.env.SHADOW_RECEIPTS_ENABLED ?? "true") !== "false";

const recentEvents: ObsEvent[] = [];
const globalLatencyMs: number[] = [];
const globalTrustDecisionLatencyMs: number[] = [];
const threatTagCounters: Record<string, number> = {};

// Per-tenant latency sample buffers — avoids O(n) ring-buffer scan on every event.
const tenantLatencySamples = new Map<string, number[]>();
const tenantTrustLatencySamples = new Map<string, number[]>();
const MAX_TENANT_LATENCY_SAMPLES = Math.max(
	100,
	Number(process.env.OBSERVABILITY_MAX_LATENCY_SAMPLES ?? 10_000),
);

function getTenantLatencies(clientId: string): number[] {
	let samples = tenantLatencySamples.get(clientId);
	if (!samples) {
		samples = [];
		tenantLatencySamples.set(clientId, samples);
	}
	return samples;
}

function getTenantTrustLatencies(clientId: string): number[] {
	let samples = tenantTrustLatencySamples.get(clientId);
	if (!samples) {
		samples = [];
		tenantTrustLatencySamples.set(clientId, samples);
	}
	return samples;
}

/** Counters for dashboards / log correlation (in-process; reset on restart). */
let authFailuresRecorded = 0;
let authLockoutsCreated = 0;
let authRequestsBlockedByLockout = 0;

export function bumpAuthFailureRecorded(): void {
	authFailuresRecorded++;
}

export function bumpAuthLockoutCreated(): void {
	authLockoutsCreated++;
}

export function bumpAuthBlockedByLockout(): void {
	authRequestsBlockedByLockout++;
}

export function securitySignalCounters(): Readonly<{
	authFailuresRecorded: number;
	authLockoutsCreated: number;
	authRequestsBlockedByLockout: number;
}> {
	return {
		authFailuresRecorded,
		authLockoutsCreated,
		authRequestsBlockedByLockout,
	};
}

// Global blocked-reason counters
const globalCounters: Record<DecisionReason, number> = {
	allowed: 0,
	"blocked-injection": 0,
	"blocked-reputation": 0,
	"blocked-output-scan": 0,
	"observe-injection": 0,
	"observe-reputation": 0,
	challenge: 0,
	"probation-passthrough": 0,
	"quota-exhausted": 0,
	"upstream-error": 0,
	"rewritten-prompt": 0,
	escalated: 0,
	bypassed: 0,
};

// Per-tenant metrics
const tenantMetrics = new Map<string, TenantMetrics>();

function zeroTenantMetrics(): TenantMetrics {
	return {
		requests: 0,
		allowed: 0,
		blockedInjection: 0,
		blockedReputation: 0,
		observeInjection: 0,
		observeReputation: 0,
		bypassed: 0,
		quotaExhausted: 0,
		upstreamError: 0,
		totalLatencyMs: 0,
		latencySamples: 0,
		p95LatencyMs: 0,
		p99LatencyMs: 0,
		totalTrustDecisionLatencyMs: 0,
		trustDecisionLatencySamples: 0,
		p95TrustDecisionLatencyMs: 0,
		p99TrustDecisionLatencyMs: 0,
	};
}

function getTenantMetrics(clientId: string): TenantMetrics {
	let metrics = tenantMetrics.get(clientId);
	if (!metrics) {
		metrics = zeroTenantMetrics();
		tenantMetrics.set(clientId, metrics);
	}
	return metrics;
}

function isInfluenceProvenance(value: unknown): value is InfluenceProvenance {
	if (!value || typeof value !== "object") return false;
	const v = value as Record<string, unknown>;
	return (
		v.version === "prov-v1" &&
		typeof v.route === "string" &&
		typeof v.method === "string" &&
		Array.isArray(v.inputChannels) &&
		Array.isArray(v.untrustedInputRefs) &&
		Array.isArray(v.trustedPolicyRefs)
	);
}

function pushLatencySample(samples: number[], value: number): void {
	samples.push(value);
	if (samples.length > MAX_LATENCY_SAMPLES) samples.shift();
}

function percentile(values: number[], p: number): number {
	if (values.length === 0) return 0;
	const sorted = [...values].sort((a, b) => a - b);
	const idx = Math.min(
		sorted.length - 1,
		Math.max(0, Math.ceil((p / 100) * sorted.length) - 1),
	);
	return sorted[idx];
}

function mapReasonCodes(event: Omit<ObsEvent, "at">): TrustReasonCode[] {
	const reason =
		typeof event.details?.reason === "string" ? event.details.reason : "";
	switch (event.decision) {
		case "blocked-injection":
		case "observe-injection":
			if (event.threatTag === "session-accumulation")
				return ["INJ_SESSION_ACCUM"];
			if (event.threatTag === "fingerprint-match")
				return ["INJ_FINGERPRINT_MATCH"];
			return ["INJ_PROMPT_DIRECT"];
		case "blocked-reputation":
			if (reason.includes("scope")) return ["TOKEN_SCOPE_VIOLATION"];
			if (reason === "vibe-shield-rate") return ["RATE_BURST_VIBE_SHIELD"];
			if (reason === "secure-mode") return ["TOKEN_SECURE_MODE_FAILED"];
			if (reason === "action-boundary-secure-mode")
				return ["ACTION_BOUNDARY_SECURE_MODE"];
			return ["REP_BELOW_THRESHOLD"];
		case "observe-reputation":
			if (reason === "action-boundary-secure-mode")
				return ["POLICY_OBSERVE_ONLY", "ACTION_BOUNDARY_SECURE_MODE"];
			return ["POLICY_OBSERVE_ONLY", "REP_BELOW_THRESHOLD"];
		case "probation-passthrough":
			return ["REP_PROBATION_REQUIRED"];
		case "upstream-error":
			return ["UPSTREAM_UNREACHABLE"];
		case "quota-exhausted":
			return ["QUOTA_EXHAUSTED"];
		case "rewritten-prompt":
			return ["POLICY_REWRITE"];
		case "escalated":
			return ["POLICY_ESCALATE"];
		case "bypassed":
			return ["POLICY_PATH_BYPASS"];
		default:
			return [];
	}
}

function decisionCategory(
	decision: DecisionReason,
): "allow" | "observe" | "challenge" | "block" {
	if (decision.startsWith("blocked")) return "block";
	if (decision === "rewritten-prompt") return "observe";
	if (decision === "escalated") return "block";
	if (decision.startsWith("observe") || decision === "bypassed")
		return "observe";
	return "allow";
}

function makeAgentRef(agentId?: number): string | null {
	if (agentId === undefined) return null;
	return `sha256:${createHash("sha256").update(String(agentId)).digest("hex")}`;
}

// ─── Public API ───────────────────────────────────────────────────────────────

/** Only allow safe characters in reflected header values — prevent header injection */
const SAFE_HEADER_RE = /^[\w\-.:]{1,128}$/;

function sanitizeHeaderId(value: string | null): string | null {
	if (!value) return null;
	return SAFE_HEADER_RE.test(value) ? value : null;
}

export function requestIdFromHeaders(headers: Headers): string {
	return (
		sanitizeHeaderId(headers.get("x-request-id")) ??
		sanitizeHeaderId(headers.get("cf-ray")) ??
		randomUUID()
	);
}

export function traceIdFromHeaders(headers: Headers): string {
	return (
		sanitizeHeaderId(headers.get("x-trace-id")) ??
		sanitizeHeaderId(headers.get("traceparent")?.split("-")[1] ?? null) ?? // W3C trace-context
		randomUUID()
	);
}

export async function recordDecision(
	event: Omit<ObsEvent, "at">,
): Promise<ObsEvent> {
	const reasonCodes = mapReasonCodes(event);
	const at = new Date().toISOString();
	const policyVersion =
		typeof event.details?.policyVersion === "string"
			? event.details.policyVersion
			: "unknown";
	const detailsRec = event.details as Record<string, unknown> | undefined;
	const injectionAdaptiveRaw = detailsRec?.injection_adaptive;
	const injectionAdaptive =
		typeof injectionAdaptiveRaw === "object" &&
		injectionAdaptiveRaw !== null &&
		typeof (injectionAdaptiveRaw as { base_min_confidence_to_block?: unknown })
			.base_min_confidence_to_block === "number"
			? (injectionAdaptiveRaw as NonNullable<
					SignedReceipt["payload"]["injection_adaptive"]
				>)
			: undefined;
	const influenceProvenanceRaw = detailsRec?.influence_provenance;
	const influenceProvenance = isInfluenceProvenance(influenceProvenanceRaw)
		? influenceProvenanceRaw
		: undefined;
	const receipt = SHADOW_RECEIPTS_ENABLED
		? await issueSignedReceipt({
				tenant_id: event.tenantId,
				request_id: event.requestId,
				trace_id: event.traceId,
				agent_ref: makeAgentRef(event.agentId),
				decision: decisionCategory(event.decision),
				reason_codes: reasonCodes,
				policy_version: policyVersion,
				score_snapshot:
					event.repScore !== undefined || event.repTier !== undefined
						? { combined_score: event.repScore, tier: event.repTier }
						: undefined,
				latency_ms: event.latencyMs,
				trust_decision_latency_ms: event.trustDecisionLatencyMs,
				economics:
					typeof event.details?.economics === "object"
						? (event.details.economics as SignedReceipt["payload"]["economics"])
						: undefined,
				injection_adaptive: injectionAdaptive,
				influence_provenance: influenceProvenance,
			})
		: undefined;

	const full: ObsEvent = { ...event, reasonCodes, receipt, at };
	if (event.agentId !== undefined && isDurableSecurityDecision(event.decision))
		await enqueueAgentSecurityEvent({
			requestId: event.requestId,
			tenantId: event.tenantId,
			agentId: event.agentId,
			clientId: event.clientId,
			decision: event.decision,
			at,
		});

	// Ring buffer
	recentEvents.push(full);
	while (recentEvents.length > MAX_EVENTS) recentEvents.shift();

	// Global counter
	globalCounters[event.decision]++;
	pushLatencySample(globalLatencyMs, event.latencyMs);
	if (typeof event.trustDecisionLatencyMs === "number") {
		pushLatencySample(
			globalTrustDecisionLatencyMs,
			event.trustDecisionLatencyMs,
		);
	}
	if (event.threatTag) {
		threatTagCounters[event.threatTag] =
			(threatTagCounters[event.threatTag] ?? 0) + 1;
	}

	// Per-tenant counter
	if (event.clientId) {
		const m = getTenantMetrics(event.clientId);
		m.requests++;
		m.totalLatencyMs += event.latencyMs;
		m.latencySamples++;
		const tl = getTenantLatencies(event.clientId);
		pushLatencySample(tl, event.latencyMs);
		if (tl.length > MAX_TENANT_LATENCY_SAMPLES) tl.shift();
		m.p95LatencyMs = Math.round(percentile(tl, 95));
		m.p99LatencyMs = Math.round(percentile(tl, 99));
		if (typeof event.trustDecisionLatencyMs === "number") {
			m.totalTrustDecisionLatencyMs += event.trustDecisionLatencyMs;
			m.trustDecisionLatencySamples++;
			const ttl = getTenantTrustLatencies(event.clientId);
			pushLatencySample(ttl, event.trustDecisionLatencyMs);
			if (ttl.length > MAX_TENANT_LATENCY_SAMPLES) ttl.shift();
			m.p95TrustDecisionLatencyMs = Math.round(percentile(ttl, 95));
			m.p99TrustDecisionLatencyMs = Math.round(percentile(ttl, 99));
		}

		switch (event.decision) {
			case "allowed":
				m.allowed++;
				break;
			case "blocked-injection":
				m.blockedInjection++;
				break;
			case "blocked-reputation":
				m.blockedReputation++;
				break;
			case "observe-injection":
				m.observeInjection++;
				break;
			case "observe-reputation":
				m.observeReputation++;
				break;
			case "bypassed":
				m.bypassed++;
				break;
			case "quota-exhausted":
				m.quotaExhausted++;
				break;
			case "upstream-error":
				m.upstreamError++;
				break;
		}
	}

	// Structured log line (JSON, one per decision)
	logger.info({ type: "sentinel.decision", ...full }, "Sentinel decision");

	if (event.decision === "upstream-error") {
		recordAlertableError("upstream-error", event.tenantId);
	}

	// SIEM export — fire-and-forget
	enqueueSiemExport(full);

	// Federation signal contribution — fire-and-forget for block decisions.
	// This is the flywheel: every block by any tenant enriches the network.
	if (
		event.clientId &&
		event.agentId &&
		["blocked-injection", "blocked-reputation", "blocked-output-scan"].includes(
			event.decision,
		)
	) {
		emitFederationSignal(
			event.clientId,
			event.agentId,
			event.decision,
			event.threatTag,
		).catch(() => {});
	}

	return full;
}

// ─── Federation signal emission ───────────────────────────────────────────────

const DECISION_TO_SIGNAL: Record<string, FederationSignalType> = {
	"blocked-injection": "block-injection",
	"blocked-reputation": "block-reputation",
	"blocked-output-scan": "block-output-scan",
};

async function emitFederationSignal(
	clientId: string,
	agentId: number,
	decision: string,
	threatTag?: string,
): Promise<void> {
	// Only contribute if this tenant is a federation member
	const membership = await getFederationMembership(clientId);
	if (!membership?.active || membership.tier === "consumer") return;

	const signalType = DECISION_TO_SIGNAL[decision];
	if (!signalType) return;

	const severity = decision === "blocked-output-scan" ? "high" : "medium";

	const signal = await contributeSignal(
		clientId,
		agentId,
		signalType,
		severity,
		{
			threatTag,
		},
	);

	// Also push to the global feed for cross-tenant consumption
	await addToGlobalFeed(signal);
}

// ─── Stats accessors ──────────────────────────────────────────────────────────

export function observabilityStats() {
	return {
		recentEvents: recentEvents.length,
		lastEvent: recentEvents[recentEvents.length - 1] ?? null,
		globalCounters,
		p95LatencyMs: Math.round(percentile(globalLatencyMs, 95)),
		p99LatencyMs: Math.round(percentile(globalLatencyMs, 99)),
		p95TrustDecisionLatencyMs: Math.round(
			percentile(globalTrustDecisionLatencyMs, 95),
		),
		p99TrustDecisionLatencyMs: Math.round(
			percentile(globalTrustDecisionLatencyMs, 99),
		),
		threatTagCounters,
	};
}

export function allTenantMetrics(): Record<
	string,
	TenantMetrics & { avgLatencyMs: number }
> {
	const out: Record<string, TenantMetrics & { avgLatencyMs: number }> = {};
	for (const [id, m] of tenantMetrics.entries()) {
		out[id] = {
			...m,
			avgLatencyMs:
				m.latencySamples > 0
					? Math.round(m.totalLatencyMs / m.latencySamples)
					: 0,
		};
	}
	return out;
}

export function tenantMetricSnapshot(
	clientId: string,
): (TenantMetrics & { avgLatencyMs: number }) | null {
	const m = tenantMetrics.get(clientId);
	if (!m) return null;
	return {
		...m,
		avgLatencyMs:
			m.latencySamples > 0
				? Math.round(m.totalLatencyMs / m.latencySamples)
				: 0,
	};
}

export function recentEventsList(limit = 50): ObsEvent[] {
	return recentEvents.slice(-Math.min(limit, MAX_EVENTS));
}
