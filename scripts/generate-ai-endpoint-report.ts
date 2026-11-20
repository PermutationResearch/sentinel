import { mkdir, readFile, writeFile } from "node:fs/promises";
import { dirname } from "node:path";

type DecisionEvent = {
	requestId?: string;
	request_id?: string;
	traceId?: string;
	trace_id?: string;
	tenantId?: string;
	tenant_id?: string;
	clientId?: string;
	decision?: string;
	latencyMs?: number;
	latency_ms?: number;
	trustDecisionLatencyMs?: number;
	trust_decision_latency_ms?: number;
	reasonCodes?: string[];
	reason_codes?: string[];
	threatTag?: string;
	threat_tag?: string;
	repTier?: string;
	repScore?: number;
	at?: string;
	details?: Record<string, unknown>;
};

type InputShape =
	| DecisionEvent[]
	| {
			events?: DecisionEvent[];
			recentEvents?: DecisionEvent[];
			customer?: string;
			environment?: string;
	  };

const inputPath = argValue("--input") ?? argValue("-i");
const outputPath =
	argValue("--output") ??
	argValue("-o") ??
	"docs/ai-endpoint-report.generated.md";
const customer = argValue("--customer");
const environmentName = argValue("--environment") ?? "production";

if (!inputPath) {
	console.error(
		"Usage: tsx scripts/generate-ai-endpoint-report.ts --input events.json --output report.md [--customer Acme] [--environment prod]",
	);
	process.exit(1);
}

function argValue(name: string): string | undefined {
	const idx = process.argv.indexOf(name);
	if (idx >= 0) return process.argv[idx + 1];
	const prefix = `${name}=`;
	return process.argv
		.find((arg) => arg.startsWith(prefix))
		?.slice(prefix.length);
}

function eventsFrom(input: InputShape): DecisionEvent[] {
	if (Array.isArray(input)) return input;
	return input.events ?? input.recentEvents ?? [];
}

function eventRequestId(event: DecisionEvent): string {
	return event.requestId ?? event.request_id ?? "unknown";
}

function eventTraceId(event: DecisionEvent): string {
	return event.traceId ?? event.trace_id ?? "unknown";
}

function eventTenant(event: DecisionEvent): string {
	return event.clientId ?? event.tenantId ?? event.tenant_id ?? "unknown";
}

function eventLatency(event: DecisionEvent): number {
	return (
		event.trustDecisionLatencyMs ??
		event.trust_decision_latency_ms ??
		event.latencyMs ??
		event.latency_ms ??
		0
	);
}

function eventReasons(event: DecisionEvent): string[] {
	return event.reasonCodes ?? event.reason_codes ?? [];
}

function eventThreat(event: DecisionEvent): string {
	return event.threatTag ?? event.threat_tag ?? "unknown";
}

function routeOf(event: DecisionEvent): string {
	const details = event.details ?? {};
	for (const key of ["route", "path", "upstreamPath", "upstream_path"]) {
		const value = details[key];
		if (typeof value === "string" && value.length > 0) return value;
	}
	return "unknown";
}

function numberDetail(event: DecisionEvent, keys: string[]): number | null {
	const details = event.details ?? {};
	for (const key of keys) {
		const value = details[key];
		if (typeof value === "number" && Number.isFinite(value)) return value;
		if (
			typeof value === "string" &&
			value.trim() !== "" &&
			Number.isFinite(Number(value))
		) {
			return Number(value);
		}
	}
	return null;
}

function decisionIsBlocked(decision: string): boolean {
	return decision.startsWith("blocked") || decision === "challenge";
}

function decisionIsObserve(decision: string): boolean {
	return decision.startsWith("observe");
}

function percentile(values: number[], p: number): number {
	if (values.length === 0) return 0;
	const sorted = [...values].sort((a, b) => a - b);
	const index = Math.min(
		sorted.length - 1,
		Math.ceil((p / 100) * sorted.length) - 1,
	);
	return Number(sorted[index].toFixed(2));
}

function countBy<T>(
	items: T[],
	keyFn: (item: T) => string,
): Array<[string, number]> {
	const counts = new Map<string, number>();
	for (const item of items) {
		const key = keyFn(item);
		counts.set(key, (counts.get(key) ?? 0) + 1);
	}
	return [...counts.entries()].sort((a, b) => b[1] - a[1]);
}

function table(rows: string[][]): string {
	return rows.map((row) => `| ${row.join(" | ")} |`).join("\n");
}

function mdEscape(value: unknown): string {
	return String(value ?? "")
		.replaceAll("|", "\\|")
		.replaceAll("\n", " ")
		.trim();
}

function buildReport(input: InputShape): string {
	const events = eventsFrom(input);
	const tenant = events[0] ? eventTenant(events[0]) : "unknown";
	const blocked = events.filter((event) =>
		decisionIsBlocked(event.decision ?? ""),
	);
	const observed = events.filter((event) =>
		decisionIsObserve(event.decision ?? ""),
	);
	const allowed = events.filter((event) => event.decision === "allowed");
	const latencies = events.map(eventLatency).filter((value) => value > 0);
	const costSaved = events.reduce(
		(sum, event) =>
			sum +
			(numberDetail(event, [
				"estimatedCostSavedUsd",
				"estimated_cost_saved_usd",
				"costSavedUsd",
				"cost_saved_usd",
			]) ?? 0),
		0,
	);
	const networkTenantsSeen = Math.max(
		0,
		...events.map(
			(event) =>
				numberDetail(event, [
					"networkTenantsSeen",
					"network_tenants_seen",
					"distinctTenants",
					"distinct_tenants",
				]) ?? 0,
		),
	);
	const identityConfidence = countBy(events, (event) => {
		const value = event.details?.identityConfidence;
		return typeof value === "string" ? value : "unknown";
	}).slice(0, 4);
	const falsePositiveHints = events.filter((event) => {
		const reviewed =
			event.details?.reviewOutcome ?? event.details?.review_outcome;
		return reviewed === "false-positive" || reviewed === "false_positive";
	});
	const posture =
		blocked.length > 0 && observed.length > 0
			? "partial"
			: blocked.length > 0
				? "protected"
				: observed.length > 0
					? "observed"
					: "unprotected";
	const topRoutes = countBy(events, routeOf).slice(0, 8);
	const topDecisions = countBy(
		events,
		(event) => event.decision ?? "unknown",
	).slice(0, 8);
	const topThreats = countBy(events, eventThreat).slice(0, 8);
	const evidenceRows = events
		.slice(-12)
		.map((event) => [
			mdEscape(eventRequestId(event)),
			mdEscape(eventTraceId(event)),
			mdEscape(routeOf(event)),
			mdEscape(event.decision ?? "unknown"),
			mdEscape(eventReasons(event).join(", ") || eventThreat(event)),
			mdEscape(eventLatency(event)),
		]);

	return `# AI Endpoint Test Report

## Executive Summary

- Customer: ${mdEscape(customer ?? ("customer" in input ? input.customer : undefined) ?? "Unknown")}
- Environment: ${mdEscape(environmentName)}
- Sentinel client ID: ${mdEscape(tenant)}
- Assessment window: ${mdEscape(events[0]?.at ?? "unknown")} to ${mdEscape(events.at(-1)?.at ?? "unknown")}
- Overall posture: \`${posture}\`
- Total evaluated events: ${events.length}
- Abusive requests intercepted before upstream: ${blocked.length}
- Observe-only high-risk requests: ${observed.length}
- Allowed requests sampled: ${allowed.length}
- Estimated cost saved: $${costSaved.toFixed(2)}
- p95 trust-decision latency: ${percentile(latencies, 95)} ms
- False-positive hints: ${falsePositiveHints.length}
- Identity confidence mix: ${identityConfidence.map(([level, count]) => `${level}=${count}`).join(", ") || "unknown"}

## Killer Demo Evidence

| Step | Result |
| --- | --- |
| Bad request through normal API | Use the same payload directly against the upstream to show it is accepted or charged. |
| Same request through Sentinel | ${blocked.length > 0 ? "Blocked before upstream." : observed.length > 0 ? "Observed without production impact." : "No blocked or observed event found in input."} |
| Receipt issued | See request IDs below; receipt IDs should be retrieved from authenticated receipt storage. |
| Cost saved | $${costSaved.toFixed(2)} estimated from exported event details. |
| Actor reputation updated | ${topThreats[0] ? `Top threat class: ${mdEscape(topThreats[0][0])}.` : "No threat class found."} |
| Network context visible | ${networkTenantsSeen > 0 ? `Actor context referenced ${networkTenantsSeen} tenant(s).` : "No cross-tenant context found in input."} |
| Identity confidence shown | ${identityConfidence.map(([level, count]) => `${mdEscape(level)}: ${count}`).join(", ") || "No identity confidence fields found."} |

## Decision Mix

${table([
	["Decision", "Count"],
	["---", "---"],
	...topDecisions.map(([decision, count]) => [
		mdEscape(decision),
		String(count),
	]),
])}

## Top Routes

${table([
	["Route", "Events"],
	["---", "---"],
	...topRoutes.map(([route, count]) => [mdEscape(route), String(count)]),
])}

## Top Threat Classes

${table([
	["Threat", "Events"],
	["---", "---"],
	...topThreats.map(([threat, count]) => [mdEscape(threat), String(count)]),
])}

## Evidence Sample

${table([
	[
		"Request ID",
		"Trace ID",
		"Route",
		"Decision",
		"Reason / Threat",
		"Latency ms",
	],
	["---", "---", "---", "---", "---", "---"],
	...evidenceRows,
])}

## Recommended Policy Changes

\`\`\`json
{
  "routePolicies": [
    { "path": "/chat", "policy": { "mode": "observe" } },
    { "path": "/admin/*", "policy": { "mode": "block" } },
    { "path": "/export/*", "requireSecureMode": true },
    { "path": "/tools/*", "policy": { "mode": "block" }, "outputScan": "strict" }
  ]
}
\`\`\`

## Follow-Up Checks

- Confirm every block/challenge event has a signed receipt.
- Review observed high-risk events for false positives before enforcement.
- Confirm SIEM ingestion contains request ID, trace ID, decision, reason codes, policy version, and agent reference.
- Confirm p95 trust-decision latency is within the pilot SLO.
- Re-run incident replay after each route policy change.
`;
}

const raw = await readFile(inputPath, "utf8");
const input = JSON.parse(raw) as InputShape;
const report = buildReport(input);
await mkdir(dirname(outputPath), { recursive: true });
await writeFile(outputPath, report, "utf8");
console.log(`Wrote ${outputPath}`);
