/**
 * Admin routes — /admin/*
 *
 * All handlers here require the `requireApiKey` middleware applied in index.ts
 * plus a c.get("isAdmin") === true check inside each handler.
 */

import { Hono } from "hono";
import { z } from "zod";
import { allBanditStates, tenantBanditStates } from "../bandit-store.js";
import { behavioralAnomalyStats } from "../behavioral-anomaly.js";
import { cacheStats } from "../cache.js";
import {
	appendComplianceAuditEvent,
	iso42001ReadinessStatus,
	listComplianceAuditEvents,
	verifyComplianceAuditLog,
} from "../compliance.js";
import { queueStats } from "../job-queue.js";
import {
	allTenantMetrics,
	observabilityStats,
	recentEventsList,
	tenantMetricSnapshot,
} from "../observability.js";
import { redisCacheBackendName } from "../redis-cache.js";
import { sendReportsNow } from "../reporting.js";
import {
	addIoc,
	bulkImportIocs,
	listIocs,
	removeIoc,
	threatIntelStats,
} from "../threat-intel.js";
import {
	getReceiptById,
	parseSignedReceiptInput,
	verifySignedReceipt,
} from "../trust-receipts.js";
import type { HonoEnv } from "../types.js";

// ─── SLO thresholds ───────────────────────────────────────────────────────────

const SLO_P95_MS_MAX = Number(process.env.SLO_P95_MS_MAX ?? 25);
const SLO_P99_MS_MAX = Number(process.env.SLO_P99_MS_MAX ?? 60);
const SLO_TRUST_DECISION_P95_MS_MAX = Number(
	process.env.SLO_TRUST_DECISION_P95_MS_MAX ?? 25,
);
const SLO_TRUST_DECISION_P99_MS_MAX = Number(
	process.env.SLO_TRUST_DECISION_P99_MS_MAX ?? 60,
);
const SLO_UPSTREAM_ERROR_RATE_MAX_PCT = Number(
	process.env.SLO_UPSTREAM_ERROR_RATE_MAX_PCT ?? 0.5,
);
const SLO_OBSERVE_REPUTATION_RATE_MAX_PCT = Number(
	process.env.SLO_OBSERVE_REPUTATION_RATE_MAX_PCT ?? 1.0,
);

// ─── Schemas ──────────────────────────────────────────────────────────────────

const AdminAIIncidentSchema = z.object({
	severity: z.enum(["low", "medium", "high", "critical"]),
	summary: z.string().min(10).max(500),
	clientId: z.string().min(1).max(120).optional(),
	details: z.record(z.unknown()).optional(),
});

// ─── Sub-app ──────────────────────────────────────────────────────────────────

export const adminRouter = new Hono<HonoEnv>();

adminRouter.get("/receipts/:receiptId", async (c) => {
	if (!c.get("isAdmin")) return c.json({ error: "Admin only" }, 403);
	const receipt = await getReceiptById(c.req.param("receiptId"));
	if (!receipt) return c.json({ error: "Receipt not found" }, 404);
	return c.json({ receipt, verified: verifySignedReceipt(receipt) });
});

adminRouter.post("/receipts/verify", async (c) => {
	if (!c.get("isAdmin")) return c.json({ error: "Admin only" }, 403);
	const body = await c.req.json().catch(() => null);
	const receipt = parseSignedReceiptInput(body);
	if (!receipt)
		return c.json({ error: "Signed receipt payload required" }, 400);
	return c.json({ verified: verifySignedReceipt(receipt) });
});

adminRouter.get("/cache-stats", async (c) => {
	if (!c.get("isAdmin")) return c.json({ error: "Admin only" }, 403);
	return c.json({ ...cacheStats(), backend: await redisCacheBackendName() });
});

adminRouter.get("/queue-stats", (c) => {
	if (!c.get("isAdmin")) return c.json({ error: "Admin only" }, 403);
	return c.json(queueStats());
});

adminRouter.get("/bandit-stats", (c) => {
	if (!c.get("isAdmin")) return c.json({ error: "Admin only" }, 403);
	const clientId = c.req.query("clientId");
	const states = clientId ? tenantBanditStates(clientId) : allBanditStates();
	return c.json({
		tenants: states.length,
		states: states.map((s) => ({
			clientId: s.clientId,
			tier: s.tier,
			totalPulls: s.totalPulls,
			updatedAt: s.updatedAt,
			arms: s.arms.map((a) => ({
				multiplier: a.multiplier,
				count: a.count,
				successRate: a.count > 0 ? +(a.reward / a.count).toFixed(3) : null,
			})),
		})),
	});
});

adminRouter.get("/metrics", (c) => {
	if (!c.get("isAdmin")) return c.json({ error: "Admin only" }, 403);
	const clientId = c.req.query("clientId");
	if (clientId) {
		const m = tenantMetricSnapshot(clientId);
		return m
			? c.json({ clientId, metrics: m })
			: c.json({ error: "No metrics for that clientId" }, 404);
	}
	return c.json({
		global: observabilityStats(),
		tenants: allTenantMetrics(),
	});
});

adminRouter.get("/slo", (c) => {
	if (!c.get("isAdmin")) return c.json({ error: "Admin only" }, 403);
	const clientId = c.req.query("clientId");
	const goodLabel = (c.req.query("goodLabel") ?? "good").toLowerCase();

	let requests = 0;
	let p95LatencyMs = 0;
	let p99LatencyMs = 0;
	let p95TrustDecisionLatencyMs = 0;
	let p99TrustDecisionLatencyMs = 0;
	let upstreamError = 0;
	let observeReputation = 0;

	if (clientId) {
		const tenant = tenantMetricSnapshot(clientId);
		if (!tenant) return c.json({ error: "No metrics for that clientId" }, 404);
		requests = tenant.requests;
		p95LatencyMs = tenant.p95LatencyMs;
		p99LatencyMs = tenant.p99LatencyMs;
		p95TrustDecisionLatencyMs = tenant.p95TrustDecisionLatencyMs;
		p99TrustDecisionLatencyMs = tenant.p99TrustDecisionLatencyMs;
		upstreamError = tenant.upstreamError;
		observeReputation = tenant.observeReputation;
	} else {
		const global = observabilityStats();
		const counters = global.globalCounters;
		requests = Object.values(counters).reduce((sum, v) => sum + v, 0);
		p95LatencyMs = global.p95LatencyMs;
		p99LatencyMs = global.p99LatencyMs;
		p95TrustDecisionLatencyMs = global.p95TrustDecisionLatencyMs;
		p99TrustDecisionLatencyMs = global.p99TrustDecisionLatencyMs;
		upstreamError = counters["upstream-error"] ?? 0;
		observeReputation = counters["observe-reputation"] ?? 0;
	}

	const upstreamErrorRatePct =
		requests > 0 ? Number(((upstreamError / requests) * 100).toFixed(3)) : 0;
	const observeReputationRatePct =
		requests > 0
			? Number(((observeReputation / requests) * 100).toFixed(3))
			: 0;

	const allEvents = recentEventsList(10_000).filter(
		(e) => !clientId || e.clientId === clientId,
	);
	const goodLabelEvents = allEvents.filter((e) => {
		const label =
			typeof e.details?.trafficLabel === "string"
				? e.details.trafficLabel.toLowerCase()
				: "";
		return label === goodLabel;
	});
	const observeReputationGoodCount = goodLabelEvents.filter(
		(e) => e.decision === "observe-reputation",
	).length;
	const goodLabelSampleSize = goodLabelEvents.length;
	const observeReputationGoodRatePct =
		goodLabelSampleSize > 0
			? Number(
					((observeReputationGoodCount / goodLabelSampleSize) * 100).toFixed(3),
				)
			: null;

	const checks = [
		{
			name: "latency_p95_ms",
			value: p95LatencyMs,
			target: `<= ${SLO_P95_MS_MAX}`,
			pass: p95LatencyMs <= SLO_P95_MS_MAX,
		},
		{
			name: "latency_p99_ms",
			value: p99LatencyMs,
			target: `<= ${SLO_P99_MS_MAX}`,
			pass: p99LatencyMs <= SLO_P99_MS_MAX,
		},
		{
			name: "trust_decision_latency_p95_ms",
			value: p95TrustDecisionLatencyMs,
			target: `<= ${SLO_TRUST_DECISION_P95_MS_MAX}`,
			pass: p95TrustDecisionLatencyMs <= SLO_TRUST_DECISION_P95_MS_MAX,
		},
		{
			name: "trust_decision_latency_p99_ms",
			value: p99TrustDecisionLatencyMs,
			target: `<= ${SLO_TRUST_DECISION_P99_MS_MAX}`,
			pass: p99TrustDecisionLatencyMs <= SLO_TRUST_DECISION_P99_MS_MAX,
		},
		{
			name: "upstream_error_rate_pct",
			value: upstreamErrorRatePct,
			target: `<= ${SLO_UPSTREAM_ERROR_RATE_MAX_PCT}`,
			pass: upstreamErrorRatePct <= SLO_UPSTREAM_ERROR_RATE_MAX_PCT,
		},
		{
			name: "observe_reputation_rate_pct",
			value: observeReputationRatePct,
			target: `<= ${SLO_OBSERVE_REPUTATION_RATE_MAX_PCT}`,
			pass: observeReputationRatePct <= SLO_OBSERVE_REPUTATION_RATE_MAX_PCT,
		},
		{
			name: "observe_reputation_rate_pct_good_label",
			value: observeReputationGoodRatePct,
			target: `<= ${SLO_OBSERVE_REPUTATION_RATE_MAX_PCT}`,
			pass:
				observeReputationGoodRatePct === null
					? true
					: observeReputationGoodRatePct <= SLO_OBSERVE_REPUTATION_RATE_MAX_PCT,
		},
	];

	const failed = checks.filter((c0) => !c0.pass).map((c0) => c0.name);

	return c.json({
		status: failed.length === 0 ? "pass" : "fail",
		scope: clientId ? "tenant" : "global",
		clientId: clientId ?? null,
		sampleSize: requests,
		goodLabel,
		goodLabelSampleSize,
		checks,
		failedChecks: failed,
		notes: [
			"observe_reputation_rate_pct is a conservative proxy for potential false-positive pressure",
			"observe_reputation_rate_pct_good_label measures the same signal on labeled known-good traffic only",
		],
	});
});

adminRouter.get("/compliance/iso42001", async (c) => {
	if (!c.get("isAdmin")) return c.json({ error: "Admin only" }, 403);
	return c.json(await iso42001ReadinessStatus());
});

adminRouter.get("/compliance/audit/verify", async (c) => {
	if (!c.get("isAdmin")) return c.json({ error: "Admin only" }, 403);
	return c.json(await verifyComplianceAuditLog());
});

adminRouter.post("/incidents/ai", async (c) => {
	if (!c.get("isAdmin")) return c.json({ error: "Admin only" }, 403);
	const body = await c.req.json().catch(() => null);
	if (!body) return c.json({ error: "Invalid JSON" }, 400);
	const parsed = AdminAIIncidentSchema.safeParse(body);
	if (!parsed.success) return c.json({ error: parsed.error.flatten() }, 422);

	const actor = c.get("user")?.email ?? "admin-key";
	const incident = await appendComplianceAuditEvent({
		type: "ai-incident",
		actor,
		clientId: parsed.data.clientId,
		severity: parsed.data.severity,
		summary: parsed.data.summary,
		details: parsed.data.details,
	});
	return c.json({ status: "logged", incident }, 201);
});

adminRouter.get("/incidents/ai", async (c) => {
	if (!c.get("isAdmin")) return c.json({ error: "Admin only" }, 403);
	const limit = Math.min(500, Number(c.req.query("limit") ?? 50));
	return c.json({
		incidents: await listComplianceAuditEvents(limit, "ai-incident"),
		count: limit,
	});
});

adminRouter.get("/events", (c) => {
	if (!c.get("isAdmin")) return c.json({ error: "Admin only" }, 403);
	const limit = Math.min(500, Number(c.req.query("limit") ?? 50));
	return c.json({ events: recentEventsList(limit), count: limit });
});

adminRouter.post("/reports/send", async (c) => {
	if (!c.get("isAdmin")) return c.json({ error: "Admin only" }, 403);
	const body = await c.req.json().catch(() => ({}));
	const kind =
		body.kind === "daily" || body.kind === "weekly" ? body.kind : "both";
	const todayDaily = Boolean(body.todayDaily);
	await sendReportsNow(kind, { todayDaily });
	return c.json({ status: "ok", sent: kind, todayDaily });
});

// ─── Threat intelligence IOC management ──────────────────────────────────────

const IocAddSchema = z.object({
	kind: z.enum([
		"prompt-hash",
		"prompt-pattern",
		"api-key-prefix",
		"caller-id",
	]),
	value: z.string().min(1).max(2000),
	source: z.string().min(1).max(100),
	severity: z.enum(["critical", "high", "medium"]),
	description: z.string().min(1).max(500),
});

const IocBulkSchema = z.array(IocAddSchema).max(1000);

adminRouter.get("/threat-intel/iocs", (c) => {
	if (!c.get("isAdmin")) return c.json({ error: "Admin only" }, 403);
	const kind = c.req.query("kind") as Parameters<typeof listIocs>[0];
	const iocs = listIocs(kind);
	return c.json({ iocs, count: iocs.length, ...threatIntelStats() });
});

adminRouter.post("/threat-intel/iocs", async (c) => {
	if (!c.get("isAdmin")) return c.json({ error: "Admin only" }, 403);
	const body = await c.req.json().catch(() => null);
	const parsed = IocAddSchema.safeParse(body);
	if (!parsed.success) return c.json({ error: parsed.error.flatten() }, 422);
	const ioc = await addIoc(parsed.data);
	return c.json({ status: "added", ioc }, 201);
});

adminRouter.post("/threat-intel/iocs/bulk", async (c) => {
	if (!c.get("isAdmin")) return c.json({ error: "Admin only" }, 403);
	const body = await c.req.json().catch(() => null);
	const parsed = IocBulkSchema.safeParse(body);
	if (!parsed.success) return c.json({ error: parsed.error.flatten() }, 422);
	const result = await bulkImportIocs(parsed.data);
	return c.json({ status: "imported", ...result }, 201);
});

adminRouter.delete("/threat-intel/iocs/:iocId", async (c) => {
	if (!c.get("isAdmin")) return c.json({ error: "Admin only" }, 403);
	const iocId = c.req.param("iocId");
	const removed = await removeIoc(iocId);
	if (!removed) return c.json({ error: "IOC not found" }, 404);
	return c.json({ status: "removed", iocId });
});

adminRouter.get("/threat-intel/stats", (c) => {
	if (!c.get("isAdmin")) return c.json({ error: "Admin only" }, 403);
	return c.json(threatIntelStats());
});

// ─── Behavioral anomaly stats ─────────────────────────────────────────────────

adminRouter.get("/behavioral-anomaly", (c) => {
	if (!c.get("isAdmin")) return c.json({ error: "Admin only" }, 403);
	return c.json(behavioralAnomalyStats());
});
