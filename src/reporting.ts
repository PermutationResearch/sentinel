/**
 * Proxy metrics aggregation and scheduled report delivery.
 *
 * Changes from v1:
 *   - recordProxyMetric now updates in-memory state synchronously (fast path)
 *     and enqueues a low-priority persist job — the request path never blocks
 *     on file I/O.
 *   - Persist jobs are deduplicated: only one outstanding persist per clientId
 *     at a time (subsequent calls within the same batch are no-ops).
 */

import {
	fileMtimeMs,
	readJsonFile,
	withFileLock,
	writeJsonFileAtomic,
} from "./file-store.js";
import {
	assertSafeWebhookTarget,
	fetchPinnedUrl,
} from "./helpers/dns-safety.js";
import { enqueueJob } from "./job-queue.js";
import { logger } from "./logger.js";
import { listProxyClients, type ReportContact } from "./proxy-store.js";
import { getErrorMessage } from "./utils/errors.js";

export type MetricDelta = {
	requests?: number;
	blockedInjection?: number;
	blockedReputation?: number;
	forwarded2xx?: number;
	forwarded4xx?: number;
	forwarded5xx?: number;
	upstreamError?: number;
	degradedInspections?: number;
	riskyRequests?: number;
	surchargeUnits?: number;
	latencyMsTotal?: number;
	latencySamples?: number;
};

type DayStats = Required<MetricDelta>;

type MetricsDb = {
	byDate: Record<string, Record<string, DayStats>>;
	lastDailySentDate?: string;
	lastWeeklySentKey?: string;
};

const DB_FILE =
	process.env.REPORTING_DB_FILE ?? "./data/reporting-metrics.json";
const DAILY_HOUR_UTC = Number(process.env.REPORT_DAILY_UTC_HOUR ?? 14);
const WEEKLY_DAY_UTC = Number(process.env.REPORT_WEEKLY_UTC_DAY ?? 1); // Monday
const WEEKLY_HOUR_UTC = Number(process.env.REPORT_WEEKLY_UTC_HOUR ?? 15);
const CHECK_MS = Number(process.env.REPORT_CHECK_INTERVAL_MS ?? 60_000);
const COST_PER_ATTACK_USD = Number(
	process.env.REPORT_ESTIMATED_COST_PER_ATTACK_USD ?? 0.02,
);
const BRAND_RISK_PER_ATTACK = Number(
	process.env.REPORT_ESTIMATED_BRAND_RISK_USD ?? 0.1,
);
const ENABLED = (process.env.REPORTS_ENABLED ?? "true") === "true";

const zeroStats = (): DayStats => ({
	requests: 0,
	blockedInjection: 0,
	blockedReputation: 0,
	forwarded2xx: 0,
	forwarded4xx: 0,
	forwarded5xx: 0,
	upstreamError: 0,
	degradedInspections: 0,
	riskyRequests: 0,
	surchargeUnits: 0,
	latencyMsTotal: 0,
	latencySamples: 0,
});

let mtime = 0;
let db: MetricsDb = { byDate: {} };

// Track which (date, clientId) keys have an outstanding persist job
const pendingPersists = new Set<string>();

function refresh(force = false) {
	const next = fileMtimeMs(DB_FILE);
	if (!force && next <= mtime) return;
	db = readJsonFile<MetricsDb>(DB_FILE, { byDate: {} });
	mtime = next;
}

async function persist(): Promise<void> {
	await withFileLock(DB_FILE, () => {
		const onDisk = readJsonFile<MetricsDb>(DB_FILE, { byDate: {} });
		const merged: MetricsDb = {
			byDate: mergeByDate(onDisk.byDate, db.byDate),
			lastDailySentDate: db.lastDailySentDate ?? onDisk.lastDailySentDate,
			lastWeeklySentKey: db.lastWeeklySentKey ?? onDisk.lastWeeklySentKey,
		};
		writeJsonFileAtomic(DB_FILE, merged);
		db = merged;
		mtime = fileMtimeMs(DB_FILE);
	});
}

function mergeByDate(
	a: Record<string, Record<string, DayStats>>,
	b: Record<string, Record<string, DayStats>>,
): Record<string, Record<string, DayStats>> {
	const out: Record<string, Record<string, DayStats>> = { ...a };
	for (const [date, clients] of Object.entries(b)) {
		out[date] ??= {};
		for (const [clientId, stats] of Object.entries(clients)) {
			out[date][clientId] = stats; // in-memory wins (most recent)
		}
	}
	return out;
}

function dateKeyUtc(d: Date): string {
	return d.toISOString().slice(0, 10);
}

function dayKeyOffset(days: number): string {
	const d = new Date();
	d.setUTCDate(d.getUTCDate() + days);
	return dateKeyUtc(d);
}

function weekKeyForLast7Days(): string {
	return `week-${dayKeyOffset(-7)}_to_${dayKeyOffset(-1)}`;
}

function addStats(base: DayStats, add: MetricDelta) {
	for (const [k, v] of Object.entries(add) as Array<
		[keyof MetricDelta, MetricDelta[keyof MetricDelta]]
	>) {
		if (!v) continue;
		base[k] += v;
	}
}

function aggregate(clientId: string, fromKey: string, toKey: string): DayStats {
	const out = zeroStats();
	const from = new Date(`${fromKey}T00:00:00.000Z`);
	const to = new Date(`${toKey}T00:00:00.000Z`);
	for (let d = new Date(from); d <= to; d.setUTCDate(d.getUTCDate() + 1)) {
		const key = dateKeyUtc(d);
		const day = db.byDate[key]?.[clientId];
		if (day) addStats(out, day);
	}
	return out;
}

function avgLatencyMs(s: DayStats): number {
	return s.latencySamples === 0
		? 0
		: Math.round((s.latencyMsTotal / s.latencySamples) * 10) / 10;
}

function makeReportText(clientId: string, period: string, s: DayStats): string {
	const blocked = s.blockedInjection + s.blockedReputation;
	const costSaved = blocked * COST_PER_ATTACK_USD;
	const brandRiskSaved = blocked * BRAND_RISK_PER_ATTACK;
	return [
		`Sentinel ${period} Report`,
		`Client: ${clientId}`,
		"",
		`Requests:              ${s.requests}`,
		`Blocked (injection):   ${s.blockedInjection}`,
		`Blocked (reputation):  ${s.blockedReputation}`,
		`Forwarded 2xx:         ${s.forwarded2xx}`,
		`Forwarded 4xx:         ${s.forwarded4xx}`,
		`Forwarded 5xx:         ${s.forwarded5xx}`,
		`Upstream errors:       ${s.upstreamError}`,
		`Risky requests:        ${s.riskyRequests}`,
		`Surcharge units:       ${s.surchargeUnits}`,
		`Degraded inspections:  ${s.degradedInspections}`,
		`Avg proxy latency:     ${avgLatencyMs(s)}ms`,
		"",
		`Estimated cost saved:            $${costSaved.toFixed(2)}`,
		`Estimated brand-risk avoided:    $${brandRiskSaved.toFixed(2)}`,
	].join("\n");
}

async function sendViaWebhook(url: string, payload: unknown) {
	const safeTarget = await assertSafeWebhookTarget(url);
	const res = await fetchPinnedUrl(safeTarget, {
		kind: "webhook",
		method: "POST",
		headers: { "content-type": "application/json" },
		body: JSON.stringify(payload),
		timeoutMs: 10_000,
		maxBytes: 64 * 1024,
	});
	if (!res.ok) throw new Error(`Webhook failed ${res.status}`);
}

async function sendViaResendEmail(to: string, subject: string, text: string) {
	const apiKey = process.env.RESEND_API_KEY;
	const from = process.env.REPORTS_FROM_EMAIL;
	if (!apiKey || !from)
		throw new Error("RESEND_API_KEY or REPORTS_FROM_EMAIL missing");
	const res = await fetch("https://api.resend.com/emails", {
		method: "POST",
		headers: {
			Authorization: `Bearer ${apiKey}`,
			"Content-Type": "application/json",
		},
		body: JSON.stringify({ from, to: [to], subject, text }),
	});
	if (!res.ok) throw new Error(`Resend failed ${res.status}`);
}

async function deliverContacts(
	contacts: ReportContact[],
	subject: string,
	text: string,
	payload: unknown,
) {
	for (const c of contacts) {
		try {
			if (c.type === "webhook") await sendViaWebhook(c.target, payload);
			else await sendViaResendEmail(c.target, subject, text);
		} catch (err: unknown) {
			logger.error(
				{ err: getErrorMessage(err), contactType: c.type, target: c.target },
				"Reporting delivery failed",
			);
		}
	}
}

async function runDaily(
	reportDate = dayKeyOffset(-1),
	bypassSentCheck = false,
) {
	refresh();
	if (!bypassSentCheck && db.lastDailySentDate === reportDate) return;
	const clients = listProxyClients("*");
	for (const client of clients) {
		if (!client.contacts?.length) continue;
		const s = aggregate(client.clientId, reportDate, reportDate);
		if (s.requests === 0) continue;
		const subject = `Sentinel Daily Report · ${client.clientId} · ${reportDate}`;
		const text = makeReportText(client.clientId, `Daily (${reportDate})`, s);
		const payload = {
			type: "daily-report",
			date: reportDate,
			clientId: client.clientId,
			stats: s,
			text,
		};
		await deliverContacts(client.contacts, subject, text, payload);
	}
	if (!bypassSentCheck) db.lastDailySentDate = reportDate;
	await persist();
}

async function runWeekly(bypassSentCheck = false) {
	refresh();
	const key = weekKeyForLast7Days();
	if (!bypassSentCheck && db.lastWeeklySentKey === key) return;
	const from = dayKeyOffset(-7);
	const to = dayKeyOffset(-1);
	const clients = listProxyClients("*");
	for (const client of clients) {
		if (!client.contacts?.length) continue;
		const s = aggregate(client.clientId, from, to);
		if (s.requests === 0) continue;
		const subject = `Sentinel Weekly Report · ${client.clientId} · ${from}..${to}`;
		const text = makeReportText(
			client.clientId,
			`Weekly (${from} to ${to})`,
			s,
		);
		const payload = {
			type: "weekly-report",
			from,
			to,
			clientId: client.clientId,
			stats: s,
			text,
		};
		await deliverContacts(client.contacts, subject, text, payload);
	}
	if (!bypassSentCheck) db.lastWeeklySentKey = key;
	await persist();
}

export async function sendReportsNow(
	kind: "daily" | "weekly" | "both" = "both",
	options: { todayDaily?: boolean } = {},
) {
	if (kind === "daily" || kind === "both") {
		const day = options.todayDaily ? dayKeyOffset(0) : dayKeyOffset(-1);
		await runDaily(day, true);
	}
	if (kind === "weekly" || kind === "both") await runWeekly(true);
}

async function checkSchedule() {
	if (!ENABLED) return;
	const now = new Date();
	const hour = now.getUTCHours();
	const day = now.getUTCDay();
	if (hour >= DAILY_HOUR_UTC) await runDaily();
	if (day === WEEKLY_DAY_UTC && hour >= WEEKLY_HOUR_UTC) await runWeekly();
}

/**
 * Record proxy metrics for a client.
 *
 * The in-memory update is synchronous (no blocking).  Persistence is enqueued
 * as a low-priority background job.  Duplicate persist jobs for the same key
 * within a microtask batch are collapsed.
 */
export function recordProxyMetric(clientId: string, delta: MetricDelta): void {
	if (!ENABLED) return;

	// Fast in-memory update — never blocks the request
	const today = dateKeyUtc(new Date());
	db.byDate[today] ??= {};
	db.byDate[today][clientId] ??= zeroStats();
	addStats(db.byDate[today][clientId], delta);

	// Deduplicated background persist
	const key = `${today}:${clientId}`;
	if (pendingPersists.has(key)) return;
	pendingPersists.add(key);

	enqueueJob(
		`reporting.persist:${clientId}`,
		async () => {
			pendingPersists.delete(key);
			try {
				await persist();
			} catch (err: unknown) {
				logger.warn(
					{ err: getErrorMessage(err), clientId },
					"Reporting persist failed",
				);
			}
		},
		{ priority: "low", maxRetries: 2 },
	);
}

export function startReportingScheduler(): void {
	if (!ENABLED) {
		logger.info("Reporting disabled (REPORTS_ENABLED=false)");
		return;
	}
	refresh(true);
	setTimeout(
		() =>
			checkSchedule().catch((e) =>
				logger.error({ err: e.message }, "Reporting schedule check failed"),
			),
		1_500,
	);
	setInterval(() => {
		checkSchedule().catch((e) =>
			logger.error({ err: e.message }, "Reporting schedule check failed"),
		);
	}, CHECK_MS);
	logger.info("Reporting scheduler started");
}
