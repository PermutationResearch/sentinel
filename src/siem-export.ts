/**
 * siem-export.ts — Stream policy decision events to Splunk HEC, Datadog Logs, or S3 batch.
 *
 * Events are buffered per tenant and flushed on batch size or interval. Failures are
 * logged and dropped — SIEM export must never block the request path.
 */

import { createHash } from "node:crypto";
import { appendFile, mkdir } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import {
	assertSafeWebhookTarget,
	fetchPinnedUrl,
} from "./helpers/dns-safety.js";
import { logger } from "./logger.js";
import type { ObsEvent } from "./observability.js";
import { getProxyClientAuthoritative } from "./proxy-store.js";

// ─── Types ────────────────────────────────────────────────────────────────────

export type SplunkHecDestination = {
	type: "splunk-hec";
	url: string;
	token: string;
	index?: string;
	sourcetype?: string;
};

export type DatadogDestination = {
	type: "datadog";
	apiKey: string;
	site?: string; // e.g. datadoghq.com, datadoghq.eu
	service?: string;
};

export type S3BatchDestination = {
	type: "s3-batch";
	/** Local directory for JSONL batch files (dev / air-gapped). Sync to S3 via your pipeline. */
	localDir?: string;
	/** Optional HTTPS ingest webhook that accepts JSON array payloads. */
	webhookUrl?: string;
	prefix?: string;
};

export type ElasticDestination = {
	type: "elastic";
	url: string;
	apiKey: string;
	index?: string;
};

export type AzureMonitorDestination = {
	type: "azure-monitor";
	workspaceId: string;
	sharedKey: string;
	logType?: string;
};

export type SiemDestination =
	| SplunkHecDestination
	| DatadogDestination
	| S3BatchDestination
	| ElasticDestination
	| AzureMonitorDestination;

export type SiemExportConfig = {
	enabled: boolean;
	destinations: SiemDestination[];
	batchSize?: number;
	flushIntervalMs?: number;
};

type SiemRecord = {
	event_id: string;
	source: "sentinel-policy-gateway";
	tenant_id: string;
	request_id: string;
	trace_id: string;
	decision: string;
	reason_codes: string[];
	policy_version: string;
	threat_tag?: string;
	agent_ref?: string | null;
	latency_ms: number;
	at: string;
	details?: Record<string, unknown>;
};

// ─── Buffer ───────────────────────────────────────────────────────────────────

const DEFAULT_BATCH = Number(process.env.SIEM_BATCH_SIZE ?? 25);
const DEFAULT_FLUSH_MS = Number(process.env.SIEM_FLUSH_INTERVAL_MS ?? 5_000);
const LOCAL_SIEM_DIR = process.env.SIEM_LOCAL_DIR ?? "./data/siem-export";
const SIEM_RESPONSE_MAX_BYTES = 64 * 1024;

const buffers = new Map<string, SiemRecord[]>();
const flushTimers = new Map<string, ReturnType<typeof setInterval>>();

function agentRef(agentId?: number): string | null {
	if (agentId === undefined) return null;
	return `sha256:${createHash("sha256").update(String(agentId)).digest("hex")}`;
}

function toSiemRecord(event: ObsEvent): SiemRecord {
	return {
		event_id: `${event.requestId}:${event.at}`,
		source: "sentinel-policy-gateway",
		tenant_id: event.tenantId,
		request_id: event.requestId,
		trace_id: event.traceId,
		decision: event.decision,
		reason_codes: event.reasonCodes ?? [],
		policy_version:
			typeof event.details?.policyVersion === "string"
				? event.details.policyVersion
				: "unknown",
		threat_tag: event.threatTag,
		agent_ref: agentRef(event.agentId),
		latency_ms: event.latencyMs,
		at: event.at,
		details: sanitizeDetails(event.details),
	};
}

/** Strip prompt/response bodies — metadata only, matching zero-retention posture. */
function sanitizeDetails(
	details: ObsEvent["details"],
): Record<string, unknown> | undefined {
	if (!details || typeof details !== "object") return undefined;
	const out: Record<string, unknown> = {};
	for (const [k, v] of Object.entries(details)) {
		if (/prompt|response|body|content|message/i.test(k)) continue;
		out[k] = v;
	}
	return Object.keys(out).length > 0 ? out : undefined;
}

async function resolveConfig(
	tenantId: string,
): Promise<SiemExportConfig | null> {
	const client = await getProxyClientAuthoritative(tenantId);
	const cfg = client?.siemExport;
	if (cfg?.enabled && cfg.destinations.length > 0) return cfg;

	// Global env fallback (single-tenant / dev)
	const globalDests: SiemDestination[] = [];
	const splunkUrl = process.env.SIEM_SPLUNK_HEC_URL?.trim();
	const splunkToken = process.env.SIEM_SPLUNK_HEC_TOKEN?.trim();
	if (splunkUrl && splunkToken) {
		globalDests.push({
			type: "splunk-hec",
			url: splunkUrl,
			token: splunkToken,
			index: process.env.SIEM_SPLUNK_INDEX,
			sourcetype: process.env.SIEM_SPLUNK_SOURCETYPE ?? "sentinel:policy",
		});
	}
	const ddKey = process.env.SIEM_DATADOG_API_KEY?.trim();
	if (ddKey) {
		globalDests.push({
			type: "datadog",
			apiKey: ddKey,
			site: process.env.SIEM_DATADOG_SITE ?? "datadoghq.com",
			service: process.env.SIEM_DATADOG_SERVICE ?? "sentinel",
		});
	}
	if (process.env.SIEM_S3_LOCAL === "1" || process.env.SIEM_S3_WEBHOOK_URL) {
		globalDests.push({
			type: "s3-batch",
			localDir: process.env.SIEM_S3_LOCAL === "1" ? LOCAL_SIEM_DIR : undefined,
			webhookUrl: process.env.SIEM_S3_WEBHOOK_URL,
			prefix: process.env.SIEM_S3_PREFIX ?? "sentinel/decisions",
		});
	}
	const elasticUrl = process.env.SIEM_ELASTIC_URL?.trim();
	const elasticKey = process.env.SIEM_ELASTIC_API_KEY?.trim();
	if (elasticUrl && elasticKey) {
		globalDests.push({
			type: "elastic",
			url: elasticUrl,
			apiKey: elasticKey,
			index: process.env.SIEM_ELASTIC_INDEX ?? "sentinel-policy",
		});
	}
	const azureWorkspace = process.env.SIEM_AZURE_WORKSPACE_ID?.trim();
	const azureKey = process.env.SIEM_AZURE_SHARED_KEY?.trim();
	if (azureWorkspace && azureKey) {
		globalDests.push({
			type: "azure-monitor",
			workspaceId: azureWorkspace,
			sharedKey: azureKey,
			logType: process.env.SIEM_AZURE_LOG_TYPE ?? "SentinelPolicyGateway",
		});
	}
	if (globalDests.length === 0) return null;
	return {
		enabled: true,
		destinations: globalDests,
		batchSize: DEFAULT_BATCH,
		flushIntervalMs: DEFAULT_FLUSH_MS,
	};
}

function scheduleFlush(tenantId: string, cfg: SiemExportConfig): void {
	if (flushTimers.has(tenantId)) return;
	const ms = cfg.flushIntervalMs ?? DEFAULT_FLUSH_MS;
	const timer = setInterval(() => {
		void flushBuffer(tenantId, cfg);
	}, ms);
	flushTimers.set(tenantId, timer);
}

/** Enqueue a decision event for SIEM export. Fire-and-forget. */
export function enqueueSiemExport(event: ObsEvent): void {
	if (!event.clientId && !event.tenantId) return;
	const tenantId = event.clientId ?? event.tenantId;
	void resolveConfig(tenantId)
		.then((cfg) => {
			if (!cfg?.enabled) return;
			const batchSize = cfg.batchSize ?? DEFAULT_BATCH;
			const buf = buffers.get(tenantId) ?? [];
			buf.push(toSiemRecord(event));
			buffers.set(tenantId, buf);
			scheduleFlush(tenantId, cfg);
			if (buf.length >= batchSize) void flushBuffer(tenantId, cfg);
		})
		.catch((error) =>
			logger.warn(
				{
					err: error instanceof Error ? error.message : String(error),
					tenantId,
				},
				"SIEM tenant configuration lookup failed",
			),
		);
}

async function flushBuffer(
	tenantId: string,
	cfg: SiemExportConfig,
): Promise<void> {
	const buf = buffers.get(tenantId);
	if (!buf || buf.length === 0) return;
	buffers.set(tenantId, []);

	await Promise.allSettled(
		cfg.destinations.map((dest) => sendBatch(tenantId, dest, buf)),
	);
}

async function sendBatch(
	tenantId: string,
	dest: SiemDestination,
	records: SiemRecord[],
): Promise<void> {
	try {
		switch (dest.type) {
			case "splunk-hec":
				await sendSplunkHec(dest, records);
				break;
			case "datadog":
				await sendDatadog(dest, records);
				break;
			case "s3-batch":
				await sendS3Batch(tenantId, dest, records);
				break;
			case "elastic":
				await sendElastic(dest, records);
				break;
			case "azure-monitor":
				await sendAzureMonitor(dest, records);
				break;
		}
	} catch (err) {
		logger.warn(
			{ err, tenantId, destType: dest.type, count: records.length },
			"SIEM export flush failed",
		);
	}
}

async function postPinnedSiem(
	url: string,
	headers: Record<string, string>,
	body: string,
	timeoutMs: number,
): Promise<Response> {
	const safeTarget = await assertSafeWebhookTarget(url);
	return fetchPinnedUrl(safeTarget, {
		kind: "webhook",
		method: "POST",
		headers,
		body,
		timeoutMs,
		maxBytes: SIEM_RESPONSE_MAX_BYTES,
	});
}

function safeSiemLocalDir(localDir: string): string {
	const root = resolve(LOCAL_SIEM_DIR);
	const dir = resolve(localDir);
	if (dir !== root && !dir.startsWith(`${root}/`)) {
		throw new Error("SIEM localDir must stay under SIEM_LOCAL_DIR");
	}
	return dir;
}

async function sendSplunkHec(
	dest: SplunkHecDestination,
	records: SiemRecord[],
): Promise<void> {
	// Splunk HEC accepts newline-delimited JSON events
	const body = records
		.map((r) =>
			JSON.stringify({
				time: Math.floor(new Date(r.at).getTime() / 1000),
				event: r,
				index: dest.index,
				sourcetype: dest.sourcetype ?? "sentinel:policy",
			}),
		)
		.join("\n");

	const res = await postPinnedSiem(
		dest.url,
		{
			Authorization: `Splunk ${dest.token}`,
			"Content-Type": "application/json",
		},
		body,
		10_000,
	);
	if (!res.ok) {
		throw new Error(`Splunk HEC HTTP ${res.status}`);
	}
}

async function sendDatadog(
	dest: DatadogDestination,
	records: SiemRecord[],
): Promise<void> {
	const site = dest.site ?? "datadoghq.com";
	const url = `https://http-intake.logs.${site}/api/v2/logs`;
	const body = records.map((r) => ({
		ddsource: "sentinel",
		ddtags: `tenant:${r.tenant_id},decision:${r.decision}`,
		hostname: "sentinel-policy-gateway",
		service: dest.service ?? "sentinel",
		message: JSON.stringify(r),
		status: r.decision.startsWith("blocked") ? "warn" : "info",
	}));

	const res = await postPinnedSiem(
		url,
		{
			"Content-Type": "application/json",
			"DD-API-KEY": dest.apiKey,
		},
		JSON.stringify(body),
		10_000,
	);
	if (!res.ok) {
		throw new Error(`Datadog logs HTTP ${res.status}`);
	}
}

async function sendS3Batch(
	tenantId: string,
	dest: S3BatchDestination,
	records: SiemRecord[],
): Promise<void> {
	const jsonl = `${records.map((r) => JSON.stringify(r)).join("\n")}\n`;
	const date = new Date().toISOString().slice(0, 10);
	const prefix = dest.prefix ?? "sentinel/decisions";
	const filename = `${prefix}/${tenantId}/${date}.jsonl`;

	if (dest.localDir) {
		const path = join(
			safeSiemLocalDir(dest.localDir),
			tenantId,
			`${date}.jsonl`,
		);
		await mkdir(dirname(path), { recursive: true });
		await appendFile(path, jsonl, "utf8");
	}

	if (dest.webhookUrl) {
		const res = await postPinnedSiem(
			dest.webhookUrl,
			{ "Content-Type": "application/json" },
			JSON.stringify({
				bucket_key: filename,
				tenant_id: tenantId,
				record_count: records.length,
				records,
			}),
			15_000,
		);
		if (!res.ok) {
			throw new Error(`S3 batch webhook HTTP ${res.status}`);
		}
	}
}

async function sendElastic(
	dest: ElasticDestination,
	records: SiemRecord[],
): Promise<void> {
	const index = dest.index ?? "sentinel-policy";
	const body = `${records
		.map(
			(r) =>
				JSON.stringify({
					index: { _index: index },
				}) +
				"\n" +
				JSON.stringify({ "@timestamp": r.at, ...r }),
		)
		.join("\n")}\n`;

	const res = await postPinnedSiem(
		`${dest.url.replace(/\/$/, "")}/_bulk`,
		{
			"Content-Type": "application/x-ndjson",
			Authorization: `ApiKey ${dest.apiKey}`,
		},
		body,
		15_000,
	);
	if (!res.ok) {
		throw new Error(`Elastic bulk HTTP ${res.status}`);
	}
}

async function sendAzureMonitor(
	dest: AzureMonitorDestination,
	records: SiemRecord[],
): Promise<void> {
	const logType = dest.logType ?? "SentinelPolicyGateway";
	const body = JSON.stringify(records);
	const date = new Date().toUTCString();
	const contentLength = Buffer.byteLength(body, "utf8");
	const stringToSign = `POST\n${contentLength}\napplication/json\nx-ms-date:${date}\n/api/logs`;
	const crypto = await import("node:crypto");
	const signature = crypto
		.createHmac("sha256", Buffer.from(dest.sharedKey, "base64"))
		.update(stringToSign, "utf8")
		.digest("base64");
	const auth = `SharedKey ${dest.workspaceId}:${signature}`;
	const url = `https://${dest.workspaceId}.ods.opinsights.azure.com/api/logs?api-version=2016-04-01`;

	const res = await postPinnedSiem(
		url,
		{
			"Content-Type": "application/json",
			"Log-Type": logType,
			"x-ms-date": date,
			Authorization: auth,
		},
		body,
		15_000,
	);
	if (!res.ok) {
		throw new Error(`Azure Monitor HTTP ${res.status}`);
	}
}

/** Flush all pending buffers — call on shutdown. */
export async function flushAllSiemBuffers(): Promise<void> {
	const tasks: Promise<void>[] = [];
	for (const [tenantId, buf] of buffers.entries()) {
		if (buf.length === 0) continue;
		const cfg = await resolveConfig(tenantId);
		if (cfg) tasks.push(flushBuffer(tenantId, cfg));
	}
	await Promise.allSettled(tasks);
	for (const timer of flushTimers.values()) clearInterval(timer);
	flushTimers.clear();
}
