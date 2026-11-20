import { createHash, randomUUID } from "node:crypto";
import { existsSync } from "node:fs";
import {
	adminHttpRoutesDisabled,
	adminIpAllowlistConfigured,
} from "./admin-access.js";
import { DEV_MODE } from "./config.js";
import {
	readJsonFile,
	withFileLock,
	writeJsonFileAtomic,
} from "./file-store.js";
import { logger } from "./logger.js";
import { getPgPool } from "./pg-storage.js";

export type ComplianceAuditEventType = "policy-update" | "ai-incident";

export type ComplianceAuditEvent = {
	id: string;
	at: string;
	type: ComplianceAuditEventType;
	actor: string;
	clientId?: string;
	severity?: "low" | "medium" | "high" | "critical";
	summary: string;
	details?: Record<string, unknown>;
	/** SHA-256 chain: hash of previous entry (or genesis constant for first hashed row). */
	prevEntryHash?: string;
	/** SHA-256 of `prevEntryHash + '\\n' + canonicalBody`. */
	entryHash?: string;
};

type ReadinessCheck = {
	name: string;
	pass: boolean;
	value: string | number | boolean;
	target: string;
	evidence: string;
};

const COMPLIANCE_AUDIT_FILE =
	process.env.COMPLIANCE_AUDIT_FILE ?? "./data/compliance-audit-log.json";
const MAX_AUDIT_EVENTS = Math.max(
	200,
	Number(process.env.COMPLIANCE_AUDIT_MAX_EVENTS ?? 10_000),
);

const GENESIS_PREV =
	process.env.COMPLIANCE_AUDIT_GENESIS_HASH ??
	"sentinel:compliance-audit:genesis:v1";

function stableStringify(value: unknown): string {
	if (value === null || typeof value !== "object") return JSON.stringify(value);
	if (Array.isArray(value)) return `[${value.map(stableStringify).join(",")}]`;
	const o = value as Record<string, unknown>;
	const keys = Object.keys(o).sort();
	return `{${keys.map((k) => `${JSON.stringify(k)}:${stableStringify(o[k])}`).join(",")}}`;
}

function canonicalAuditBody(
	e: Pick<
		ComplianceAuditEvent,
		"type" | "actor" | "clientId" | "severity" | "summary" | "details"
	>,
): string {
	return stableStringify({
		type: e.type,
		actor: e.actor,
		clientId: e.clientId,
		severity: e.severity,
		summary: e.summary,
		details: e.details,
	});
}

function hashEntry(prevHex: string, bodyCanon: string): string {
	return createHash("sha256")
		.update(`${prevHex}\n${bodyCanon}`, "utf8")
		.digest("hex");
}

function complianceEventFromRow(row: {
	event_id: string;
	occurred_at: string | Date;
	event_type: ComplianceAuditEventType;
	actor_ref: string;
	client_id: string | null;
	severity: ComplianceAuditEvent["severity"] | null;
	summary: string;
	details: Record<string, unknown> | null;
	previous_event_hash: string;
	event_hash: string;
}): ComplianceAuditEvent {
	return {
		id: row.event_id,
		at: new Date(row.occurred_at).toISOString(),
		type: row.event_type,
		actor: row.actor_ref,
		clientId: row.client_id ?? undefined,
		severity: row.severity ?? undefined,
		summary: row.summary,
		details: row.details ?? undefined,
		prevEntryHash: row.previous_event_hash,
		entryHash: row.event_hash,
	};
}

async function readAuditEvents(): Promise<ComplianceAuditEvent[]> {
	if (process.env.DATABASE_URL?.trim()) {
		const pool = await getPgPool();
		if (!pool)
			throw new Error("PostgreSQL compliance-audit authority is unavailable");
		const result = await pool.query<{
			event_id: string;
			occurred_at: string | Date;
			event_type: ComplianceAuditEventType;
			actor_ref: string;
			client_id: string | null;
			severity: ComplianceAuditEvent["severity"] | null;
			summary: string;
			details: Record<string, unknown> | null;
			previous_event_hash: string;
			event_hash: string;
		}>("SELECT * FROM rep_compliance_audit ORDER BY sequence ASC");
		return result.rows.map(complianceEventFromRow);
	}
	return readJsonFile<ComplianceAuditEvent[]>(COMPLIANCE_AUDIT_FILE, []);
}

export async function appendComplianceAuditEvent(
	event: Omit<
		ComplianceAuditEvent,
		"id" | "at" | "prevEntryHash" | "entryHash"
	>,
): Promise<ComplianceAuditEvent> {
	if (process.env.DATABASE_URL?.trim()) {
		const pool = await getPgPool();
		if (!pool)
			throw new Error("PostgreSQL compliance-audit authority is unavailable");
		const client = await pool.connect();
		let began = false;
		try {
			await client.query("BEGIN");
			began = true;
			await client.query(
				"SELECT pg_advisory_xact_lock(hashtext('rep_compliance_audit_chain'))",
			);
			const previous = await client.query<{ event_hash: string }>(
				"SELECT event_hash FROM rep_compliance_audit ORDER BY sequence DESC LIMIT 1",
			);
			const prevEntryHash = previous.rows[0]?.event_hash ?? GENESIS_PREV;
			const id = `ca_${randomUUID()}`;
			const at = new Date().toISOString();
			const body = canonicalAuditBody(event);
			const entryHash = hashEntry(prevEntryHash, body);
			const appended: ComplianceAuditEvent = {
				...event,
				id,
				at,
				prevEntryHash,
				entryHash,
			};
			await client.query(
				`INSERT INTO rep_compliance_audit
				 (event_id,occurred_at,event_type,actor_ref,client_id,severity,summary,details,
				  previous_event_hash,event_hash)
				 VALUES ($1,$2::timestamptz,$3,$4,$5,$6,$7,$8::jsonb,$9,$10)`,
				[
					id,
					at,
					event.type,
					event.actor,
					event.clientId ?? null,
					event.severity ?? null,
					event.summary,
					event.details ? JSON.stringify(event.details) : null,
					prevEntryHash,
					entryHash,
				],
			);
			await client.query(
				`INSERT INTO rep_security_outbox
				 (outbox_id,tenant_id,aggregate_type,aggregate_id,topic,payload,idempotency_key)
				 VALUES ($1,$2,'compliance_audit',$3,'security.compliance-audit.recorded',$4::jsonb,$5)`,
				[
					randomUUID(),
					event.clientId ?? "_platform",
					id,
					JSON.stringify({
						eventId: id,
						eventType: event.type,
						eventHash: entryHash,
						occurredAt: at,
					}),
					`compliance-audit:${id}`,
				],
			);
			await client.query("COMMIT");
			logger.info(
				{ eventType: "sentinel.compliance.audit", ...appended },
				"Compliance audit event",
			);
			return appended;
		} catch (error) {
			if (began) await client.query("ROLLBACK").catch(() => undefined);
			throw error;
		} finally {
			client.release();
		}
	}
	let appended: ComplianceAuditEvent | undefined;
	await withFileLock(COMPLIANCE_AUDIT_FILE, () => {
		const onDisk = readJsonFile<ComplianceAuditEvent[]>(
			COMPLIANCE_AUDIT_FILE,
			[],
		);
		const last = onDisk[onDisk.length - 1];
		const prevEntryHash = last?.entryHash ?? GENESIS_PREV;

		const id = `ca_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 8)}`;
		const at = new Date().toISOString();
		const body = canonicalAuditBody({
			...event,
			type: event.type,
			actor: event.actor,
		});
		const entryHash = hashEntry(prevEntryHash, body);

		appended = {
			...event,
			id,
			at,
			prevEntryHash,
			entryHash,
		};
		const merged = [...onDisk, appended].slice(-MAX_AUDIT_EVENTS);
		writeJsonFileAtomic(COMPLIANCE_AUDIT_FILE, merged);
	});
	if (!appended) throw new Error("Failed to append compliance audit event");
	logger.info(
		{ eventType: "sentinel.compliance.audit", ...appended },
		"Compliance audit event",
	);
	return appended;
}

export type ComplianceAuditVerification = {
	ok: boolean;
	entries: number;
	legacyUnchained?: number;
	brokenAt?: number;
	reason?: string;
};

/** Verify hash-chain integrity (entries without `entryHash` are counted as legacy and skipped for chain math). */
export async function verifyComplianceAuditLog(): Promise<ComplianceAuditVerification> {
	const events = await readAuditEvents();
	let prev = GENESIS_PREV;
	let legacy = 0;
	for (let i = 0; i < events.length; i++) {
		const e = events[i];
		if (!e.entryHash || !e.prevEntryHash) {
			legacy++;
			continue;
		}
		if (e.prevEntryHash !== prev) {
			return {
				ok: false,
				entries: events.length,
				legacyUnchained: legacy,
				brokenAt: i,
				reason: "prevEntryHash does not match prior entryHash",
			};
		}
		const body = canonicalAuditBody(e);
		const expected = hashEntry(e.prevEntryHash, body);
		if (expected !== e.entryHash) {
			return {
				ok: false,
				entries: events.length,
				legacyUnchained: legacy,
				brokenAt: i,
				reason: "entryHash mismatch (tampered or corrupted)",
			};
		}
		prev = e.entryHash;
	}
	return { ok: true, entries: events.length, legacyUnchained: legacy };
}

export async function listComplianceAuditEvents(
	limit = 100,
	type?: ComplianceAuditEventType,
): Promise<ComplianceAuditEvent[]> {
	const events = await readAuditEvents();
	const filtered = type ? events.filter((e) => e.type === type) : events;
	const capped = filtered.slice(-Math.min(limit, 1000));
	return capped.reverse();
}

async function countRecentEvents(days: number): Promise<number> {
	if (process.env.DATABASE_URL?.trim()) {
		const pool = await getPgPool();
		if (!pool)
			throw new Error("PostgreSQL compliance-audit authority is unavailable");
		const result = await pool.query<{ count: string }>(
			`SELECT count(*)::text AS count FROM rep_compliance_audit
			 WHERE occurred_at >= now() - ($1::int * interval '1 day')`,
			[Math.max(1, Math.trunc(days))],
		);
		return Number(result.rows[0]?.count ?? 0);
	}
	const sinceMs = Date.now() - days * 24 * 60 * 60 * 1000;
	return (await readAuditEvents()).filter(
		(e) => new Date(e.at).getTime() >= sinceMs,
	).length;
}

function docExists(path: string): boolean {
	return existsSync(path);
}

export async function iso42001ReadinessStatus() {
	const [chain, recentAuditEvents30d] = await Promise.all([
		verifyComplianceAuditLog(),
		countRecentEvents(30),
	]);
	const checks: ReadinessCheck[] = [
		{
			name: "admin_api_key_strength",
			pass: (process.env.ADMIN_API_KEY?.length ?? 0) >= 32,
			value: process.env.ADMIN_API_KEY?.length ?? 0,
			target: ">= 32 chars",
			evidence: "Runtime environment",
		},
		{
			name: "proxy_secret_encryption_key_set",
			pass: Boolean(
				process.env.PROXY_ENCRYPTION_KEY || process.env.ADMIN_API_KEY,
			),
			value: Boolean(
				process.env.PROXY_ENCRYPTION_KEY || process.env.ADMIN_API_KEY,
			),
			target: "true",
			evidence: "Runtime environment",
		},
		{
			name: "signed_receipts_enabled",
			pass: (process.env.SHADOW_RECEIPTS_ENABLED ?? "true") !== "false",
			value: (process.env.SHADOW_RECEIPTS_ENABLED ?? "true") !== "false",
			target: "true",
			evidence: "Runtime environment",
		},
		{
			name: "slo_thresholds_configured",
			pass:
				Number(process.env.SLO_P95_MS_MAX ?? 25) > 0 &&
				Number(process.env.SLO_P99_MS_MAX ?? 60) > 0 &&
				Number(process.env.SLO_OBSERVE_REPUTATION_RATE_MAX_PCT ?? 1.0) >= 0,
			value: `p95=${Number(process.env.SLO_P95_MS_MAX ?? 25)}, p99=${Number(process.env.SLO_P99_MS_MAX ?? 60)}`,
			target: "non-zero thresholds",
			evidence: "/admin/slo",
		},
		{
			name: "trusted_proxy_mode_enabled",
			pass: (process.env.TRUST_PROXY ?? "false") === "true",
			value: (process.env.TRUST_PROXY ?? "false") === "true",
			target: "true",
			evidence: "Runtime environment (TRUST_PROXY)",
		},
		{
			name: "global_rate_limits_configured",
			pass:
				Number(process.env.GLOBAL_RATE_LIMIT_WINDOW_MS ?? 60_000) > 0 &&
				Number(process.env.GLOBAL_RATE_LIMIT_IP_MAX ?? 120) > 0 &&
				Number(process.env.GLOBAL_RATE_LIMIT_AUTH_MAX ?? 600) > 0,
			value: `windowMs=${Number(process.env.GLOBAL_RATE_LIMIT_WINDOW_MS ?? 60_000)}, ipMax=${Number(process.env.GLOBAL_RATE_LIMIT_IP_MAX ?? 120)}, authMax=${Number(process.env.GLOBAL_RATE_LIMIT_AUTH_MAX ?? 600)}`,
			target: "all > 0",
			evidence: "Runtime environment (GLOBAL_RATE_LIMIT_*)",
		},
		{
			name: "admin_surface_network_restricted",
			pass:
				DEV_MODE || adminIpAllowlistConfigured() || adminHttpRoutesDisabled(),
			value: `${adminIpAllowlistConfigured() ? "allowlist" : "no-allowlist"};${adminHttpRoutesDisabled() ? "admin-http-off" : "admin-http-on"}`,
			target: "ADMIN_IP_ALLOWLIST and/or ADMIN_HTTP_DISABLED in production",
			evidence: "Runtime environment",
		},
		{
			name: "iso_risk_register_present",
			pass: docExists("docs/compliance/iso42001/risk-register.md"),
			value: docExists("docs/compliance/iso42001/risk-register.md"),
			target: "true",
			evidence: "Repository artifact",
		},
		{
			name: "iso_incident_runbook_present",
			pass: docExists(
				"docs/compliance/iso42001/ai-incident-response-runbook.md",
			),
			value: docExists(
				"docs/compliance/iso42001/ai-incident-response-runbook.md",
			),
			target: "true",
			evidence: "Repository artifact",
		},
		{
			name: "iso_model_dependency_register_present",
			pass: docExists(
				"docs/compliance/iso42001/model-and-dependency-register.md",
			),
			value: docExists(
				"docs/compliance/iso42001/model-and-dependency-register.md",
			),
			target: "true",
			evidence: "Repository artifact",
		},
		{
			name: "recent_compliance_audit_activity_30d",
			pass: recentAuditEvents30d > 0,
			value: recentAuditEvents30d,
			target: "> 0",
			evidence: COMPLIANCE_AUDIT_FILE,
		},
		{
			name: "compliance_audit_hash_chain_intact",
			pass: chain.ok || chain.entries === 0,
			value: chain.ok ? "ok" : (chain.reason ?? "broken"),
			target: "verifyComplianceAuditLog ok (or empty log)",
			evidence: COMPLIANCE_AUDIT_FILE,
		},
	];

	const failedChecks = checks.filter((c) => !c.pass).map((c) => c.name);
	return {
		status: failedChecks.length === 0 ? "pass" : "fail",
		standard: "ISO/IEC 42001",
		checks,
		failedChecks,
		evidence: {
			auditAuthority: process.env.DATABASE_URL?.trim()
				? "postgresql"
				: COMPLIANCE_AUDIT_FILE,
			recentAuditEvents30d,
			auditChainVerification: chain,
		},
		note: "Readiness controls are implemented; formal certification requires external audit.",
	};
}
