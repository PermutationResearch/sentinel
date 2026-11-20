import { createHash, randomUUID } from "node:crypto";
import {
	readJsonFile,
	withFileLock,
	writeJsonFileAtomic,
} from "./file-store.js";
import { getPgPool, type Pool, type PoolClient } from "./pg-storage.js";

export type AgentSecurityDecision =
	| "blocked-injection"
	| "blocked-output-scan"
	| "blocked-reputation"
	| "escalated";

export type DurableAgentSecurityEvent = {
	eventId: string;
	requestId: string;
	tenantId: string;
	agentId: number;
	clientId?: string;
	decision: AgentSecurityDecision;
	at: string;
	previousHash: string | null;
	eventHash: string;
};

type SecurityHistoryDb = {
	events: DurableAgentSecurityEvent[];
	chainAnchorHash?: string | null;
};

type AgentSecurityRow = {
	event_id: string;
	request_id: string;
	tenant_id: string;
	agent_id: string | number;
	client_id: string | null;
	decision: AgentSecurityDecision;
	observed_at: string;
	previous_hash: string | null;
	event_hash: string;
};

export type LegacyAgentSecurityEvent = Omit<
	DurableAgentSecurityEvent,
	"tenantId"
> & { tenantId?: string };

const EMPTY_DB: SecurityHistoryDb = { events: [], chainAnchorHash: null };
const SECURITY_DECISIONS = new Set<AgentSecurityDecision>([
	"blocked-injection",
	"blocked-output-scan",
	"blocked-reputation",
	"escalated",
]);

function file(): string {
	return (
		process.env.AGENT_SECURITY_HISTORY_FILE ??
		"./data/agent-security-history.json"
	);
}

function stable(value: unknown): string {
	if (Array.isArray(value)) return `[${value.map(stable).join(",")}]`;
	if (value && typeof value === "object") {
		const record = value as Record<string, unknown>;
		return `{${Object.keys(record)
			.sort()
			.map((key) => `${JSON.stringify(key)}:${stable(record[key])}`)
			.join(",")}}`;
	}
	return JSON.stringify(value);
}

function eventHash(
	input: Omit<DurableAgentSecurityEvent, "eventHash">,
): string {
	return createHash("sha256").update(stable(input)).digest("hex");
}

function rowToEvent(row: AgentSecurityRow): DurableAgentSecurityEvent {
	return {
		eventId: row.event_id,
		requestId: row.request_id,
		tenantId: row.tenant_id,
		agentId: Number(row.agent_id),
		clientId: row.client_id ?? undefined,
		decision: row.decision,
		at: new Date(row.observed_at).toISOString(),
		previousHash: row.previous_hash,
		eventHash: row.event_hash,
	};
}

async function authoritativePool(): Promise<Pool | null> {
	const pool = await getPgPool();
	if (pool) return pool;
	if (process.env.DEV_MODE === "true" && !process.env.DATABASE_URL?.trim())
		return null;
	throw new Error("PostgreSQL agent-security history is unavailable");
}

async function inTransaction<T>(
	pool: Pool,
	fn: (client: PoolClient) => Promise<T>,
): Promise<T> {
	const client = await pool.connect();
	let began = false;
	try {
		await client.query("BEGIN");
		began = true;
		const result = await fn(client);
		await client.query("COMMIT");
		return result;
	} catch (error) {
		if (began) await client.query("ROLLBACK").catch(() => undefined);
		throw error;
	} finally {
		client.release();
	}
}

function identity(value: string, label: string): string {
	const normalized = value.trim();
	if (!normalized || normalized.length > 256 || normalized.includes("\0"))
		throw new Error(`${label} is invalid`);
	return normalized;
}

export function isDurableSecurityDecision(
	decision: string,
): decision is AgentSecurityDecision {
	return SECURITY_DECISIONS.has(decision as AgentSecurityDecision);
}

async function appendPostgresEvent(
	client: PoolClient,
	input: {
		requestId: string;
		tenantId: string;
		agentId: number;
		clientId?: string;
		decision: AgentSecurityDecision;
		at: string;
		eventId?: string;
	},
): Promise<{ event: DurableAgentSecurityEvent; inserted: boolean }> {
	await client.query(
		"SELECT pg_advisory_xact_lock(hashtext('rep_agent_security:' || $1))",
		[input.tenantId],
	);
	const duplicate = await client.query<AgentSecurityRow>(
		`SELECT event_id,request_id,tenant_id,agent_id,client_id,decision,
		        observed_at,previous_hash,event_hash
		 FROM rep_agent_security_history
		 WHERE tenant_id=$1 AND request_id=$2 LIMIT 1`,
		[input.tenantId, input.requestId],
	);
	if (duplicate.rows[0])
		return { event: rowToEvent(duplicate.rows[0]), inserted: false };
	const previous = await client.query<{ event_hash: string }>(
		`SELECT event_hash FROM rep_agent_security_history
		 WHERE tenant_id=$1 ORDER BY sequence DESC LIMIT 1`,
		[input.tenantId],
	);
	const base: Omit<DurableAgentSecurityEvent, "eventHash"> = {
		eventId: input.eventId ?? `ase_${randomUUID()}`,
		requestId: input.requestId,
		tenantId: input.tenantId,
		agentId: input.agentId,
		clientId: input.clientId,
		decision: input.decision,
		at: new Date(input.at).toISOString(),
		previousHash: previous.rows[0]?.event_hash ?? null,
	};
	const event: DurableAgentSecurityEvent = {
		...base,
		eventHash: eventHash(base),
	};
	await client.query(
		`INSERT INTO rep_agent_security_history
		 (event_id,tenant_id,client_id,request_id,agent_id,decision,observed_at,
		  previous_hash,event_hash)
		 VALUES ($1,$2,$3,$4,$5,$6,$7::timestamptz,$8,$9)`,
		[
			event.eventId,
			event.tenantId,
			event.clientId ?? null,
			event.requestId,
			event.agentId,
			event.decision,
			event.at,
			event.previousHash,
			event.eventHash,
		],
	);
	await client.query(
		`INSERT INTO rep_security_outbox
		 (outbox_id,tenant_id,aggregate_type,aggregate_id,topic,payload,idempotency_key)
		 VALUES ($1,$2,'agent_security_history',$3,'security.agent-history.recorded',$4::jsonb,$5)`,
		[
			randomUUID(),
			event.tenantId,
			event.eventId,
			JSON.stringify({
				eventId: event.eventId,
				requestId: event.requestId,
				tenantId: event.tenantId,
				clientId: event.clientId ?? null,
				agentId: event.agentId,
				decision: event.decision,
				eventHash: event.eventHash,
			}),
			`agent-security:${event.tenantId}:${event.requestId}`,
		],
	);
	return { event, inserted: true };
}

export async function enqueueAgentSecurityEvent(input: {
	requestId: string;
	tenantId: string;
	agentId: number;
	clientId?: string;
	decision: AgentSecurityDecision;
	at: string;
}): Promise<DurableAgentSecurityEvent> {
	const normalized = {
		...input,
		requestId: identity(input.requestId, "requestId"),
		tenantId: identity(input.tenantId, "tenantId"),
		clientId: input.clientId ? identity(input.clientId, "clientId") : undefined,
	};
	if (!Number.isSafeInteger(input.agentId) || input.agentId < 0)
		throw new Error("agentId must be a non-negative safe integer");
	if (!isDurableSecurityDecision(input.decision))
		throw new Error("Unsupported agent-security decision");
	if (!Number.isFinite(Date.parse(input.at)))
		throw new Error("Agent-security event time is invalid");
	const pool = await authoritativePool();
	if (pool)
		return inTransaction(
			pool,
			async (client) => (await appendPostgresEvent(client, normalized)).event,
		);
	let result: DurableAgentSecurityEvent | undefined;
	await withFileLock(file(), () => {
		const db = readJsonFile<SecurityHistoryDb>(file(), EMPTY_DB);
		const duplicate = db.events.find(
			(event) =>
				event.tenantId === normalized.tenantId &&
				event.requestId === normalized.requestId,
		);
		if (duplicate) {
			result = duplicate;
			return;
		}
		const previousHash =
			[...db.events]
				.reverse()
				.find((event) => event.tenantId === normalized.tenantId)?.eventHash ??
			null;
		const base: Omit<DurableAgentSecurityEvent, "eventHash"> = {
			...normalized,
			eventId: `ase_${randomUUID()}`,
			at: new Date(normalized.at).toISOString(),
			previousHash,
		};
		result = { ...base, eventHash: eventHash(base) };
		db.events.push(result);
		writeJsonFileAtomic(file(), db);
	});
	if (!result) throw new Error("Agent-security event persistence failed");
	return result;
}

export async function listAgentSecurityEvents(
	agentId: number,
	since: number,
	tenantId?: string,
): Promise<DurableAgentSecurityEvent[]> {
	const pool = await authoritativePool();
	if (!pool)
		return readJsonFile<SecurityHistoryDb>(file(), EMPTY_DB).events.filter(
			(event) =>
				event.agentId === agentId &&
				Date.parse(event.at) >= since &&
				(!tenantId || event.tenantId === tenantId),
		);
	const result = tenantId
		? await pool.query<AgentSecurityRow>(
				`SELECT event_id,request_id,tenant_id,agent_id,client_id,decision,
				        observed_at,previous_hash,event_hash
				 FROM rep_agent_security_history
				 WHERE tenant_id=$1 AND agent_id=$2 AND observed_at >= $3::timestamptz
				 ORDER BY sequence`,
				[tenantId, agentId, new Date(since).toISOString()],
			)
		: await pool.query<AgentSecurityRow>(
				`SELECT event_id,request_id,tenant_id,agent_id,client_id,decision,
				        observed_at,previous_hash,event_hash
				 FROM rep_agent_security_history
				 WHERE agent_id=$1 AND observed_at >= $2::timestamptz
				 ORDER BY tenant_id,sequence`,
				[agentId, new Date(since).toISOString()],
			);
	return result.rows.map(rowToEvent);
}

function verifyEvents(events: DurableAgentSecurityEvent[]): boolean {
	const previousByTenant = new Map<string, string | null>();
	for (const event of events) {
		const { eventHash: actualHash, ...base } = event;
		if (actualHash !== eventHash(base)) return false;
		if ((previousByTenant.get(event.tenantId) ?? null) !== event.previousHash)
			return false;
		previousByTenant.set(event.tenantId, actualHash);
	}
	return true;
}

export async function verifyAgentSecurityHistory(
	tenantId?: string,
): Promise<boolean> {
	const pool = await authoritativePool();
	if (!pool) {
		const db = readJsonFile<SecurityHistoryDb>(file(), EMPTY_DB);
		const events = tenantId
			? db.events.filter((event) => event.tenantId === tenantId)
			: db.events;
		return verifyEvents(events);
	}
	const result = tenantId
		? await pool.query<AgentSecurityRow>(
				`SELECT event_id,request_id,tenant_id,agent_id,client_id,decision,
				        observed_at,previous_hash,event_hash
				 FROM rep_agent_security_history WHERE tenant_id=$1 ORDER BY sequence`,
				[tenantId],
			)
		: await pool.query<AgentSecurityRow>(
				`SELECT event_id,request_id,tenant_id,agent_id,client_id,decision,
				        observed_at,previous_hash,event_hash
				 FROM rep_agent_security_history ORDER BY tenant_id,sequence`,
			);
	return verifyEvents(result.rows.map(rowToEvent));
}

export async function importLegacyAgentSecurityEvent(input: {
	event: LegacyAgentSecurityEvent;
	tenantId: string;
}): Promise<"imported" | "already-present"> {
	const pool = await authoritativePool();
	if (!pool) throw new Error("Legacy import requires PostgreSQL authority");
	if (!Number.isSafeInteger(input.event.agentId) || input.event.agentId < 0)
		throw new Error("Legacy agent-security agentId is invalid");
	if (!isDurableSecurityDecision(input.event.decision))
		throw new Error("Legacy agent-security decision is invalid");
	if (!Number.isFinite(Date.parse(input.event.at)))
		throw new Error("Legacy agent-security event time is invalid");
	return inTransaction(pool, async (client) => {
		const result = await appendPostgresEvent(client, {
			requestId: identity(input.event.requestId, "requestId"),
			tenantId: identity(input.tenantId, "tenantId"),
			agentId: input.event.agentId,
			clientId: input.event.clientId,
			decision: input.event.decision,
			at: input.event.at,
			eventId: input.event.eventId,
		});
		return result.inserted ? "imported" : "already-present";
	});
}
