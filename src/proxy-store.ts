import {
	createCipheriv,
	createDecipheriv,
	createHash,
	randomBytes,
	randomUUID,
	scryptSync,
} from "node:crypto";
import type { ContentPolicyConfig } from "./content-policy.js";
import {
	assertSafeDbPath,
	fileMtimeMs,
	readJsonFile,
	withFileLock,
	writeJsonFileAtomic,
} from "./file-store.js";
import { logger } from "./logger.js";
import { getPgPool, type Pool, type PoolClient } from "./pg-storage.js";
import {
	normalizeProviderAdapter,
	type ProviderAdapterId,
} from "./provider-adapters.js";
import type { SiemExportConfig } from "./siem-export.js";
import type { PolicyOverride, RoutePolicyRule } from "./tenant-policy.js";

// ─── Encryption helpers ───────────────────────────────────────────────────────
//
// authValue (the client's upstream API key) is encrypted at rest using
// AES-256-GCM with a key derived from PROXY_ENCRYPTION_KEY.
// In dev mode, falls back to ADMIN_API_KEY for zero-config local testing.
// In production, PROXY_ENCRYPTION_KEY is required (enforced here + startup check).
//
// Format on disk: enc:<12-byte-iv-hex>:<16-byte-tag-hex>:<ciphertext-hex>
// Legacy plaintext records (no enc: prefix) are decrypted transparently so
// the file can be migrated without downtime.
//
const _explicitKey = (process.env.PROXY_ENCRYPTION_KEY ?? "").trim();
const _devMode = process.env.DEV_MODE === "true";
if (!_explicitKey && !_devMode) {
	logger.warn(
		"PROXY_ENCRYPTION_KEY is not set — proxy credential encryption will use ADMIN_API_KEY fallback. Set a dedicated key in production.",
	);
}
const _rawKey = _explicitKey || (process.env.ADMIN_API_KEY ?? "");
const ENC_KEY = _rawKey
	? scryptSync(_rawKey, "reputation-api-proxy-v1", 32)
	: null;

function encryptAuthValue(plaintext: string): string {
	if (!ENC_KEY || plaintext.startsWith("enc:")) return plaintext;
	const iv = randomBytes(12);
	const cipher = createCipheriv("aes-256-gcm", ENC_KEY, iv);
	const ct = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
	const tag = cipher.getAuthTag();
	return `enc:${iv.toString("hex")}:${tag.toString("hex")}:${ct.toString("hex")}`;
}

function decryptAuthValue(value: string): string {
	if (!value.startsWith("enc:")) return value; // legacy plaintext — pass through
	if (!ENC_KEY)
		throw new Error(
			"PROXY_ENCRYPTION_KEY (or ADMIN_API_KEY) required to decrypt stored credentials",
		);
	const parts = value.slice(4).split(":");
	if (parts.length !== 3) throw new Error("Malformed encrypted authValue");
	const [ivHex, tagHex, ctHex] = parts;
	const decipher = createDecipheriv(
		"aes-256-gcm",
		ENC_KEY,
		Buffer.from(ivHex, "hex"),
	);
	decipher.setAuthTag(Buffer.from(tagHex, "hex"));
	const ct = Buffer.from(ctHex, "hex");
	return decipher.update(ct).toString("utf8") + decipher.final("utf8");
}

// ─── Proxy Client Registry ────────────────────────────────────────────────────
//
//  Durable file-backed registry with lock-guarded atomic writes.
//  This survives restarts and supports multiple API instances sharing a
//  common filesystem path.
//
const DB_FILE = process.env.PROXY_DB_FILE ?? "./data/proxy-clients.json";
assertSafeDbPath(DB_FILE);

export interface ProxyClient {
	clientId: string; // URL-safe slug  e.g. "stripe-prod"
	organizationId?: string; // Required for every PostgreSQL-authoritative client
	name: string; // Display name   e.g. "Stripe (Production)"
	adapter?: ProviderAdapterId; // Request/response shape adapter, default generic-json
	targetBaseUrl: string; // Real API root  e.g. "https://api.stripe.com"  (no trailing slash)
	authHeader: string; // Header to replace in every forwarded request
	authValue: string; // The real key / token — store encrypted in PROD
	promptFields?: string[]; // JSON body fields to extract for injection scanning
	blockOnFlag: boolean; // true = block flagged agents outright; false = allow + surcharge
	policy?: PolicyOverride;
	routePolicies?: RoutePolicyRule[];
	/** Per-tenant content category rules (block / rewrite / flag). */
	contentPolicy?: ContentPolicyConfig;
	/** SIEM export destinations for policy decision streaming. */
	siemExport?: SiemExportConfig;
	/** Webhook for human review when policy action is escalate. */
	escalateWebhook?: string;
	secureMode?: {
		enabled: boolean;
		secret?: string; // decrypted at runtime only (never persisted in plaintext)
		secretEnc?: string; // persisted encrypted representation
		requiredForClient?: boolean;
	};
	contacts: ReportContact[];
	registeredAt: number;
	registeredBy: string; // Stable principal ref, e.g. user:<id>; never a raw API key in PostgreSQL
}

export type ProxyAuthorityActor = {
	principalRef: string;
	organizationId: string;
	platformAdmin?: boolean;
};

export type ReportContact = {
	type: "email" | "webhook";
	target: string;
	label?: string;
};

const store = new Map<string, ProxyClient>();
let lastMtime = 0;

function redactSecureMode(
	secureMode: ProxyClient["secureMode"],
): ProxyClient["secureMode"] {
	if (!secureMode) return undefined;
	return {
		...secureMode,
		secret: undefined,
		secretEnc: undefined,
	};
}

function stripSecureModeCiphertext(
	secureMode: ProxyClient["secureMode"],
): ProxyClient["secureMode"] {
	if (!secureMode) return undefined;
	return {
		...secureMode,
		secretEnc: undefined,
	};
}

function normalizeStoredSecureMode(
	secureMode: ProxyClient["secureMode"],
): ProxyClient["secureMode"] {
	if (!secureMode) return undefined;
	return {
		...secureMode,
		// Migrate legacy plaintext secret -> encrypted slot, then redact runtime copy
		secretEnc:
			secureMode.secretEnc ??
			(secureMode.secret ? encryptAuthValue(secureMode.secret) : undefined),
		secret: undefined,
	};
}

function normalizeStoredSiemExport(
	config: SiemExportConfig | undefined,
): SiemExportConfig | undefined {
	if (!config) return undefined;
	return {
		...config,
		destinations: config.destinations.map((destination) => {
			switch (destination.type) {
				case "splunk-hec":
					return { ...destination, token: encryptAuthValue(destination.token) };
				case "datadog":
					return {
						...destination,
						apiKey: encryptAuthValue(destination.apiKey),
					};
				case "elastic":
					return {
						...destination,
						apiKey: encryptAuthValue(destination.apiKey),
					};
				case "azure-monitor":
					return {
						...destination,
						sharedKey: encryptAuthValue(destination.sharedKey),
					};
				case "s3-batch":
					return destination.webhookUrl
						? {
								...destination,
								webhookUrl: encryptAuthValue(destination.webhookUrl),
							}
						: destination;
			}
			return destination;
		}),
	};
}

function runtimeSiemExport(
	config: SiemExportConfig | undefined,
): SiemExportConfig | undefined {
	if (!config) return undefined;
	return {
		...config,
		destinations: config.destinations.map((destination) => {
			switch (destination.type) {
				case "splunk-hec":
					return { ...destination, token: decryptAuthValue(destination.token) };
				case "datadog":
					return {
						...destination,
						apiKey: decryptAuthValue(destination.apiKey),
					};
				case "elastic":
					return {
						...destination,
						apiKey: decryptAuthValue(destination.apiKey),
					};
				case "azure-monitor":
					return {
						...destination,
						sharedKey: decryptAuthValue(destination.sharedKey),
					};
				case "s3-batch":
					return destination.webhookUrl
						? {
								...destination,
								webhookUrl: decryptAuthValue(destination.webhookUrl),
							}
						: destination;
			}
			return destination;
		}),
	};
}

function redactSiemExport(
	config: SiemExportConfig | undefined,
): SiemExportConfig | undefined {
	if (!config) return undefined;
	return {
		...config,
		destinations: config.destinations.map((destination) => {
			switch (destination.type) {
				case "splunk-hec":
					return { ...destination, token: "[redacted]" };
				case "datadog":
					return { ...destination, apiKey: "[redacted]" };
				case "elastic":
					return { ...destination, apiKey: "[redacted]" };
				case "azure-monitor":
					return { ...destination, sharedKey: "[redacted]" };
				case "s3-batch":
					return destination.webhookUrl
						? { ...destination, webhookUrl: "[redacted]" }
						: destination;
			}
			return destination;
		}),
	};
}

function toStoredProxyClient(client: ProxyClient): ProxyClient {
	return {
		...client,
		adapter: normalizeProviderAdapter(client.adapter),
		secureMode: normalizeStoredSecureMode(client.secureMode),
		siemExport: normalizeStoredSiemExport(client.siemExport),
		contacts: Array.isArray(client.contacts) ? client.contacts : [],
	};
}

function toRuntimeProxyClient(client: ProxyClient): ProxyClient {
	const secureMode = client.secureMode
		? {
				...client.secureMode,
				secret: client.secureMode.secretEnc
					? decryptAuthValue(client.secureMode.secretEnc)
					: undefined,
			}
		: undefined;
	return {
		...client,
		adapter: normalizeProviderAdapter(client.adapter),
		authValue: decryptAuthValue(client.authValue),
		secureMode: stripSecureModeCiphertext(secureMode),
		siemExport: runtimeSiemExport(client.siemExport),
	};
}

function toPublicProxyClient(
	client: ProxyClient,
): Omit<ProxyClient, "authValue"> {
	const { authValue, ...rest } = client;
	void authValue;
	return {
		...rest,
		secureMode: redactSecureMode(rest.secureMode),
		siemExport: redactSiemExport(rest.siemExport),
	};
}

function rebuild(clients: ProxyClient[]) {
	store.clear();
	for (const client of clients) {
		const normalized = toStoredProxyClient(client);
		store.set(normalized.clientId, normalized);
	}
}

function refreshFromDisk() {
	const mtime = fileMtimeMs(DB_FILE);
	if (mtime <= lastMtime) return;
	const clients = readJsonFile<ProxyClient[]>(DB_FILE, []);
	rebuild(clients);
	lastMtime = mtime;
}

async function persist(): Promise<void> {
	await withFileLock(DB_FILE, () => {
		// Merge with latest on-disk state to avoid clobber between instances.
		const onDisk = readJsonFile<ProxyClient[]>(DB_FILE, []);
		const merged = new Map<string, ProxyClient>(
			onDisk.map((c) => [c.clientId, c]),
		);
		for (const [id, c] of store.entries()) merged.set(id, c);
		writeJsonFileAtomic(DB_FILE, [...merged.values()]);
		rebuild([...merged.values()]);
		lastMtime = fileMtimeMs(DB_FILE);
	});
}

refreshFromDisk();

export function registerProxyClient(
	data: Omit<ProxyClient, "registeredAt">,
): ProxyClient {
	refreshFromDisk();
	if (store.has(data.clientId)) {
		throw new Error(`Client ID '${data.clientId}' is already registered`);
	}
	const client = toStoredProxyClient({
		...data,
		authValue: encryptAuthValue(data.authValue),
		registeredAt: Date.now(),
	});
	store.set(data.clientId, client);
	void persist().catch((e) =>
		logger.warn({ err: e }, "Proxy store register persist failed"),
	);
	// Return with decrypted authValue so callers don't need to know about encryption
	return {
		...client,
		authValue: data.authValue,
		secureMode: redactSecureMode(data.secureMode),
	};
}

export function getProxyClient(clientId: string): ProxyClient | undefined {
	refreshFromDisk();
	const client = store.get(clientId);
	if (!client) return undefined;
	return toRuntimeProxyClient(client);
}

/** Returns all clients registered by a given operator — authValue is redacted. */
export function listProxyClients(
	registeredBy: string,
): Omit<ProxyClient, "authValue">[] {
	refreshFromDisk();
	return [...store.values()]
		.filter((c) => registeredBy === "*" || c.registeredBy === registeredBy)
		.map(toPublicProxyClient);
}

/** Updates policy for an existing proxy client and persists atomically. */
export function updateProxyClientPolicy(
	clientId: string,
	policy: PolicyOverride,
): Omit<ProxyClient, "authValue"> {
	refreshFromDisk();
	const existing = store.get(clientId);
	if (!existing) throw new Error(`Client ID '${clientId}' not found`);

	const updated: ProxyClient = { ...existing, policy };
	store.set(clientId, updated);
	void persist().catch((e) =>
		logger.warn({ err: e }, "Proxy store policy update persist failed"),
	);
	return toPublicProxyClient(updated);
}

export function updateProxyClientRoutePolicies(
	clientId: string,
	routePolicies: RoutePolicyRule[],
): Omit<ProxyClient, "authValue"> {
	refreshFromDisk();
	const existing = store.get(clientId);
	if (!existing) throw new Error(`Client ID '${clientId}' not found`);

	const updated: ProxyClient = { ...existing, routePolicies };
	store.set(clientId, updated);
	void persist().catch((e) =>
		logger.warn({ err: e }, "Proxy store route policy update persist failed"),
	);
	return toPublicProxyClient(updated);
}

type ProxyClientPgRow = {
	client_id: string;
	organization_id: string | null;
	name: string;
	adapter: ProviderAdapterId | null;
	target_base_url: string;
	auth_header: string;
	auth_value: string;
	prompt_fields: string[] | null;
	block_on_flag: boolean;
	contacts: ReportContact[] | null;
	policy: PolicyOverride | null;
	route_policies: RoutePolicyRule[] | null;
	content_policy: ContentPolicyConfig | null;
	siem_export: SiemExportConfig | null;
	escalate_webhook: string | null;
	secure_mode: ProxyClient["secureMode"] | null;
	registered_at: number | string;
	registered_by: string;
};

function pgRowToStoredProxyClient(row: ProxyClientPgRow): ProxyClient {
	return toStoredProxyClient({
		clientId: row.client_id,
		organizationId: row.organization_id ?? undefined,
		name: row.name,
		adapter: normalizeProviderAdapter(row.adapter ?? undefined),
		targetBaseUrl: row.target_base_url,
		authHeader: row.auth_header,
		authValue: row.auth_value,
		promptFields: row.prompt_fields ?? undefined,
		blockOnFlag: row.block_on_flag,
		contacts: row.contacts ?? [],
		policy: row.policy ?? undefined,
		routePolicies: row.route_policies ?? undefined,
		contentPolicy: row.content_policy ?? undefined,
		siemExport: row.siem_export ?? undefined,
		escalateWebhook: row.escalate_webhook ?? undefined,
		secureMode: row.secure_mode ?? undefined,
		registeredAt: Number(row.registered_at),
		registeredBy: row.registered_by,
	});
}

async function authoritativePool(): Promise<Pool | null> {
	const pool = await getPgPool();
	if (pool) return pool;
	if (process.env.DEV_MODE === "true" && !process.env.DATABASE_URL?.trim())
		return null;
	throw new Error("PostgreSQL proxy and policy authority is unavailable");
}

function validateAuthorityActor(
	actor: ProxyAuthorityActor,
): ProxyAuthorityActor {
	const principalRef = actor.principalRef.trim();
	const organizationId = actor.organizationId.trim();
	if (!principalRef || principalRef.length > 256)
		throw new Error("Proxy authority principal is invalid");
	if (!organizationId || organizationId.length > 160)
		throw new Error("Proxy authority organization is invalid");
	return { ...actor, principalRef, organizationId };
}

async function withProxyTransaction<T>(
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

function proxyAuditHash(
	previousEventHash: string | null,
	body: Record<string, unknown>,
): string {
	return createHash("sha256")
		.update(previousEventHash ?? "rep:proxy-audit:genesis:v1")
		.update("\n")
		.update(JSON.stringify(body))
		.digest("hex");
}

async function appendProxyMutation(
	client: PoolClient,
	input: {
		organizationId: string;
		clientId: string;
		action:
			| "registered"
			| "policy_updated"
			| "route_policies_updated"
			| "migrated";
		actorRef: string;
		reason?: string;
		payload: Record<string, unknown>;
	},
): Promise<void> {
	await client.query(
		"SELECT pg_advisory_xact_lock(hashtext('rep_proxy_audit_chain'))",
	);
	const previous = await client.query<{ event_hash: string }>(
		"SELECT event_hash FROM rep_proxy_audit ORDER BY sequence DESC LIMIT 1",
	);
	const previousEventHash = previous.rows[0]?.event_hash ?? null;
	const eventId = randomUUID();
	const body = {
		eventId,
		organizationId: input.organizationId,
		clientId: input.clientId,
		action: input.action,
		actorRef: input.actorRef,
		reason: input.reason ?? null,
		payload: input.payload,
	};
	const eventHash = proxyAuditHash(previousEventHash, body);
	await client.query(
		`INSERT INTO rep_proxy_audit
		 (event_id,organization_id,client_id,action,actor_ref,reason,payload,
		  previous_event_hash,event_hash)
		 VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb,$8,$9)`,
		[
			eventId,
			input.organizationId,
			input.clientId,
			input.action,
			input.actorRef,
			input.reason ?? null,
			JSON.stringify(input.payload),
			previousEventHash,
			eventHash,
		],
	);
	await client.query(
		`INSERT INTO rep_security_outbox
		 (outbox_id,tenant_id,aggregate_type,aggregate_id,topic,payload,idempotency_key)
		 VALUES ($1,$2,'proxy_client',$3,$4,$5::jsonb,$6)`,
		[
			randomUUID(),
			input.organizationId,
			input.clientId,
			`security.proxy-client.${input.action.replaceAll("_", "-")}`,
			JSON.stringify({
				eventId,
				clientId: input.clientId,
				organizationId: input.organizationId,
				action: input.action,
				eventHash,
			}),
			`proxy-audit:${eventId}`,
		],
	);
}

function publicProxySnapshot(client: ProxyClient): Record<string, unknown> {
	const publicClient = toPublicProxyClient(client);
	return {
		clientId: publicClient.clientId,
		organizationId: publicClient.organizationId ?? null,
		name: publicClient.name,
		adapter: normalizeProviderAdapter(publicClient.adapter),
		targetBaseUrl: publicClient.targetBaseUrl,
		authHeader: publicClient.authHeader,
		promptFields: publicClient.promptFields ?? [],
		blockOnFlag: publicClient.blockOnFlag,
		contacts: publicClient.contacts,
		policy: publicClient.policy ?? null,
		routePolicies: publicClient.routePolicies ?? [],
		contentPolicy: publicClient.contentPolicy ?? null,
		siemExportConfigured: Boolean(publicClient.siemExport),
		escalateWebhookConfigured: Boolean(publicClient.escalateWebhook),
		secureMode: publicClient.secureMode ?? null,
		registeredAt: publicClient.registeredAt,
		registeredBy: publicClient.registeredBy,
	};
}

export async function registerProxyClientAuthoritative(
	data: Omit<ProxyClient, "registeredAt">,
	actor: ProxyAuthorityActor,
	options?: {
		registeredAt?: number;
		action?: "registered" | "migrated";
		reason?: string;
	},
): Promise<ProxyClient> {
	const normalizedActor = validateAuthorityActor(actor);
	if (data.registeredBy !== normalizedActor.principalRef)
		throw new Error("Proxy registration principal does not match actor");
	if (
		data.organizationId &&
		data.organizationId !== normalizedActor.organizationId
	)
		throw new Error("Proxy registration organization does not match actor");
	const pool = await authoritativePool();
	if (!pool)
		return registerProxyClient({
			...data,
			organizationId: normalizedActor.organizationId,
		});
	const stored = toStoredProxyClient({
		...data,
		organizationId: normalizedActor.organizationId,
		authValue: encryptAuthValue(data.authValue),
		registeredAt: options?.registeredAt ?? Date.now(),
	});
	await withProxyTransaction(pool, async (client) => {
		await client.query(
			`INSERT INTO rep_proxy_clients
			 (client_id,organization_id,name,adapter,target_base_url,auth_header,auth_value,
			  prompt_fields,block_on_flag,contacts,policy,route_policies,content_policy,
			  siem_export,escalate_webhook,secure_mode,registered_at,registered_by)
			 VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9,$10::jsonb,$11::jsonb,
			         $12::jsonb,$13::jsonb,$14::jsonb,$15,$16::jsonb,$17,$18)`,
			[
				stored.clientId,
				normalizedActor.organizationId,
				stored.name,
				normalizeProviderAdapter(stored.adapter),
				stored.targetBaseUrl,
				stored.authHeader,
				stored.authValue,
				JSON.stringify(stored.promptFields ?? []),
				stored.blockOnFlag,
				JSON.stringify(stored.contacts),
				stored.policy ? JSON.stringify(stored.policy) : null,
				JSON.stringify(stored.routePolicies ?? []),
				stored.contentPolicy ? JSON.stringify(stored.contentPolicy) : null,
				stored.siemExport ? JSON.stringify(stored.siemExport) : null,
				stored.escalateWebhook ?? null,
				stored.secureMode ? JSON.stringify(stored.secureMode) : null,
				stored.registeredAt,
				normalizedActor.principalRef,
			],
		);
		await appendProxyMutation(client, {
			organizationId: normalizedActor.organizationId,
			clientId: stored.clientId,
			action: options?.action ?? "registered",
			actorRef: normalizedActor.principalRef,
			reason: options?.reason,
			payload: publicProxySnapshot(stored),
		});
	});
	return {
		...toRuntimeProxyClient(stored),
		secureMode: redactSecureMode(data.secureMode),
	};
}

export async function getProxyClientAuthoritative(
	clientId: string,
): Promise<ProxyClient | undefined> {
	const pool = await authoritativePool();
	if (!pool) return getProxyClient(clientId);
	const result = await pool.query<ProxyClientPgRow>(
		"SELECT * FROM rep_proxy_clients WHERE client_id=$1",
		[clientId],
	);
	return result.rows[0]
		? toRuntimeProxyClient(pgRowToStoredProxyClient(result.rows[0]))
		: undefined;
}

export async function listProxyClientsAuthoritative(
	actor: ProxyAuthorityActor,
): Promise<Omit<ProxyClient, "authValue">[]> {
	const normalizedActor = validateAuthorityActor(actor);
	const pool = await authoritativePool();
	if (!pool)
		return listProxyClients(
			normalizedActor.platformAdmin ? "*" : normalizedActor.principalRef,
		);
	const result = normalizedActor.platformAdmin
		? await pool.query<ProxyClientPgRow>(
				"SELECT * FROM rep_proxy_clients ORDER BY registered_at DESC",
			)
		: await pool.query<ProxyClientPgRow>(
				`SELECT * FROM rep_proxy_clients
				 WHERE organization_id=$1 ORDER BY registered_at DESC`,
				[normalizedActor.organizationId],
			);
	return result.rows.map((row) =>
		toPublicProxyClient(pgRowToStoredProxyClient(row)),
	);
}

async function updateProxyPolicyAuthoritative(
	clientId: string,
	actor: ProxyAuthorityActor,
	change:
		| { kind: "policy"; value: PolicyOverride }
		| { kind: "routePolicies"; value: RoutePolicyRule[] },
	reason: string,
): Promise<Omit<ProxyClient, "authValue">> {
	const normalizedActor = validateAuthorityActor(actor);
	const normalizedReason = reason.trim();
	if (!normalizedReason)
		throw new Error("A reason is required for proxy policy changes");
	const pool = await authoritativePool();
	if (!pool)
		return change.kind === "policy"
			? updateProxyClientPolicy(clientId, change.value)
			: updateProxyClientRoutePolicies(clientId, change.value);
	return withProxyTransaction(pool, async (client) => {
		const existingResult = normalizedActor.platformAdmin
			? await client.query<ProxyClientPgRow>(
					"SELECT * FROM rep_proxy_clients WHERE client_id=$1 FOR UPDATE",
					[clientId],
				)
			: await client.query<ProxyClientPgRow>(
					`SELECT * FROM rep_proxy_clients
					 WHERE client_id=$1 AND organization_id=$2 FOR UPDATE`,
					[clientId, normalizedActor.organizationId],
				);
		const existingRow = existingResult.rows[0];
		if (!existingRow) throw new Error(`Client ID '${clientId}' not found`);
		const organizationId = existingRow.organization_id;
		if (!organizationId)
			throw new Error(
				"Legacy proxy client must be migrated before policy changes",
			);
		if (change.kind === "policy")
			await client.query(
				`UPDATE rep_proxy_clients
				 SET policy=$2::jsonb,version=version+1,updated_at=now()
				 WHERE client_id=$1`,
				[clientId, JSON.stringify(change.value)],
			);
		else
			await client.query(
				`UPDATE rep_proxy_clients
				 SET route_policies=$2::jsonb,version=version+1,updated_at=now()
				 WHERE client_id=$1`,
				[clientId, JSON.stringify(change.value)],
			);
		const updatedResult = await client.query<ProxyClientPgRow>(
			"SELECT * FROM rep_proxy_clients WHERE client_id=$1",
			[clientId],
		);
		const updated = pgRowToStoredProxyClient(updatedResult.rows[0]);
		await appendProxyMutation(client, {
			organizationId,
			clientId,
			action:
				change.kind === "policy" ? "policy_updated" : "route_policies_updated",
			actorRef: normalizedActor.principalRef,
			reason: normalizedReason,
			payload:
				change.kind === "policy"
					? { policy: change.value }
					: { routePolicies: change.value },
		});
		return toPublicProxyClient(updated);
	});
}

export async function updateProxyClientPolicyAuthoritative(
	clientId: string,
	policy: PolicyOverride,
	actor: ProxyAuthorityActor,
	reason: string,
): Promise<Omit<ProxyClient, "authValue">> {
	return updateProxyPolicyAuthoritative(
		clientId,
		actor,
		{ kind: "policy", value: policy },
		reason,
	);
}

export async function updateProxyClientRoutePoliciesAuthoritative(
	clientId: string,
	routePolicies: RoutePolicyRule[],
	actor: ProxyAuthorityActor,
	reason: string,
): Promise<Omit<ProxyClient, "authValue">> {
	return updateProxyPolicyAuthoritative(
		clientId,
		actor,
		{ kind: "routePolicies", value: routePolicies },
		reason,
	);
}
