import { createHash, createHmac, randomBytes, randomUUID } from "node:crypto";
import {
	assertSafeDbPath,
	fileMtimeMs,
	readJsonFile,
	withFileLock,
	writeJsonFileAtomic,
} from "./file-store.js";
import { getPgPool, type Pool, type PoolClient } from "./pg-storage.js";

const DB_FILE = process.env.PROXY_TOKEN_DB_FILE ?? "./data/proxy-tokens.json";
assertSafeDbPath(DB_FILE);

export const DEFAULT_PROXY_SCOPES = [
	"proxy:forward",
	"flags:read:public",
	"config:eval:safe-only",
	"no-full-dump",
] as const;

export type ProxyTokenScope =
	| (typeof DEFAULT_PROXY_SCOPES)[number]
	| "allow:full-dump";

export const ALL_PROXY_SCOPES: readonly ProxyTokenScope[] = [
	...DEFAULT_PROXY_SCOPES,
	"allow:full-dump",
];

const ALLOWED_SCOPE_SET = new Set<string>(ALL_PROXY_SCOPES);

export interface ProxyAccessToken {
	tokenId: string;
	tokenHash: string;
	clientId: string;
	organizationId: string;
	ownerUserId: string;
	ownerPrincipalRef: string;
	environment: string;
	scopes: string[];
	label?: string;
	createdAt: number;
	expiresAt: number;
	revokedAt?: number;
	revocationReason?: string;
}

export type PublicProxyAccessToken = Omit<ProxyAccessToken, "tokenHash">;

type ProxyTokenRow = {
	token_id: string;
	token_hash: string;
	client_id: string;
	organization_id: string;
	owner_user_id: string;
	owner_principal_ref: string;
	environment: string;
	scopes: string[];
	label: string | null;
	created_at: string;
	expires_at: string;
	revoked_at: string | null;
	revocation_reason: string | null;
};

export type LegacyProxyToken = {
	tokenId: string;
	tokenHash: string;
	clientId: string;
	ownerApiKey: string;
	environment?: string;
	scopes?: string[];
	label?: string;
	createdAt: number;
	expiresAt: number;
	revokedAt?: number;
};

const store = new Map<string, ProxyAccessToken>();
let lastMtime = 0;

function tokenHashKey(): string {
	const explicit = process.env.PROXY_ENCRYPTION_KEY?.trim();
	if (explicit) return explicit;
	if (process.env.DEV_MODE === "true" && !process.env.DATABASE_URL?.trim())
		return process.env.ADMIN_API_KEY?.trim() || "development-proxy-token-key";
	throw new Error("PROXY_ENCRYPTION_KEY is required for proxy-token hashing");
}

function hashToken(token: string): string {
	return createHmac("sha256", tokenHashKey())
		.update(`v2:proxy-token:${token}`)
		.digest("hex");
}

function legacyHashToken(token: string): string {
	return createHash("sha256").update(token).digest("hex");
}

function normalizeScopes(scopes: string[] | undefined): string[] {
	const raw = scopes?.length ? scopes : [...DEFAULT_PROXY_SCOPES];
	const normalized = [...new Set(raw)].sort();
	for (const scope of normalized) {
		if (!ALLOWED_SCOPE_SET.has(scope))
			throw new Error(`Invalid proxy scope: ${scope}`);
	}
	return normalized;
}

function validateIdentity(value: string, label: string, maximum = 256): string {
	const normalized = value.trim();
	if (!normalized || normalized.length > maximum || normalized.includes("\0"))
		throw new Error(`${label} is invalid`);
	return normalized;
}

function rowToToken(row: ProxyTokenRow): ProxyAccessToken {
	return {
		tokenId: row.token_id,
		tokenHash: row.token_hash,
		clientId: row.client_id,
		organizationId: row.organization_id,
		ownerUserId: row.owner_user_id,
		ownerPrincipalRef: row.owner_principal_ref,
		environment: row.environment,
		scopes: row.scopes,
		label: row.label ?? undefined,
		createdAt: new Date(row.created_at).getTime(),
		expiresAt: new Date(row.expires_at).getTime(),
		revokedAt: row.revoked_at ? new Date(row.revoked_at).getTime() : undefined,
		revocationReason: row.revocation_reason ?? undefined,
	};
}

function toPublic(token: ProxyAccessToken): PublicProxyAccessToken {
	const { tokenHash: _tokenHash, ...publicToken } = token;
	void _tokenHash;
	return publicToken;
}

async function authoritativePool(): Promise<Pool | null> {
	const pool = await getPgPool();
	if (pool) return pool;
	if (process.env.DEV_MODE === "true" && !process.env.DATABASE_URL?.trim())
		return null;
	throw new Error("PostgreSQL proxy-token authority is unavailable");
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

function auditHash(
	previousEventHash: string | null,
	body: Record<string, unknown>,
): string {
	return createHash("sha256")
		.update(previousEventHash ?? "rep:proxy-token-audit:genesis:v1")
		.update("\n")
		.update(JSON.stringify(body))
		.digest("hex");
}

async function appendMutation(
	client: PoolClient,
	input: {
		organizationId: string;
		clientId: string;
		tokenId: string;
		action: "issued" | "revoked" | "migrated";
		actorRef: string;
		payload?: Record<string, unknown>;
	},
): Promise<void> {
	await client.query(
		"SELECT pg_advisory_xact_lock(hashtext('rep_proxy_token_audit_chain'))",
	);
	const previous = await client.query<{ event_hash: string }>(
		"SELECT event_hash FROM rep_proxy_token_audit ORDER BY sequence DESC LIMIT 1",
	);
	const previousEventHash = previous.rows[0]?.event_hash ?? null;
	const eventId = randomUUID();
	const body = {
		eventId,
		organizationId: input.organizationId,
		clientId: input.clientId,
		tokenId: input.tokenId,
		action: input.action,
		actorRef: input.actorRef,
		payload: input.payload ?? {},
	};
	const eventHash = auditHash(previousEventHash, body);
	await client.query(
		`INSERT INTO rep_proxy_token_audit
		 (event_id,organization_id,client_id,token_id,action,actor_ref,payload,
		  previous_event_hash,event_hash)
		 VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb,$8,$9)`,
		[
			eventId,
			input.organizationId,
			input.clientId,
			input.tokenId,
			input.action,
			input.actorRef,
			JSON.stringify(input.payload ?? {}),
			previousEventHash,
			eventHash,
		],
	);
	await client.query(
		`INSERT INTO rep_security_outbox
		 (outbox_id,tenant_id,aggregate_type,aggregate_id,topic,payload,idempotency_key)
		 VALUES ($1,$2,'proxy_token',$3,$4,$5::jsonb,$6)`,
		[
			randomUUID(),
			input.organizationId,
			input.tokenId,
			`security.proxy-token.${input.action}`,
			JSON.stringify({ ...body, eventHash }),
			`proxy-token-audit:${eventId}`,
		],
	);
}

function refreshFromDisk(): void {
	const mtime = fileMtimeMs(DB_FILE);
	if (mtime <= lastMtime) return;
	const tokens = readJsonFile<ProxyAccessToken[]>(DB_FILE, []);
	store.clear();
	for (const token of tokens) {
		if (token.ownerUserId && token.ownerPrincipalRef && token.organizationId)
			store.set(token.tokenHash, token);
	}
	lastMtime = mtime;
}

async function persistDevelopmentStore(): Promise<void> {
	await withFileLock(DB_FILE, () => {
		writeJsonFileAtomic(DB_FILE, [...store.values()]);
		lastMtime = fileMtimeMs(DB_FILE);
	});
}

export async function issueProxyToken(input: {
	clientId: string;
	organizationId: string;
	ownerUserId: string;
	ownerPrincipalRef: string;
	environment?: string;
	scopes?: string[];
	ttlSeconds?: number;
	label?: string;
}): Promise<{ token: string; record: PublicProxyAccessToken }> {
	const clientId = validateIdentity(input.clientId, "clientId", 160);
	const organizationId = validateIdentity(
		input.organizationId,
		"organizationId",
		160,
	);
	const ownerUserId = validateIdentity(input.ownerUserId, "ownerUserId");
	const ownerPrincipalRef = validateIdentity(
		input.ownerPrincipalRef,
		"ownerPrincipalRef",
	);
	if (ownerPrincipalRef !== `user:${ownerUserId}`)
		throw new Error("Proxy-token owner principal does not match owner user");
	const scopes = normalizeScopes(input.scopes);
	const ttlSeconds = Math.max(
		60,
		Math.min(30 * 24 * 3600, input.ttlSeconds ?? 24 * 3600),
	);
	const token = `ptk_${randomBytes(32).toString("base64url")}`;
	const now = Date.now();
	const record: ProxyAccessToken = {
		tokenId: `ptid_${randomBytes(12).toString("hex")}`,
		tokenHash: hashToken(token),
		clientId,
		organizationId,
		ownerUserId,
		ownerPrincipalRef,
		environment: input.environment ?? "prod",
		scopes,
		label: input.label?.trim().slice(0, 80) || undefined,
		createdAt: now,
		expiresAt: now + ttlSeconds * 1000,
	};
	const pool = await authoritativePool();
	if (!pool) {
		refreshFromDisk();
		store.set(record.tokenHash, record);
		await persistDevelopmentStore();
		return { token, record: toPublic(record) };
	}
	await inTransaction(pool, async (client) => {
		const owner = await client.query<{ id: string }>(
			"SELECT id FROM rep_users WHERE id=$1 LIMIT 1",
			[ownerUserId],
		);
		if (!owner.rows[0]) throw new Error("Proxy-token owner user not found");
		const proxy = await client.query<{ client_id: string }>(
			`SELECT client_id FROM rep_proxy_clients
			 WHERE client_id=$1 AND organization_id=$2 FOR SHARE`,
			[clientId, organizationId],
		);
		if (!proxy.rows[0])
			throw new Error("Proxy client not found in the owner organization");
		await client.query(
			`INSERT INTO rep_proxy_tokens
			 (token_id,token_hash,client_id,organization_id,owner_user_id,
			  owner_principal_ref,environment,scopes,label,created_at,expires_at)
			 VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9,$10::timestamptz,$11::timestamptz)`,
			[
				record.tokenId,
				record.tokenHash,
				record.clientId,
				record.organizationId,
				record.ownerUserId,
				record.ownerPrincipalRef,
				record.environment,
				JSON.stringify(record.scopes),
				record.label ?? null,
				new Date(record.createdAt).toISOString(),
				new Date(record.expiresAt).toISOString(),
			],
		);
		await appendMutation(client, {
			organizationId,
			clientId,
			tokenId: record.tokenId,
			action: "issued",
			actorRef: ownerPrincipalRef,
			payload: {
				environment: record.environment,
				scopes: record.scopes,
				label: record.label ?? null,
				expiresAt: new Date(record.expiresAt).toISOString(),
			},
		});
	});
	return { token, record: toPublic(record) };
}

export async function verifyProxyToken(
	token: string,
	clientId: string,
): Promise<ProxyAccessToken | null> {
	if (!token || !clientId) return null;
	const hashes = [hashToken(token), legacyHashToken(token)];
	const pool = await authoritativePool();
	if (!pool) {
		refreshFromDisk();
		const record = hashes.map((hash) => store.get(hash)).find(Boolean);
		if (
			!record ||
			record.clientId !== clientId ||
			record.revokedAt ||
			record.expiresAt <= Date.now()
		)
			return null;
		return record;
	}
	const result = await pool.query<ProxyTokenRow>(
		`SELECT * FROM rep_proxy_tokens
		 WHERE token_hash=ANY($1::text[]) AND client_id=$2
		   AND revoked_at IS NULL AND expires_at > now()
		 LIMIT 1`,
		[hashes, clientId],
	);
	return result.rows[0] ? rowToToken(result.rows[0]) : null;
}

export async function listProxyTokens(input: {
	clientId: string;
	organizationId: string;
	ownerUserId: string;
}): Promise<PublicProxyAccessToken[]> {
	const pool = await authoritativePool();
	if (!pool) {
		refreshFromDisk();
		return [...store.values()]
			.filter(
				(token) =>
					token.clientId === input.clientId &&
					token.organizationId === input.organizationId &&
					token.ownerUserId === input.ownerUserId,
			)
			.map(toPublic);
	}
	const result = await pool.query<ProxyTokenRow>(
		`SELECT * FROM rep_proxy_tokens
		 WHERE client_id=$1 AND organization_id=$2 AND owner_user_id=$3
		 ORDER BY created_at DESC`,
		[input.clientId, input.organizationId, input.ownerUserId],
	);
	return result.rows.map(rowToToken).map(toPublic);
}

export async function revokeProxyToken(input: {
	tokenId: string;
	clientId: string;
	organizationId: string;
	ownerUserId: string;
	actorRef: string;
	reason?: string;
}): Promise<boolean> {
	const reason = input.reason?.trim().slice(0, 240) || "owner_requested";
	const pool = await authoritativePool();
	if (!pool) {
		refreshFromDisk();
		const record = [...store.values()].find(
			(token) =>
				token.tokenId === input.tokenId &&
				token.clientId === input.clientId &&
				token.organizationId === input.organizationId &&
				token.ownerUserId === input.ownerUserId &&
				!token.revokedAt,
		);
		if (!record) return false;
		record.revokedAt = Date.now();
		record.revocationReason = reason;
		await persistDevelopmentStore();
		return true;
	}
	return inTransaction(pool, async (client) => {
		const result = await client.query<ProxyTokenRow>(
			`UPDATE rep_proxy_tokens SET revoked_at=now(),revocation_reason=$6
			 WHERE token_id=$1 AND client_id=$2 AND organization_id=$3
			   AND owner_user_id=$4 AND owner_principal_ref=$5 AND revoked_at IS NULL
			 RETURNING *`,
			[
				input.tokenId,
				input.clientId,
				input.organizationId,
				input.ownerUserId,
				input.actorRef,
				reason,
			],
		);
		if (!result.rows[0]) return false;
		await appendMutation(client, {
			organizationId: input.organizationId,
			clientId: input.clientId,
			tokenId: input.tokenId,
			action: "revoked",
			actorRef: input.actorRef,
			payload: { reason },
		});
		return true;
	});
}

export async function importLegacyProxyToken(input: {
	legacy: LegacyProxyToken;
	organizationId: string;
	ownerUserId: string;
	ownerPrincipalRef: string;
	actorRef: string;
}): Promise<"imported" | "already-present"> {
	const pool = await authoritativePool();
	if (!pool) throw new Error("Legacy import requires PostgreSQL authority");
	if (input.ownerPrincipalRef !== `user:${input.ownerUserId}`)
		throw new Error("Legacy proxy-token owner principal does not match user");
	if (!/^[a-f0-9]{64}$/i.test(input.legacy.tokenHash))
		throw new Error("Legacy proxy-token hash is invalid");
	if (
		!Number.isFinite(input.legacy.createdAt) ||
		!Number.isFinite(input.legacy.expiresAt)
	)
		throw new Error("Legacy proxy-token timestamps are invalid");
	const scopes = normalizeScopes(input.legacy.scopes);
	return inTransaction(pool, async (client) => {
		const existing = await client.query<{ token_id: string }>(
			"SELECT token_id FROM rep_proxy_tokens WHERE token_id=$1 OR token_hash=$2",
			[input.legacy.tokenId, input.legacy.tokenHash],
		);
		if (existing.rows[0]) return "already-present";
		const owner = await client.query<{ id: string }>(
			"SELECT id FROM rep_users WHERE id=$1 LIMIT 1",
			[input.ownerUserId],
		);
		if (!owner.rows[0])
			throw new Error("Mapped proxy-token owner does not exist");
		const proxy = await client.query<{ client_id: string }>(
			`SELECT client_id FROM rep_proxy_clients
			 WHERE client_id=$1 AND organization_id=$2 FOR SHARE`,
			[input.legacy.clientId, input.organizationId],
		);
		if (!proxy.rows[0]) throw new Error("Mapped proxy client does not exist");
		await client.query(
			`INSERT INTO rep_proxy_tokens
			 (token_id,token_hash,client_id,organization_id,owner_user_id,
			  owner_principal_ref,environment,scopes,label,created_at,expires_at,revoked_at)
			 VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9,$10::timestamptz,
			         $11::timestamptz,$12::timestamptz)`,
			[
				input.legacy.tokenId,
				input.legacy.tokenHash,
				input.legacy.clientId,
				input.organizationId,
				input.ownerUserId,
				input.ownerPrincipalRef,
				input.legacy.environment ?? "prod",
				JSON.stringify(scopes),
				input.legacy.label?.slice(0, 80) ?? null,
				new Date(input.legacy.createdAt).toISOString(),
				new Date(input.legacy.expiresAt).toISOString(),
				input.legacy.revokedAt
					? new Date(input.legacy.revokedAt).toISOString()
					: null,
			],
		);
		await appendMutation(client, {
			organizationId: input.organizationId,
			clientId: input.legacy.clientId,
			tokenId: input.legacy.tokenId,
			action: "migrated",
			actorRef: input.actorRef,
			payload: {
				ownerPrincipalRef: input.ownerPrincipalRef,
				expiresAt: new Date(input.legacy.expiresAt).toISOString(),
				wasRevoked: Boolean(input.legacy.revokedAt),
			},
		});
		return "imported";
	});
}
