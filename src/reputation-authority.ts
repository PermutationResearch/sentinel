import {
	createHash,
	createHmac,
	randomUUID,
	verify as verifySignature,
} from "node:crypto";
import { cacheInvalidate } from "./cache.js";
import { requireCustodyAuthority } from "./custody-authority.js";
import { getPgPool, type Pool, type PoolClient } from "./pg-storage.js";

export const REPUTATION_PROVIDER_ROLES = [
	"identity_verifier",
	"behavior_attestor",
] as const;
export type ReputationProviderRole = (typeof REPUTATION_PROVIDER_ROLES)[number];

export const PORTABLE_IDENTITY_NAMESPACES = [
	"internal",
	"erc8004",
	"did",
	"wallet",
	"privy",
	"spiffe",
] as const;
export type PortableIdentityNamespace =
	(typeof PORTABLE_IDENTITY_NAMESPACES)[number];

export type ReputationProvider = {
	providerId: string;
	organizationId: string;
	name: string;
	roles: ReputationProviderRole[];
	trustTier: "standard" | "accredited";
	legalEntityRefHash: string;
	status: "pending" | "active" | "suspended" | "revoked";
	submittedBy: string;
	approvedBy: string | null;
	createdAt: string;
	approvedAt: string | null;
};

export type PortableIdentityBinding = {
	bindingId: string;
	organizationId: string;
	canonicalAgentId: number;
	namespace: PortableIdentityNamespace;
	displayRef: string;
	providerId: string;
	proofType:
		| "provider_attestation"
		| "signed_challenge"
		| "onchain_ownership"
		| "enterprise_identity";
	proofHash: string;
	status: "pending" | "verified" | "revoked" | "expired";
	submittedBy: string;
	approvedBy: string | null;
	validFrom: string;
	expiresAt: string | null;
	createdAt: string;
};

export type PortableIdentityBindingWithProvider = PortableIdentityBinding & {
	providerTrustTier: ReputationProvider["trustTier"];
	providerStatus: ReputationProvider["status"];
};

export type ProviderReputationEvidence = {
	evidenceId: string;
	organizationId: string;
	canonicalAgentId: number;
	providerId: string;
	evidenceType:
		| "behavior_positive"
		| "behavior_negative"
		| "security_clearance"
		| "security_incident";
	value: number;
	confidence: number;
	occurredAt: string;
	expiresAt: string | null;
	evidenceHash: string;
	status: "accepted" | "revoked";
	submittedBy: string;
	createdAt: string;
};

export type VerifiedPortableIdentityRequest = {
	bindingId: string;
	organizationId: string;
	canonicalAgentId: number;
	namespace: PortableIdentityNamespace;
	providerId: string;
	providerTrustTier: ReputationProvider["trustTier"];
	issuedAt: string;
	expiresAt: string;
	assertionHash: string;
};

type ProviderRow = {
	provider_id: string;
	organization_id: string;
	name: string;
	roles: ReputationProviderRole[];
	trust_tier: ReputationProvider["trustTier"];
	public_key_pem: string;
	legal_entity_ref_hash: string;
	status: ReputationProvider["status"];
	submitted_by: string;
	approved_by: string | null;
	created_at: string;
	approved_at: string | null;
};

type BindingRow = {
	binding_id: string;
	organization_id: string;
	canonical_agent_id: string | number;
	namespace: PortableIdentityNamespace;
	identifier_hash: string;
	display_ref: string;
	provider_id: string;
	proof_type: PortableIdentityBinding["proofType"];
	proof_hash: string;
	status: PortableIdentityBinding["status"];
	submitted_by: string;
	approved_by: string | null;
	valid_from: string;
	expires_at: string | null;
	created_at: string;
};

type EvidenceRow = {
	evidence_id: string;
	organization_id: string;
	canonical_agent_id: string | number;
	provider_id: string;
	evidence_type: ProviderReputationEvidence["evidenceType"];
	value: number;
	confidence: string | number;
	occurred_at: string;
	expires_at: string | null;
	evidence_hash: string;
	payload_hash: string;
	status: ProviderReputationEvidence["status"];
	submitted_by: string;
	created_at: string;
};

type AuditAction =
	| "provider_submitted"
	| "provider_approved"
	| "provider_revoked"
	| "identity_submitted"
	| "identity_verified"
	| "identity_revoked"
	| "evidence_recorded"
	| "evidence_revoked";

export class ReputationAuthorityError extends Error {
	constructor(message: string) {
		super(message);
		this.name = "ReputationAuthorityError";
	}
}

async function requirePool(): Promise<Pool> {
	const pool = await getPgPool();
	if (!pool)
		throw new ReputationAuthorityError(
			"PostgreSQL reputation authority is unavailable",
		);
	return pool;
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

function sha256(value: string): string {
	return createHash("sha256").update(value).digest("hex");
}

function authorityHashKey(): string {
	const explicit = process.env.AGENT_IDENTITY_HASH_KEY?.trim();
	if (explicit && explicit.length >= 32) return explicit;
	if (process.env.DEV_MODE === "true")
		return (
			process.env.PAIRWISE_SUBJECT_SECRET?.trim() ||
			process.env.ADMIN_API_KEY?.trim() ||
			"development-agent-identity-hash-key"
		);
	throw new ReputationAuthorityError(
		"AGENT_IDENTITY_HASH_KEY must contain at least 32 characters",
	);
}

function normalizeIdentifier(
	namespace: PortableIdentityNamespace,
	identifier: string,
): string {
	const value = identifier.trim();
	if (!value || value.length > 512 || value.includes("\0"))
		throw new ReputationAuthorityError(
			"Portable identity identifier is invalid",
		);
	switch (namespace) {
		case "internal":
		case "erc8004":
			if (!/^\d+$/.test(value))
				throw new ReputationAuthorityError(
					`${namespace} identity must be decimal`,
				);
			return BigInt(value).toString();
		case "wallet":
			if (!/^0x[a-fA-F0-9]{40}$/.test(value))
				throw new ReputationAuthorityError(
					"Wallet identity must be an EVM address",
				);
			return value.toLowerCase();
		case "did":
			if (!value.startsWith("did:"))
				throw new ReputationAuthorityError("DID identity must start with did:");
			return value;
		case "privy":
			if (!value.startsWith("did:privy:"))
				throw new ReputationAuthorityError(
					"Privy identity must start with did:privy:",
				);
			return value;
		case "spiffe":
			if (!value.startsWith("spiffe://"))
				throw new ReputationAuthorityError(
					"SPIFFE identity must start with spiffe://",
				);
			return value.toLowerCase();
	}
}

function identifierHash(
	namespace: PortableIdentityNamespace,
	normalizedIdentifier: string,
): string {
	return createHmac("sha256", authorityHashKey())
		.update(`portable-agent-identity:v1:${namespace}:${normalizedIdentifier}`)
		.digest("hex");
}

function displayRef(
	namespace: PortableIdentityNamespace,
	normalized: string,
): string {
	if (namespace === "internal" || namespace === "erc8004") return normalized;
	if (namespace === "wallet")
		return `${normalized.slice(0, 8)}…${normalized.slice(-6)}`;
	return `${namespace}:${sha256(normalized).slice(0, 16)}`;
}

function assertAgentId(agentId: number): void {
	if (!Number.isSafeInteger(agentId) || agentId < 0)
		throw new ReputationAuthorityError(
			"canonicalAgentId must be a non-negative safe integer",
		);
}

function verifyProviderSignature(
	publicKeyPem: string,
	payload: string,
	signature: string,
): void {
	let valid = false;
	try {
		valid = verifySignature(
			null,
			Buffer.from(payload),
			publicKeyPem,
			Buffer.from(signature, "base64url"),
		);
	} catch {
		valid = false;
	}
	if (!valid)
		throw new ReputationAuthorityError(
			"Provider signature verification failed",
		);
}

function providerFromRow(row: ProviderRow): ReputationProvider {
	return {
		providerId: row.provider_id,
		organizationId: row.organization_id,
		name: row.name,
		roles: row.roles,
		trustTier: row.trust_tier,
		legalEntityRefHash: row.legal_entity_ref_hash,
		status: row.status,
		submittedBy: row.submitted_by,
		approvedBy: row.approved_by,
		createdAt: new Date(row.created_at).toISOString(),
		approvedAt: row.approved_at
			? new Date(row.approved_at).toISOString()
			: null,
	};
}

function bindingFromRow(row: BindingRow): PortableIdentityBinding {
	return {
		bindingId: row.binding_id,
		organizationId: row.organization_id,
		canonicalAgentId: Number(row.canonical_agent_id),
		namespace: row.namespace,
		displayRef: row.display_ref,
		providerId: row.provider_id,
		proofType: row.proof_type,
		proofHash: row.proof_hash,
		status: row.status,
		submittedBy: row.submitted_by,
		approvedBy: row.approved_by,
		validFrom: new Date(row.valid_from).toISOString(),
		expiresAt: row.expires_at ? new Date(row.expires_at).toISOString() : null,
		createdAt: new Date(row.created_at).toISOString(),
	};
}

function evidenceFromRow(row: EvidenceRow): ProviderReputationEvidence {
	return {
		evidenceId: row.evidence_id,
		organizationId: row.organization_id,
		canonicalAgentId: Number(row.canonical_agent_id),
		providerId: row.provider_id,
		evidenceType: row.evidence_type,
		value: row.value,
		confidence: Number(row.confidence),
		occurredAt: new Date(row.occurred_at).toISOString(),
		expiresAt: row.expires_at ? new Date(row.expires_at).toISOString() : null,
		evidenceHash: row.evidence_hash,
		status: row.status,
		submittedBy: row.submitted_by,
		createdAt: new Date(row.created_at).toISOString(),
	};
}

async function appendAudit(
	client: PoolClient,
	input: {
		organizationId: string;
		aggregateType: "provider" | "identity_binding" | "provider_evidence";
		aggregateId: string;
		action: AuditAction;
		actorRef: string;
		payload?: Record<string, unknown>;
	},
): Promise<void> {
	await client.query(
		"SELECT pg_advisory_xact_lock(hashtext('rep_reputation_authority_audit'))",
	);
	const previous = await client.query<{ event_hash: string }>(
		"SELECT event_hash FROM rep_reputation_authority_audit ORDER BY sequence DESC LIMIT 1",
	);
	const previousEventHash = previous.rows[0]?.event_hash ?? null;
	const eventId = randomUUID();
	const body = {
		eventId,
		organizationId: input.organizationId,
		aggregateType: input.aggregateType,
		aggregateId: input.aggregateId,
		action: input.action,
		actorRef: input.actorRef,
		payload: input.payload ?? {},
	};
	const eventHash = sha256(
		`${previousEventHash ?? "rep:reputation-authority:genesis:v1"}\n${stable(body)}`,
	);
	await client.query(
		`INSERT INTO rep_reputation_authority_audit
		 (event_id,organization_id,aggregate_type,aggregate_id,action,actor_ref,
		  payload,previous_event_hash,event_hash)
		 VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb,$8,$9)`,
		[
			eventId,
			input.organizationId,
			input.aggregateType,
			input.aggregateId,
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
		 VALUES ($1,$2,'reputation_authority',$3,$4,$5::jsonb,$6)`,
		[
			randomUUID(),
			input.organizationId,
			input.aggregateId,
			`security.reputation-authority.${input.action.replaceAll("_", "-")}`,
			JSON.stringify({ ...body, eventHash }),
			`reputation-authority:${eventId}`,
		],
	);
}

export async function submitReputationProvider(input: {
	organizationId: string;
	name: string;
	roles: ReputationProviderRole[];
	trustTier: ReputationProvider["trustTier"];
	publicKeyPem: string;
	legalEntityRefHash: string;
	actorRef: string;
}): Promise<ReputationProvider> {
	await requireCustodyAuthority(
		input.actorRef,
		input.organizationId,
		"provider_admin",
	);
	if (!input.publicKeyPem.includes("BEGIN PUBLIC KEY"))
		throw new ReputationAuthorityError(
			"Provider public key must be PEM encoded",
		);
	const roles = [...new Set(input.roles)];
	if (
		roles.length === 0 ||
		roles.some(
			(role) =>
				!(REPUTATION_PROVIDER_ROLES as readonly string[]).includes(role),
		)
	)
		throw new ReputationAuthorityError("Provider role set is invalid");
	const providerId = `rep_provider_${randomUUID()}`;
	const pool = await requirePool();
	return inTransaction(pool, async (client) => {
		const result = await client.query<ProviderRow>(
			`INSERT INTO rep_reputation_providers
			 (provider_id,organization_id,name,roles,trust_tier,public_key_pem,
			  legal_entity_ref_hash,status,submitted_by)
			 VALUES ($1,$2,$3,$4::jsonb,$5,$6,$7,'pending',$8) RETURNING *`,
			[
				providerId,
				input.organizationId,
				input.name.trim().slice(0, 160),
				JSON.stringify(roles),
				input.trustTier,
				input.publicKeyPem,
				input.legalEntityRefHash,
				input.actorRef,
			],
		);
		await appendAudit(client, {
			organizationId: input.organizationId,
			aggregateType: "provider",
			aggregateId: providerId,
			action: "provider_submitted",
			actorRef: input.actorRef,
			payload: { roles, trustTier: input.trustTier },
		});
		return providerFromRow(result.rows[0]);
	});
}

export async function approveReputationProvider(input: {
	organizationId: string;
	providerId: string;
	actorRef: string;
}): Promise<ReputationProvider> {
	await requireCustodyAuthority(
		input.actorRef,
		input.organizationId,
		"security_officer",
	);
	const pool = await requirePool();
	return inTransaction(pool, async (client) => {
		const result = await client.query<ProviderRow>(
			`UPDATE rep_reputation_providers
			 SET status='active',approved_by=$3,approved_at=now()
			 WHERE provider_id=$1 AND organization_id=$2 AND status='pending'
			   AND submitted_by<>$3 RETURNING *`,
			[input.providerId, input.organizationId, input.actorRef],
		);
		if (!result.rows[0])
			throw new ReputationAuthorityError(
				"Pending provider not found or segregation of duties failed",
			);
		await appendAudit(client, {
			organizationId: input.organizationId,
			aggregateType: "provider",
			aggregateId: input.providerId,
			action: "provider_approved",
			actorRef: input.actorRef,
		});
		return providerFromRow(result.rows[0]);
	});
}

export async function revokeReputationProvider(input: {
	organizationId: string;
	providerId: string;
	reason: string;
	actorRef: string;
}): Promise<{
	provider: ReputationProvider;
	revokedBindings: number;
	revokedEvidence: number;
	affectedAgentIds: number[];
}> {
	await requireCustodyAuthority(
		input.actorRef,
		input.organizationId,
		"security_officer",
	);
	const reason = input.reason.trim();
	if (reason.length < 8 || reason.length > 1_000)
		throw new ReputationAuthorityError(
			"Provider revocation reason must contain 8..1000 characters",
		);
	const pool = await requirePool();
	const revoked = await inTransaction(pool, async (client) => {
		const affected = await client.query<{
			canonical_agent_id: string | number;
		}>(
			`SELECT DISTINCT canonical_agent_id
			 FROM rep_reputation_provider_evidence
			 WHERE provider_id=$1 AND organization_id=$2 AND status='accepted'`,
			[input.providerId, input.organizationId],
		);
		const provider = await client.query<ProviderRow>(
			`UPDATE rep_reputation_providers
			 SET status='revoked',revoked_at=now(),revocation_reason=$4
			 WHERE provider_id=$1 AND organization_id=$2
			   AND status IN ('pending','active','suspended')
			   AND submitted_by<>$3
			 RETURNING *`,
			[input.providerId, input.organizationId, input.actorRef, reason],
		);
		if (!provider.rows[0])
			throw new ReputationAuthorityError(
				"Revocable provider not found or segregation of duties failed",
			);
		const bindings = await client.query<{ binding_id: string }>(
			`UPDATE rep_agent_identity_bindings
			 SET status='revoked',revoked_at=now(),revocation_reason=$3
			 WHERE provider_id=$1 AND organization_id=$2
			   AND status IN ('pending','verified')
			 RETURNING binding_id`,
			[input.providerId, input.organizationId, reason],
		);
		const evidence = await client.query<{ evidence_id: string }>(
			`UPDATE rep_reputation_provider_evidence
			 SET status='revoked',revoked_at=now(),revoked_by=$3,
			     revocation_reason=$4
			 WHERE provider_id=$1 AND organization_id=$2 AND status='accepted'
			 RETURNING evidence_id`,
			[input.providerId, input.organizationId, input.actorRef, reason],
		);
		await appendAudit(client, {
			organizationId: input.organizationId,
			aggregateType: "provider",
			aggregateId: input.providerId,
			action: "provider_revoked",
			actorRef: input.actorRef,
			payload: {
				reasonHash: sha256(reason),
				revokedBindings: bindings.rows.length,
				revokedEvidence: evidence.rows.length,
			},
		});
		return {
			provider: providerFromRow(provider.rows[0]),
			revokedBindings: bindings.rows.length,
			revokedEvidence: evidence.rows.length,
			affectedAgentIds: affected.rows.map((row) =>
				Number(row.canonical_agent_id),
			),
		};
	});
	await Promise.all(
		revoked.affectedAgentIds.map((agentId) => cacheInvalidate(agentId)),
	);
	return revoked;
}

export function canonicalIdentityBindingPayload(input: {
	organizationId: string;
	canonicalAgentId: number;
	namespace: PortableIdentityNamespace;
	identifier: string;
	providerId: string;
	proofType: PortableIdentityBinding["proofType"];
	proofHash: string;
	validFrom: string;
	expiresAt?: string;
}): string {
	assertAgentId(input.canonicalAgentId);
	return stable({
		version: "portable-agent-identity-v1",
		organizationId: input.organizationId,
		canonicalAgentId: input.canonicalAgentId,
		namespace: input.namespace,
		identifier: normalizeIdentifier(input.namespace, input.identifier),
		providerId: input.providerId,
		proofType: input.proofType,
		proofHash: input.proofHash,
		validFrom: new Date(input.validFrom).toISOString(),
		expiresAt: input.expiresAt ? new Date(input.expiresAt).toISOString() : null,
	});
}

export function canonicalPortableIdentityRequestPayload(input: {
	organizationId: string;
	bindingId: string;
	namespace: PortableIdentityNamespace;
	identifier: string;
	issuedAt: string;
	nonce: string;
	method: string;
	path: string;
}): string {
	const bindingId = input.bindingId.trim();
	const organizationId = input.organizationId.trim();
	const nonce = input.nonce.trim();
	const method = input.method.trim().toUpperCase();
	const path = input.path.trim();
	const issuedAt = new Date(input.issuedAt);
	if (!/^[0-9a-f-]{36}$/i.test(bindingId))
		throw new ReputationAuthorityError("Identity binding id is invalid");
	if (!organizationId || organizationId.length > 160)
		throw new ReputationAuthorityError("Identity organization is invalid");
	if (!/^[A-Z]{3,12}$/.test(method))
		throw new ReputationAuthorityError("Identity assertion method is invalid");
	if (!path.startsWith("/") || path.length > 4096 || path.includes("\0"))
		throw new ReputationAuthorityError("Identity assertion path is invalid");
	if (!/^[A-Za-z0-9_-]{16,160}$/.test(nonce))
		throw new ReputationAuthorityError("Identity assertion nonce is invalid");
	if (!Number.isFinite(issuedAt.getTime()))
		throw new ReputationAuthorityError(
			"Identity assertion issuedAt is invalid",
		);
	return stable({
		version: "portable-agent-request-identity-v1",
		organizationId,
		bindingId,
		namespace: input.namespace,
		identifier: normalizeIdentifier(input.namespace, input.identifier),
		issuedAt: issuedAt.toISOString(),
		nonce,
		method,
		path,
	});
}

export async function submitPortableIdentityBinding(input: {
	organizationId: string;
	canonicalAgentId: number;
	namespace: PortableIdentityNamespace;
	identifier: string;
	providerId: string;
	proofType: PortableIdentityBinding["proofType"];
	proofHash: string;
	validFrom: string;
	expiresAt?: string;
	providerSignature: string;
	actorRef: string;
}): Promise<PortableIdentityBinding> {
	await requireCustodyAuthority(
		input.actorRef,
		input.organizationId,
		"provider_admin",
	);
	assertAgentId(input.canonicalAgentId);
	const normalizedIdentifier = normalizeIdentifier(
		input.namespace,
		input.identifier,
	);
	const validFrom = new Date(input.validFrom);
	const expiresAt = input.expiresAt ? new Date(input.expiresAt) : null;
	if (
		!Number.isFinite(validFrom.getTime()) ||
		(expiresAt && expiresAt <= validFrom)
	)
		throw new ReputationAuthorityError("Identity-binding validity is invalid");
	const payload = canonicalIdentityBindingPayload(input);
	const pool = await requirePool();
	return inTransaction(pool, async (client) => {
		const provider = await client.query<ProviderRow>(
			`SELECT * FROM rep_reputation_providers
			 WHERE provider_id=$1 AND organization_id=$2 AND status='active'`,
			[input.providerId, input.organizationId],
		);
		const providerRow = provider.rows[0];
		if (!providerRow?.roles.includes("identity_verifier"))
			throw new ReputationAuthorityError(
				"Active identity-verifier provider is required",
			);
		verifyProviderSignature(
			providerRow.public_key_pem,
			payload,
			input.providerSignature,
		);
		const bindingId = randomUUID();
		const result = await client.query<BindingRow>(
			`INSERT INTO rep_agent_identity_bindings
			 (binding_id,organization_id,canonical_agent_id,namespace,identifier_hash,
			  display_ref,provider_id,proof_type,proof_hash,payload_hash,
			  provider_signature,status,submitted_by,valid_from,expires_at)
			 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,'pending',$12,$13,$14)
			 RETURNING *`,
			[
				bindingId,
				input.organizationId,
				input.canonicalAgentId,
				input.namespace,
				identifierHash(input.namespace, normalizedIdentifier),
				displayRef(input.namespace, normalizedIdentifier),
				input.providerId,
				input.proofType,
				input.proofHash,
				sha256(payload),
				input.providerSignature,
				input.actorRef,
				validFrom.toISOString(),
				expiresAt?.toISOString() ?? null,
			],
		);
		await appendAudit(client, {
			organizationId: input.organizationId,
			aggregateType: "identity_binding",
			aggregateId: bindingId,
			action: "identity_submitted",
			actorRef: input.actorRef,
			payload: {
				canonicalAgentId: input.canonicalAgentId,
				namespace: input.namespace,
				providerId: input.providerId,
				payloadHash: sha256(payload),
			},
		});
		return bindingFromRow(result.rows[0]);
	});
}

export async function approvePortableIdentityBinding(input: {
	organizationId: string;
	bindingId: string;
	actorRef: string;
}): Promise<PortableIdentityBinding> {
	await requireCustodyAuthority(
		input.actorRef,
		input.organizationId,
		"security_officer",
	);
	const pool = await requirePool();
	return inTransaction(pool, async (client) => {
		const pending = await client.query<
			BindingRow & { identifier_hash: string }
		>(
			`SELECT * FROM rep_agent_identity_bindings
			 WHERE binding_id=$1 AND organization_id=$2 AND status='pending'
			 FOR UPDATE`,
			[input.bindingId, input.organizationId],
		);
		const row = pending.rows[0];
		if (!row || row.submitted_by === input.actorRef)
			throw new ReputationAuthorityError(
				"Pending binding not found or segregation of duties failed",
			);
		if (row.expires_at && Date.parse(row.expires_at) <= Date.now())
			throw new ReputationAuthorityError("Identity binding has expired");
		const conflict = await client.query<{ canonical_agent_id: string }>(
			`SELECT canonical_agent_id FROM rep_agent_identity_bindings
			 WHERE namespace=$1 AND identifier_hash=$2 AND status='verified'
			 LIMIT 1`,
			[row.namespace, row.identifier_hash],
		);
		if (conflict.rows[0])
			throw new ReputationAuthorityError(
				Number(conflict.rows[0].canonical_agent_id) ===
					Number(row.canonical_agent_id)
					? "Portable identity already has a verified binding"
					: "Portable identity conflicts with another canonical agent",
			);
		const updated = await client.query<BindingRow>(
			`UPDATE rep_agent_identity_bindings
			 SET status='verified',approved_by=$3,approved_at=now()
			 WHERE binding_id=$1 AND organization_id=$2 RETURNING *`,
			[input.bindingId, input.organizationId, input.actorRef],
		);
		await appendAudit(client, {
			organizationId: input.organizationId,
			aggregateType: "identity_binding",
			aggregateId: input.bindingId,
			action: "identity_verified",
			actorRef: input.actorRef,
			payload: {
				canonicalAgentId: Number(row.canonical_agent_id),
				namespace: row.namespace,
			},
		});
		return bindingFromRow(updated.rows[0]);
	});
}

export async function resolvePortableIdentity(input: {
	namespace: PortableIdentityNamespace;
	identifier: string;
}): Promise<
	| (PortableIdentityBinding & {
			providerTrustTier: ReputationProvider["trustTier"];
	  })
	| null
> {
	const normalized = normalizeIdentifier(input.namespace, input.identifier);
	const pool = await requirePool();
	const result = await pool.query<
		BindingRow & { provider_trust_tier: ReputationProvider["trustTier"] }
	>(
		`SELECT b.*,p.trust_tier AS provider_trust_tier
		 FROM rep_agent_identity_bindings b
		 JOIN rep_reputation_providers p ON p.provider_id=b.provider_id
		 WHERE b.namespace=$1 AND b.identifier_hash=$2 AND b.status='verified'
		   AND p.status='active' AND b.valid_from<=now()
		   AND (b.expires_at IS NULL OR b.expires_at>now())
		 LIMIT 1`,
		[input.namespace, identifierHash(input.namespace, normalized)],
	);
	return result.rows[0]
		? {
				...bindingFromRow(result.rows[0]),
				providerTrustTier: result.rows[0].provider_trust_tier,
			}
		: null;
}

/**
 * Verify a short-lived provider assertion that binds a portable identity to one
 * concrete HTTP request. The nonce is consumed transactionally so a valid
 * assertion cannot be replayed on another request or route.
 */
export async function verifyPortableIdentityRequest(input: {
	bindingId: string;
	namespace: PortableIdentityNamespace;
	identifier: string;
	issuedAt: string;
	nonce: string;
	method: string;
	path: string;
	providerSignature: string;
	expectedOrganizationId?: string;
}): Promise<VerifiedPortableIdentityRequest> {
	const issuedAt = new Date(input.issuedAt);
	if (!Number.isFinite(issuedAt.getTime()))
		throw new ReputationAuthorityError(
			"Identity assertion issuedAt is invalid",
		);
	const now = Date.now();
	const maximumAgeMs = 5 * 60_000;
	if (
		issuedAt.getTime() > now + 60_000 ||
		issuedAt.getTime() < now - maximumAgeMs
	)
		throw new ReputationAuthorityError(
			"Identity assertion is expired or issued too far in the future",
		);
	const normalizedIdentifier = normalizeIdentifier(
		input.namespace,
		input.identifier,
	);
	const pool = await requirePool();
	return inTransaction(pool, async (client) => {
		const result = await client.query<
			BindingRow & {
				provider_public_key_pem: string;
				provider_trust_tier: ReputationProvider["trustTier"];
				provider_roles: ReputationProviderRole[];
			}
		>(
			`SELECT b.*,p.public_key_pem AS provider_public_key_pem,
			        p.trust_tier AS provider_trust_tier,p.roles AS provider_roles
			 FROM rep_agent_identity_bindings b
			 JOIN rep_reputation_providers p ON p.provider_id=b.provider_id
			 WHERE b.binding_id=$1 AND b.namespace=$2 AND b.identifier_hash=$3
			   AND b.status='verified' AND p.status='active'
			   AND b.valid_from<=now() AND (b.expires_at IS NULL OR b.expires_at>now())
			 FOR UPDATE OF b`,
			[
				input.bindingId,
				input.namespace,
				identifierHash(input.namespace, normalizedIdentifier),
			],
		);
		const binding = result.rows[0];
		if (!binding?.provider_roles.includes("identity_verifier"))
			throw new ReputationAuthorityError(
				"Active verified portable identity binding is required",
			);
		if (
			input.expectedOrganizationId &&
			binding.organization_id !== input.expectedOrganizationId
		)
			throw new ReputationAuthorityError(
				"Portable identity binding belongs to a different organization",
			);
		const payload = canonicalPortableIdentityRequestPayload({
			organizationId: binding.organization_id,
			bindingId: binding.binding_id,
			namespace: binding.namespace,
			identifier: normalizedIdentifier,
			issuedAt: issuedAt.toISOString(),
			nonce: input.nonce,
			method: input.method,
			path: input.path,
		});
		verifyProviderSignature(
			binding.provider_public_key_pem,
			payload,
			input.providerSignature,
		);
		const assertionHash = sha256(payload);
		const expiresAt = new Date(issuedAt.getTime() + maximumAgeMs);
		await client.query(
			"DELETE FROM rep_agent_identity_assertion_nonces WHERE expires_at < now() - interval '1 day'",
		);
		const consumed = await client.query<{ nonce_hash: string }>(
			`INSERT INTO rep_agent_identity_assertion_nonces
			 (binding_id,organization_id,nonce_hash,assertion_hash,issued_at,expires_at)
			 VALUES ($1,$2,$3,$4,$5,$6)
			 ON CONFLICT (binding_id,nonce_hash) DO NOTHING
			 RETURNING nonce_hash`,
			[
				binding.binding_id,
				binding.organization_id,
				sha256(input.nonce.trim()),
				assertionHash,
				issuedAt.toISOString(),
				expiresAt.toISOString(),
			],
		);
		if (!consumed.rows[0])
			throw new ReputationAuthorityError(
				"Portable identity assertion nonce has already been used",
			);
		return {
			bindingId: binding.binding_id,
			organizationId: binding.organization_id,
			canonicalAgentId: Number(binding.canonical_agent_id),
			namespace: binding.namespace,
			providerId: binding.provider_id,
			providerTrustTier: binding.provider_trust_tier,
			issuedAt: issuedAt.toISOString(),
			expiresAt: expiresAt.toISOString(),
			assertionHash,
		};
	});
}

export function canonicalProviderEvidencePayload(input: {
	organizationId: string;
	canonicalAgentId: number;
	providerId: string;
	evidenceType: ProviderReputationEvidence["evidenceType"];
	value: number;
	confidence: number;
	occurredAt: string;
	expiresAt?: string;
	evidenceHash: string;
	idempotencyKey: string;
}): string {
	assertAgentId(input.canonicalAgentId);
	return stable({
		version: "provider-reputation-evidence-v1",
		organizationId: input.organizationId,
		canonicalAgentId: input.canonicalAgentId,
		providerId: input.providerId,
		evidenceType: input.evidenceType,
		value: input.value,
		confidence: input.confidence,
		occurredAt: new Date(input.occurredAt).toISOString(),
		expiresAt: input.expiresAt ? new Date(input.expiresAt).toISOString() : null,
		evidenceHash: input.evidenceHash,
		idempotencyKey: input.idempotencyKey,
	});
}

function validateEvidenceDirection(
	type: ProviderReputationEvidence["evidenceType"],
	value: number,
): void {
	const positive =
		type === "behavior_positive" || type === "security_clearance";
	if ((positive && value < 0) || (!positive && value > 0) || value === 0)
		throw new ReputationAuthorityError(
			"Evidence value direction does not match evidence type",
		);
}

export async function recordSignedProviderEvidence(input: {
	organizationId: string;
	canonicalAgentId: number;
	providerId: string;
	evidenceType: ProviderReputationEvidence["evidenceType"];
	value: number;
	confidence: number;
	occurredAt: string;
	expiresAt?: string;
	evidenceHash: string;
	idempotencyKey: string;
	providerSignature: string;
	actorRef: string;
}): Promise<ProviderReputationEvidence> {
	await requireCustodyAuthority(
		input.actorRef,
		input.organizationId,
		"provider_admin",
	);
	assertAgentId(input.canonicalAgentId);
	if (!Number.isInteger(input.value) || input.value < -100 || input.value > 100)
		throw new ReputationAuthorityError(
			"Evidence value must be an integer -100..100",
		);
	validateEvidenceDirection(input.evidenceType, input.value);
	if (input.confidence < 0 || input.confidence > 1)
		throw new ReputationAuthorityError("Evidence confidence must be 0..1");
	const occurredAt = new Date(input.occurredAt);
	const expiresAt = input.expiresAt ? new Date(input.expiresAt) : null;
	if (
		!Number.isFinite(occurredAt.getTime()) ||
		occurredAt.getTime() > Date.now() + 5 * 60_000 ||
		(expiresAt && expiresAt <= occurredAt)
	)
		throw new ReputationAuthorityError("Evidence validity is invalid");
	const payload = canonicalProviderEvidencePayload(input);
	const pool = await requirePool();
	const evidence = await inTransaction(pool, async (client) => {
		const duplicate = await client.query<EvidenceRow>(
			`SELECT * FROM rep_reputation_provider_evidence
			 WHERE organization_id=$1 AND idempotency_key=$2`,
			[input.organizationId, input.idempotencyKey],
		);
		if (duplicate.rows[0]) {
			if (duplicate.rows[0].payload_hash !== sha256(payload))
				throw new ReputationAuthorityError(
					"Evidence idempotency key was reused with a different payload",
				);
			return evidenceFromRow(duplicate.rows[0]);
		}
		const provider = await client.query<ProviderRow>(
			`SELECT * FROM rep_reputation_providers
			 WHERE provider_id=$1 AND organization_id=$2 AND status='active'`,
			[input.providerId, input.organizationId],
		);
		const providerRow = provider.rows[0];
		if (!providerRow?.roles.includes("behavior_attestor"))
			throw new ReputationAuthorityError(
				"Active behavior-attestor provider is required",
			);
		verifyProviderSignature(
			providerRow.public_key_pem,
			payload,
			input.providerSignature,
		);
		const confidenceCap = providerRow.trust_tier === "accredited" ? 0.95 : 0.8;
		const confidence = Math.min(input.confidence, confidenceCap);
		const weightedValue = Math.round(input.value * confidence);
		if (weightedValue === 0)
			throw new ReputationAuthorityError(
				"Evidence confidence is too low to create a score-bearing event",
			);
		const evidenceId = randomUUID();
		const result = await client.query<EvidenceRow>(
			`INSERT INTO rep_reputation_provider_evidence
			 (evidence_id,organization_id,canonical_agent_id,provider_id,evidence_type,
			  value,confidence,occurred_at,expires_at,evidence_hash,payload_hash,
			  provider_signature,idempotency_key,status,submitted_by)
			 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,'accepted',$14)
			 RETURNING *`,
			[
				evidenceId,
				input.organizationId,
				input.canonicalAgentId,
				input.providerId,
				input.evidenceType,
				input.value,
				confidence,
				occurredAt.toISOString(),
				expiresAt?.toISOString() ?? null,
				input.evidenceHash,
				sha256(payload),
				input.providerSignature,
				input.idempotencyKey,
				input.actorRef,
			],
		);
		await client.query(
			`INSERT INTO rep_events (agent_id,value,source,client_id,ts,metadata)
			 VALUES ($1,$2,'verified-provider-evidence',$3,$4,$5::jsonb)`,
			[
				input.canonicalAgentId,
				weightedValue,
				input.organizationId,
				occurredAt.getTime(),
				JSON.stringify({
					evidenceId,
					providerId: input.providerId,
					evidenceType: input.evidenceType,
					evidenceHash: input.evidenceHash,
					confidence,
				}),
			],
		);
		await appendAudit(client, {
			organizationId: input.organizationId,
			aggregateType: "provider_evidence",
			aggregateId: evidenceId,
			action: "evidence_recorded",
			actorRef: input.actorRef,
			payload: {
				canonicalAgentId: input.canonicalAgentId,
				providerId: input.providerId,
				evidenceType: input.evidenceType,
				weightedValue,
				confidence,
			},
		});
		return evidenceFromRow(result.rows[0]);
	});
	await cacheInvalidate(input.canonicalAgentId);
	return evidence;
}

export async function listPortableIdentityBindings(input: {
	organizationId: string;
	canonicalAgentId: number;
}): Promise<PortableIdentityBindingWithProvider[]> {
	const { canonicalAgentId } = input;
	assertAgentId(canonicalAgentId);
	const pool = await requirePool();
	const result = await pool.query<
		BindingRow & {
			provider_trust_tier: ReputationProvider["trustTier"];
			provider_status: ReputationProvider["status"];
		}
	>(
		`SELECT b.*,p.trust_tier AS provider_trust_tier,
		        p.status AS provider_status
		 FROM rep_agent_identity_bindings b
		 JOIN rep_reputation_providers p ON p.provider_id=b.provider_id
		 WHERE b.organization_id=$1 AND b.canonical_agent_id=$2
		 ORDER BY b.created_at DESC`,
		[input.organizationId, canonicalAgentId],
	);
	return result.rows.map((row) => ({
		...bindingFromRow(row),
		providerTrustTier: row.provider_trust_tier,
		providerStatus: row.provider_status,
	}));
}

export async function listProviderEvidence(input: {
	organizationId: string;
	canonicalAgentId: number;
}): Promise<ProviderReputationEvidence[]> {
	assertAgentId(input.canonicalAgentId);
	const pool = await requirePool();
	const result = await pool.query<EvidenceRow>(
		`SELECT * FROM rep_reputation_provider_evidence
		 WHERE organization_id=$1 AND canonical_agent_id=$2
		 ORDER BY occurred_at DESC LIMIT 200`,
		[input.organizationId, input.canonicalAgentId],
	);
	return result.rows.map(evidenceFromRow);
}
