import {
	createHash,
	createPrivateKey,
	createPublicKey,
	type KeyObject,
	randomUUID,
	sign,
	verify,
} from "node:crypto";
import { type Pool, withOrganizationPgTransaction } from "../pg-storage.js";
import type { DataPurpose } from "./data-inventory.js";
import type {
	EvidenceKeyProvider,
	EvidenceVault,
	EvidenceVaultContext,
} from "./evidence-vault.js";

export const EVIDENCE_ACCESS_OPERATIONS = [
	"read",
	"disclose",
	"rewrap",
	"destroy",
] as const;
export type EvidenceAccessOperation =
	(typeof EVIDENCE_ACCESS_OPERATIONS)[number];

export const ACCESS_LEGAL_BASES = [
	"contract",
	"legal_obligation",
	"legitimate_interest",
	"consent",
	"public_task",
] as const;
export type AccessLegalBasis = (typeof ACCESS_LEGAL_BASES)[number];

export type PurposeBoundGrant = {
	grantId: string;
	organizationId: string;
	resourceType: "evidence";
	resourceId: string;
	granteePrincipalId: string;
	purpose: DataPurpose;
	operations: EvidenceAccessOperation[];
	legalBasis: AccessLegalBasis;
	authorizationRefHash: string;
	notBefore: string;
	expiresAt: string;
	issuedBy: string;
	approvedBy?: string;
	issuedAt: string;
	approvedAt?: string;
	status: "pending" | "active" | "revoked" | "expired";
	revokedAt?: string;
	revokedBy?: string;
};

export type EvidenceAccessRequest = {
	context: EvidenceVaultContext;
	resourceId: string;
	operation: EvidenceAccessOperation;
	requestId: string;
	justification: string;
};

export type AccessReceiptPayload = {
	version: "access-receipt-v1";
	receiptId: string;
	organizationId: string;
	requestId: string;
	principalId: string;
	resourceType: "evidence";
	resourceId: string;
	purpose: DataPurpose;
	operation: EvidenceAccessOperation;
	decision: "allow" | "deny";
	reasonCode:
		| "ACTIVE_PURPOSE_GRANT"
		| "NO_ACTIVE_PURPOSE_GRANT"
		| "GRANT_REVOKED"
		| "GRANT_EXPIRED";
	grantId?: string;
	legalBasis?: AccessLegalBasis;
	justificationHash: string;
	previousReceiptHash: string;
	decidedAt: string;
};

export type SignedAccessReceipt = {
	payload: AccessReceiptPayload;
	receiptHash: string;
	signature: {
		algorithm: "Ed25519";
		keyId: string;
		value: string;
	};
};

export interface AccessReceiptSigner {
	readonly keyId: string;
	sign(payload: Buffer): Promise<string>;
	verify(payload: Buffer, signature: string): Promise<boolean>;
}

export class Ed25519AccessReceiptSigner implements AccessReceiptSigner {
	readonly keyId: string;
	private readonly privateKey: KeyObject;
	private readonly publicKey: KeyObject;

	constructor(input: {
		keyId: string;
		privateKeyPem: string;
		publicKeyPem?: string;
	}) {
		this.keyId = input.keyId.trim();
		if (!this.keyId)
			throw new Error("Access receipt signing key ID is required");
		this.privateKey = createPrivateKey(input.privateKeyPem);
		this.publicKey = input.publicKeyPem
			? createPublicKey(input.publicKeyPem)
			: createPublicKey(this.privateKey);
	}

	async sign(payload: Buffer): Promise<string> {
		return sign(null, payload, this.privateKey).toString("base64url");
	}

	async verify(payload: Buffer, signature: string): Promise<boolean> {
		try {
			return verify(
				null,
				payload,
				this.publicKey,
				Buffer.from(signature, "base64url"),
			);
		} catch {
			return false;
		}
	}
}

function stable(value: unknown): string {
	if (Array.isArray(value)) return `[${value.map(stable).join(",")}]`;
	if (value && typeof value === "object") {
		const record = value as Record<string, unknown>;
		return `{${Object.keys(record)
			.filter((key) => record[key] !== undefined)
			.sort()
			.map((key) => `${JSON.stringify(key)}:${stable(record[key])}`)
			.join(",")}}`;
	}
	return JSON.stringify(value);
}

function sha256(value: string | Buffer): string {
	return createHash("sha256").update(value).digest("hex");
}

function assertHash(value: string, field: string): void {
	if (!/^sha256:[a-f0-9]{64}$/.test(value))
		throw new Error(`${field} must be a normalized SHA-256 hash`);
}

function assertGrantInput(input: {
	organizationId: string;
	resourceId: string;
	granteePrincipalId: string;
	operations: EvidenceAccessOperation[];
	authorizationRefHash: string;
	notBefore?: string;
	expiresAt: string;
	issuedBy: string;
}): void {
	if (
		![
			input.organizationId,
			input.resourceId,
			input.granteePrincipalId,
			input.issuedBy,
		].every((value) => value.trim())
	)
		throw new Error("Access grant identities and resource are required");
	if (!/^ev1_[0-9a-f-]{36}$/i.test(input.resourceId))
		throw new Error("Access grants must name one exact evidence object");
	if (
		input.operations.length === 0 ||
		new Set(input.operations).size !== input.operations.length ||
		!input.operations.every((operation) =>
			EVIDENCE_ACCESS_OPERATIONS.includes(operation),
		)
	)
		throw new Error("Access grant operations are invalid");
	assertHash(input.authorizationRefHash, "authorizationRefHash");
	const notBefore = input.notBefore ? Date.parse(input.notBefore) : Date.now();
	const expiresAt = Date.parse(input.expiresAt);
	if (
		!Number.isFinite(notBefore) ||
		!Number.isFinite(expiresAt) ||
		expiresAt <= Math.max(Date.now(), notBefore) ||
		expiresAt - notBefore > 366 * 86_400_000
	)
		throw new Error(
			"Access grant validity period is invalid or exceeds 366 days",
		);
}

function receiptBytes(payload: AccessReceiptPayload): Buffer {
	return Buffer.from(stable(payload), "utf8");
}

export async function verifyAccessReceipt(
	receipt: SignedAccessReceipt,
	signer: AccessReceiptSigner,
): Promise<boolean> {
	if (receipt.signature.keyId !== signer.keyId) return false;
	const bytes = receiptBytes(receipt.payload);
	if (`sha256:${sha256(bytes)}` !== receipt.receiptHash) return false;
	return signer.verify(bytes, receipt.signature.value);
}

export const ACCESS_GRANTS_POSTGRES_DDL = `
CREATE TABLE IF NOT EXISTS privacy_access_grants (
	grant_id UUID PRIMARY KEY,
	organization_id TEXT NOT NULL,
	resource_type TEXT NOT NULL CHECK (resource_type='evidence'),
	resource_id TEXT NOT NULL CHECK (resource_id ~ '^ev1_[0-9a-f-]{36}$'),
	grantee_principal_id TEXT NOT NULL,
	purpose TEXT NOT NULL,
	operations TEXT[] NOT NULL CHECK (
		cardinality(operations) > 0
		AND operations <@ ARRAY['read','disclose','rewrap','destroy']::TEXT[]
	),
	legal_basis TEXT NOT NULL CHECK (legal_basis IN ('contract','legal_obligation','legitimate_interest','consent','public_task')),
	authorization_ref_hash TEXT NOT NULL CHECK (authorization_ref_hash ~ '^sha256:[a-f0-9]{64}$'),
	not_before TIMESTAMPTZ NOT NULL,
	expires_at TIMESTAMPTZ NOT NULL,
	issued_by TEXT NOT NULL,
	approved_by TEXT,
	issued_at TIMESTAMPTZ NOT NULL,
	approved_at TIMESTAMPTZ,
	status TEXT NOT NULL CHECK (status IN ('pending','active','revoked','expired')),
	revoked_at TIMESTAMPTZ,
	revoked_by TEXT,
	CHECK (expires_at > not_before),
	CHECK (purpose IN (
		'account_security','api_protection','fraud_prevention','identity_verification',
		'regulatory_compliance','credit_underwriting','custody_and_title','loan_servicing',
		'billing','audit_and_disputes','privacy_delivery','system_operations'
	)),
	CHECK (approved_by IS NULL OR approved_by <> issued_by),
	CHECK (status <> 'active' OR (approved_by IS NOT NULL AND approved_at IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS privacy_access_grants_lookup_idx
	ON privacy_access_grants
	(organization_id,grantee_principal_id,resource_type,resource_id,purpose,status,expires_at);

CREATE TABLE IF NOT EXISTS privacy_access_receipts (
	receipt_id UUID PRIMARY KEY,
	organization_id TEXT NOT NULL,
	request_id TEXT NOT NULL,
	principal_id TEXT NOT NULL,
	resource_type TEXT NOT NULL CHECK (resource_type='evidence'),
	resource_id TEXT NOT NULL CHECK (resource_id ~ '^ev1_[0-9a-f-]{36}$'),
	purpose TEXT NOT NULL,
	operation TEXT NOT NULL CHECK (operation IN ('read','disclose','rewrap','destroy')),
	decision TEXT NOT NULL CHECK (decision IN ('allow','deny')),
	reason_code TEXT NOT NULL CHECK (reason_code IN ('ACTIVE_PURPOSE_GRANT','NO_ACTIVE_PURPOSE_GRANT','GRANT_REVOKED','GRANT_EXPIRED')),
	grant_id UUID REFERENCES privacy_access_grants(grant_id) ON DELETE RESTRICT,
	legal_basis TEXT,
	justification_hash TEXT NOT NULL CHECK (justification_hash ~ '^sha256:[a-f0-9]{64}$'),
	previous_receipt_hash TEXT NOT NULL,
	receipt_hash TEXT NOT NULL UNIQUE,
	signing_key_id TEXT NOT NULL,
	signature TEXT NOT NULL,
	decided_at TIMESTAMPTZ NOT NULL,
	CHECK (purpose IN (
		'account_security','api_protection','fraud_prevention','identity_verification',
		'regulatory_compliance','credit_underwriting','custody_and_title','loan_servicing',
		'billing','audit_and_disputes','privacy_delivery','system_operations'
	)),
	UNIQUE (organization_id,request_id)
);
CREATE INDEX IF NOT EXISTS privacy_access_receipts_org_time_idx
	ON privacy_access_receipts (organization_id,decided_at DESC);

CREATE OR REPLACE FUNCTION privacy_protect_access_grant_scope()
RETURNS trigger AS $$
BEGIN
	IF NEW.organization_id IS DISTINCT FROM OLD.organization_id
		OR NEW.resource_type IS DISTINCT FROM OLD.resource_type
		OR NEW.resource_id IS DISTINCT FROM OLD.resource_id
		OR NEW.grantee_principal_id IS DISTINCT FROM OLD.grantee_principal_id
		OR NEW.purpose IS DISTINCT FROM OLD.purpose
		OR NEW.operations IS DISTINCT FROM OLD.operations
		OR NEW.legal_basis IS DISTINCT FROM OLD.legal_basis
		OR NEW.authorization_ref_hash IS DISTINCT FROM OLD.authorization_ref_hash
		OR NEW.not_before IS DISTINCT FROM OLD.not_before
		OR NEW.expires_at IS DISTINCT FROM OLD.expires_at
		OR NEW.issued_by IS DISTINCT FROM OLD.issued_by
		OR NEW.issued_at IS DISTINCT FROM OLD.issued_at
	THEN
		RAISE EXCEPTION 'purpose-bound grant scope is immutable';
	END IF;
	IF NOT (
		NEW.status = OLD.status
		OR (OLD.status='pending' AND NEW.status IN ('active','revoked'))
		OR (OLD.status='active' AND NEW.status IN ('revoked','expired'))
	) THEN
		RAISE EXCEPTION 'invalid purpose-bound grant status transition';
	END IF;
	IF OLD.approved_by IS NOT NULL AND (
		NEW.approved_by IS DISTINCT FROM OLD.approved_by
		OR NEW.approved_at IS DISTINCT FROM OLD.approved_at
	) THEN
		RAISE EXCEPTION 'grant approval evidence is immutable';
	END IF;
	IF NEW.status='active' AND (
		NEW.approved_by IS NULL OR NEW.approved_at IS NULL OR NEW.approved_by=NEW.issued_by
	) THEN
		RAISE EXCEPTION 'active grant requires independent approval';
	END IF;
	IF OLD.revoked_at IS NOT NULL AND (
		NEW.revoked_at IS DISTINCT FROM OLD.revoked_at
		OR NEW.revoked_by IS DISTINCT FROM OLD.revoked_by
	) THEN
		RAISE EXCEPTION 'grant revocation evidence is immutable';
	END IF;
	RETURN NEW;
END; $$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS privacy_access_grant_scope_immutable ON privacy_access_grants;
CREATE TRIGGER privacy_access_grant_scope_immutable
	BEFORE UPDATE ON privacy_access_grants
	FOR EACH ROW EXECUTE FUNCTION privacy_protect_access_grant_scope();

CREATE OR REPLACE FUNCTION privacy_reject_access_grant_delete()
RETURNS trigger AS $$
BEGIN
	RAISE EXCEPTION 'purpose-bound grants cannot be deleted; revoke them';
END; $$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS privacy_access_grants_no_delete ON privacy_access_grants;
CREATE TRIGGER privacy_access_grants_no_delete
	BEFORE DELETE ON privacy_access_grants
	FOR EACH ROW EXECUTE FUNCTION privacy_reject_access_grant_delete();

CREATE OR REPLACE FUNCTION privacy_reject_access_receipt_mutation()
RETURNS trigger AS $$
BEGIN
	RAISE EXCEPTION 'privacy access receipts are append-only';
END; $$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS privacy_access_receipts_immutable ON privacy_access_receipts;
CREATE TRIGGER privacy_access_receipts_immutable
	BEFORE UPDATE OR DELETE ON privacy_access_receipts
	FOR EACH ROW EXECUTE FUNCTION privacy_reject_access_receipt_mutation();

DO $privacy_access_rls$
DECLARE target_table TEXT;
BEGIN
	FOREACH target_table IN ARRAY ARRAY['privacy_access_grants','privacy_access_receipts'] LOOP
		EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY',target_table);
		EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY',target_table);
		EXECUTE format('DROP POLICY IF EXISTS privacy_org_isolation ON %I',target_table);
		EXECUTE format(
			'CREATE POLICY privacy_org_isolation ON %I '
			|| 'USING (organization_id=NULLIF(current_setting(''app.organization_id'',true),'''') '
			|| 'AND NULLIF(current_setting(''app.principal_id'',true),'''') IS NOT NULL) '
			|| 'WITH CHECK (organization_id=NULLIF(current_setting(''app.organization_id'',true),'''') '
			|| 'AND NULLIF(current_setting(''app.principal_id'',true),'''') IS NOT NULL)',
			target_table
		);
	END LOOP;
END $privacy_access_rls$;
`;

type GrantRow = {
	grant_id: string;
	organization_id: string;
	resource_id: string;
	grantee_principal_id: string;
	purpose: DataPurpose;
	operations: EvidenceAccessOperation[];
	legal_basis: AccessLegalBasis;
	authorization_ref_hash: string;
	not_before: string | Date;
	expires_at: string | Date;
	issued_by: string;
	approved_by: string | null;
	issued_at: string | Date;
	approved_at: string | Date | null;
	status: PurposeBoundGrant["status"];
	revoked_at: string | Date | null;
	revoked_by: string | null;
};

type ReceiptRow = {
	receipt_id: string;
	organization_id: string;
	request_id: string;
	principal_id: string;
	resource_id: string;
	purpose: DataPurpose;
	operation: EvidenceAccessOperation;
	decision: "allow" | "deny";
	reason_code: AccessReceiptPayload["reasonCode"];
	grant_id: string | null;
	legal_basis: AccessLegalBasis | null;
	justification_hash: string;
	previous_receipt_hash: string;
	receipt_hash: string;
	signing_key_id: string;
	signature: string;
	decided_at: string | Date;
};

function iso(value: string | Date): string {
	return value instanceof Date ? value.toISOString() : value;
}

function rowToGrant(row: GrantRow): PurposeBoundGrant {
	return {
		grantId: row.grant_id,
		organizationId: row.organization_id,
		resourceType: "evidence",
		resourceId: row.resource_id,
		granteePrincipalId: row.grantee_principal_id,
		purpose: row.purpose,
		operations: row.operations,
		legalBasis: row.legal_basis,
		authorizationRefHash: row.authorization_ref_hash,
		notBefore: iso(row.not_before),
		expiresAt: iso(row.expires_at),
		issuedBy: row.issued_by,
		approvedBy: row.approved_by ?? undefined,
		issuedAt: iso(row.issued_at),
		approvedAt: row.approved_at ? iso(row.approved_at) : undefined,
		status: row.status,
		revokedAt: row.revoked_at ? iso(row.revoked_at) : undefined,
		revokedBy: row.revoked_by ?? undefined,
	};
}

function rowToReceipt(row: ReceiptRow): SignedAccessReceipt {
	return {
		payload: {
			version: "access-receipt-v1",
			receiptId: row.receipt_id,
			organizationId: row.organization_id,
			requestId: row.request_id,
			principalId: row.principal_id,
			resourceType: "evidence",
			resourceId: row.resource_id,
			purpose: row.purpose,
			operation: row.operation,
			decision: row.decision,
			reasonCode: row.reason_code,
			grantId: row.grant_id ?? undefined,
			legalBasis: row.legal_basis ?? undefined,
			justificationHash: row.justification_hash,
			previousReceiptHash: row.previous_receipt_hash,
			decidedAt: iso(row.decided_at),
		},
		receiptHash: row.receipt_hash,
		signature: {
			algorithm: "Ed25519",
			keyId: row.signing_key_id,
			value: row.signature,
		},
	};
}

export class AccessDeniedError extends Error {
	constructor(readonly receipt: SignedAccessReceipt) {
		super("No active purpose-bound grant authorizes this evidence access");
		this.name = "AccessDeniedError";
	}
}

export interface EvidenceAccessController {
	authorize(request: EvidenceAccessRequest): Promise<SignedAccessReceipt>;
}

export class PostgresPurposeBoundAccessController
	implements EvidenceAccessController
{
	constructor(
		private readonly pool: Pool,
		private readonly signer: AccessReceiptSigner,
	) {}

	async initialize(): Promise<void> {
		await this.pool.query(ACCESS_GRANTS_POSTGRES_DDL);
	}

	async createGrant(input: {
		organizationId: string;
		resourceId: string;
		granteePrincipalId: string;
		purpose: DataPurpose;
		operations: EvidenceAccessOperation[];
		legalBasis: AccessLegalBasis;
		authorizationRefHash: string;
		notBefore?: string;
		expiresAt: string;
		issuedBy: string;
	}): Promise<PurposeBoundGrant> {
		assertGrantInput(input);
		const grantId = randomUUID();
		const issuedAt = new Date().toISOString();
		const notBefore = input.notBefore ?? issuedAt;
		return withOrganizationPgTransaction(
			this.pool,
			{ organizationId: input.organizationId, principalId: input.issuedBy },
			async (client) => {
				const { rows } = await client.query<GrantRow>(
					`INSERT INTO privacy_access_grants
					 (grant_id,organization_id,resource_type,resource_id,grantee_principal_id,purpose,operations,
					  legal_basis,authorization_ref_hash,not_before,expires_at,issued_by,issued_at,status)
					 VALUES ($1,$2,'evidence',$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,'pending')
					 RETURNING *`,
					[
						grantId,
						input.organizationId,
						input.resourceId,
						input.granteePrincipalId,
						input.purpose,
						input.operations,
						input.legalBasis,
						input.authorizationRefHash,
						notBefore,
						input.expiresAt,
						input.issuedBy,
						issuedAt,
					],
				);
				return rowToGrant(rows[0]);
			},
		);
	}

	async approveGrant(input: {
		organizationId: string;
		grantId: string;
		approvedBy: string;
	}): Promise<PurposeBoundGrant> {
		return withOrganizationPgTransaction(
			this.pool,
			{ organizationId: input.organizationId, principalId: input.approvedBy },
			async (client) => {
				const { rows } = await client.query<GrantRow>(
					`UPDATE privacy_access_grants
					 SET status='active',approved_by=$1,approved_at=now()
					 WHERE grant_id=$2 AND organization_id=$3 AND status='pending'
					   AND issued_by<>$1 AND expires_at>now()
					 RETURNING *`,
					[input.approvedBy, input.grantId, input.organizationId],
				);
				if (!rows[0])
					throw new Error(
						"Grant approval requires a distinct approver and valid pending grant",
					);
				return rowToGrant(rows[0]);
			},
		);
	}

	async revokeGrant(input: {
		organizationId: string;
		grantId: string;
		revokedBy: string;
	}): Promise<boolean> {
		return withOrganizationPgTransaction(
			this.pool,
			{ organizationId: input.organizationId, principalId: input.revokedBy },
			async (client) => {
				const { rows } = await client.query<{ grant_id: string }>(
					`UPDATE privacy_access_grants
					 SET status='revoked',revoked_at=now(),revoked_by=$1
					 WHERE grant_id=$2 AND organization_id=$3 AND status IN ('pending','active')
					 RETURNING grant_id`,
					[input.revokedBy, input.grantId, input.organizationId],
				);
				return rows.length > 0;
			},
		);
	}

	async authorize(
		request: EvidenceAccessRequest,
	): Promise<SignedAccessReceipt> {
		if (!request.requestId.trim() || !request.justification.trim())
			throw new Error("Access request ID and justification are required");
		const receipt = await withOrganizationPgTransaction(
			this.pool,
			request.context,
			async (client) => {
				const { rows: existingReceipts } = await client.query<ReceiptRow>(
					`SELECT * FROM privacy_access_receipts
					 WHERE organization_id=$1 AND request_id=$2`,
					[request.context.organizationId, request.requestId],
				);
				if (existingReceipts[0]) {
					const existing = rowToReceipt(existingReceipts[0]);
					if (
						existing.payload.principalId !== request.context.principalId ||
						existing.payload.resourceId !== request.resourceId ||
						existing.payload.purpose !== request.context.purpose ||
						existing.payload.operation !== request.operation
					)
						throw new Error("Access request idempotency identity mismatch");
					return existing;
				}
				const { rows: grants } = await client.query<GrantRow>(
					`SELECT * FROM privacy_access_grants
					 WHERE organization_id=$1 AND resource_type='evidence' AND resource_id=$2
					   AND grantee_principal_id=$3 AND purpose=$4
					   AND $5=ANY(operations) AND status='active'
					   AND not_before<=now() AND expires_at>now()
					 ORDER BY expires_at ASC LIMIT 1 FOR SHARE`,
					[
						request.context.organizationId,
						request.resourceId,
						request.context.principalId,
						request.context.purpose,
						request.operation,
					],
				);
				const grant = grants[0] ? rowToGrant(grants[0]) : undefined;
				let denialReason: AccessReceiptPayload["reasonCode"] =
					"NO_ACTIVE_PURPOSE_GRANT";
				if (!grant) {
					const { rows: priorGrants } = await client.query<GrantRow>(
						`SELECT * FROM privacy_access_grants
						 WHERE organization_id=$1 AND resource_type='evidence' AND resource_id=$2
						   AND grantee_principal_id=$3 AND purpose=$4 AND $5=ANY(operations)
						 ORDER BY issued_at DESC LIMIT 1`,
						[
							request.context.organizationId,
							request.resourceId,
							request.context.principalId,
							request.context.purpose,
							request.operation,
						],
					);
					if (priorGrants[0]?.status === "revoked")
						denialReason = "GRANT_REVOKED";
					else if (
						priorGrants[0] &&
						(priorGrants[0].status === "expired" ||
							Date.parse(iso(priorGrants[0].expires_at)) <= Date.now())
					)
						denialReason = "GRANT_EXPIRED";
				}
				await client.query(
					"SELECT pg_advisory_xact_lock(hashtextextended($1,0))",
					[request.context.organizationId],
				);
				const { rows: prior } = await client.query<{ receipt_hash: string }>(
					`SELECT receipt_hash FROM privacy_access_receipts
					 WHERE organization_id=$1 ORDER BY decided_at DESC,receipt_id DESC
					 LIMIT 1 FOR UPDATE`,
					[request.context.organizationId],
				);
				const payload: AccessReceiptPayload = {
					version: "access-receipt-v1",
					receiptId: randomUUID(),
					organizationId: request.context.organizationId,
					requestId: request.requestId,
					principalId: request.context.principalId,
					resourceType: "evidence",
					resourceId: request.resourceId,
					purpose: request.context.purpose,
					operation: request.operation,
					decision: grant ? "allow" : "deny",
					reasonCode: grant ? "ACTIVE_PURPOSE_GRANT" : denialReason,
					grantId: grant?.grantId,
					legalBasis: grant?.legalBasis,
					justificationHash: `sha256:${sha256(request.justification.trim())}`,
					previousReceiptHash:
						prior[0]?.receipt_hash ??
						`sha256:${sha256(`privacy-access-genesis:${request.context.organizationId}`)}`,
					decidedAt: new Date().toISOString(),
				};
				const bytes = receiptBytes(payload);
				const receipt: SignedAccessReceipt = {
					payload,
					receiptHash: `sha256:${sha256(bytes)}`,
					signature: {
						algorithm: "Ed25519",
						keyId: this.signer.keyId,
						value: await this.signer.sign(bytes),
					},
				};
				await client.query(
					`INSERT INTO privacy_access_receipts
					 (receipt_id,organization_id,request_id,principal_id,resource_type,resource_id,purpose,
					  operation,decision,reason_code,grant_id,legal_basis,justification_hash,
					  previous_receipt_hash,receipt_hash,signing_key_id,signature,decided_at)
					 VALUES ($1,$2,$3,$4,'evidence',$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)`,
					[
						payload.receiptId,
						payload.organizationId,
						payload.requestId,
						payload.principalId,
						payload.resourceId,
						payload.purpose,
						payload.operation,
						payload.decision,
						payload.reasonCode,
						payload.grantId ?? null,
						payload.legalBasis ?? null,
						payload.justificationHash,
						payload.previousReceiptHash,
						receipt.receiptHash,
						receipt.signature.keyId,
						receipt.signature.value,
						payload.decidedAt,
					],
				);
				return receipt;
			},
		);
		if (receipt.payload.decision === "deny")
			throw new AccessDeniedError(receipt);
		return receipt;
	}
}

/** Operational facade: callers cannot reach sensitive vault actions without a receipt. */
export class GovernedEvidenceVault {
	constructor(
		private readonly vault: EvidenceVault,
		private readonly access: EvidenceAccessController,
	) {}

	private async authorize(
		context: EvidenceVaultContext,
		evidenceId: string,
		operation: EvidenceAccessOperation,
		requestId: string,
		justification: string,
	) {
		return this.access.authorize({
			context,
			resourceId: evidenceId,
			operation,
			requestId,
			justification,
		});
	}

	async readEvidence(input: {
		context: EvidenceVaultContext;
		evidenceId: string;
		requestId: string;
		justification: string;
	}) {
		const receipt = await this.authorize(
			input.context,
			input.evidenceId,
			"read",
			input.requestId,
			input.justification,
		);
		return {
			...(await this.vault.readEvidence(input)),
			accessReceipt: receipt,
		};
	}

	async discloseEvidence(input: {
		context: EvidenceVaultContext;
		evidenceId: string;
		requestId: string;
		justification: string;
	}) {
		const receipt = await this.authorize(
			input.context,
			input.evidenceId,
			"disclose",
			input.requestId,
			input.justification,
		);
		return {
			...(await this.vault.readEvidence(input)),
			accessReceipt: receipt,
		};
	}

	async rotateWrappingKey(input: {
		context: EvidenceVaultContext;
		evidenceId: string;
		requestId: string;
		justification: string;
		newKeyProvider: EvidenceKeyProvider;
	}) {
		const receipt = await this.authorize(
			input.context,
			input.evidenceId,
			"rewrap",
			input.requestId,
			input.justification,
		);
		await this.vault.rotateWrappingKey(input);
		return receipt;
	}

	async destroyEvidence(input: {
		context: EvidenceVaultContext;
		evidenceId: string;
		requestId: string;
		justification: string;
	}) {
		const receipt = await this.authorize(
			input.context,
			input.evidenceId,
			"destroy",
			input.requestId,
			input.justification,
		);
		return {
			destroyed: await this.vault.destroyEvidence(input),
			accessReceipt: receipt,
		};
	}
}
