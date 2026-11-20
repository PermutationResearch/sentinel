import {
	createCipheriv,
	createDecipheriv,
	createHash,
	randomBytes,
	randomUUID,
	timingSafeEqual,
} from "node:crypto";
import { type Pool, withOrganizationPgTransaction } from "../pg-storage.js";
import type { DataPurpose } from "./data-inventory.js";

const ENVELOPE_VERSION = "evidence-envelope-aes256gcm-v1" as const;
const WRAP_VERSION = "evidence-dek-wrap-aes256gcm-v1" as const;
const DEFAULT_MAX_BYTES = 25 * 1024 * 1024;

export type EvidenceClassification = "restricted" | "regulated";

export type EvidenceVaultContext = {
	organizationId: string;
	principalId: string;
	purpose: DataPurpose;
};

export type DataKeyContext = {
	organizationId: string;
	evidenceId: string;
	purpose: DataPurpose;
	classification: EvidenceClassification;
};

export type WrappedDataKey = {
	provider: string;
	keyId: string;
	algorithm: string;
	wrappedKey: string;
	iv?: string;
	authTag?: string;
};

export interface EvidenceKeyProvider {
	generateDataKey(
		context: DataKeyContext,
	): Promise<{ plaintextKey: Buffer; wrapped: WrappedDataKey }>;
	wrapDataKey(
		plaintextKey: Buffer,
		context: DataKeyContext,
	): Promise<WrappedDataKey>;
	unwrapDataKey(
		wrapped: WrappedDataKey,
		context: DataKeyContext,
	): Promise<Buffer>;
}

export type EvidenceVaultRecord = {
	version: typeof ENVELOPE_VERSION;
	evidenceId: string;
	organizationId: string;
	purpose: DataPurpose;
	classification: EvidenceClassification;
	contentType: string;
	sizeBytes: number;
	plaintextHash: string;
	subjectRef?: string;
	bindingRefHash?: string;
	retentionUntil?: string;
	createdAt: string;
	createdBy: string;
	iv: string;
	authTag: string;
	ciphertext: string;
	wrappedDataKey: WrappedDataKey;
	status: "active" | "destroyed";
	destroyedAt?: string;
	destroyedBy?: string;
};

export interface EvidenceVaultStore {
	put(
		context: EvidenceVaultContext,
		record: EvidenceVaultRecord,
	): Promise<void>;
	get(
		context: EvidenceVaultContext,
		evidenceId: string,
	): Promise<EvidenceVaultRecord | null>;
	replaceWrappedDataKey(
		context: EvidenceVaultContext,
		evidenceId: string,
		wrappedDataKey: WrappedDataKey,
	): Promise<void>;
	destroy(
		context: EvidenceVaultContext,
		evidenceId: string,
		destroyedAt: string,
	): Promise<boolean>;
}

export class EvidenceVaultIntegrityError extends Error {
	constructor(message = "Evidence envelope failed integrity validation") {
		super(message);
		this.name = "EvidenceVaultIntegrityError";
	}
}

export class EvidenceVaultPurposeError extends Error {
	constructor() {
		super("Evidence access purpose does not match the stored purpose");
		this.name = "EvidenceVaultPurposeError";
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

function dataKeyContext(record: EvidenceVaultRecord): DataKeyContext {
	return {
		organizationId: record.organizationId,
		evidenceId: record.evidenceId,
		purpose: record.purpose,
		classification: record.classification,
	};
}

function envelopeAad(record: EvidenceVaultRecord): Buffer {
	return Buffer.from(
		stable({
			version: record.version,
			evidenceId: record.evidenceId,
			organizationId: record.organizationId,
			purpose: record.purpose,
			classification: record.classification,
			contentType: record.contentType,
			sizeBytes: record.sizeBytes,
			plaintextHash: record.plaintextHash,
			subjectRef: record.subjectRef ?? null,
			bindingRefHash: record.bindingRefHash ?? null,
			retentionUntil: record.retentionUntil ?? null,
			createdAt: record.createdAt,
			createdBy: record.createdBy,
		}),
		"utf8",
	);
}

function wrappingAad(context: DataKeyContext, keyId: string): Buffer {
	return Buffer.from(
		stable({ version: WRAP_VERSION, keyId, ...context }),
		"utf8",
	);
}

function validateKek(key: Buffer): Buffer {
	if (key.length !== 32)
		throw new Error("Evidence key-encryption keys must be exactly 32 bytes");
	return Buffer.from(key);
}

/**
 * Software key wrapper for development and tests. Production deployments
 * should inject a KMS/HSM implementation of
 * EvidenceKeyProvider so the KEK never enters the application process.
 */
export class AesGcmEvidenceKeyProvider implements EvidenceKeyProvider {
	private readonly keys: Map<string, Buffer>;

	constructor(
		private readonly currentKeyId: string,
		keys: ReadonlyMap<string, Buffer>,
	) {
		if (!currentKeyId.trim()) throw new Error("Evidence KEK ID is required");
		this.keys = new Map(
			[...keys.entries()].map(([keyId, key]) => [keyId, validateKek(key)]),
		);
		if (!this.keys.has(currentKeyId))
			throw new Error("Current evidence KEK is unavailable");
	}

	async generateDataKey(context: DataKeyContext) {
		const plaintextKey = randomBytes(32);
		return {
			plaintextKey,
			wrapped: await this.wrapDataKey(plaintextKey, context),
		};
	}

	async wrapDataKey(
		plaintextKey: Buffer,
		context: DataKeyContext,
	): Promise<WrappedDataKey> {
		if (plaintextKey.length !== 32)
			throw new Error("Evidence data keys must be exactly 32 bytes");
		const key = this.keys.get(this.currentKeyId) as Buffer;
		const iv = randomBytes(12);
		const cipher = createCipheriv("aes-256-gcm", key, iv);
		cipher.setAAD(wrappingAad(context, this.currentKeyId));
		const wrappedKey = Buffer.concat([
			cipher.update(plaintextKey),
			cipher.final(),
		]);
		return {
			provider: "aes-gcm-kek",
			keyId: this.currentKeyId,
			algorithm: WRAP_VERSION,
			wrappedKey: wrappedKey.toString("base64url"),
			iv: iv.toString("base64url"),
			authTag: cipher.getAuthTag().toString("base64url"),
		};
	}

	async unwrapDataKey(
		wrapped: WrappedDataKey,
		context: DataKeyContext,
	): Promise<Buffer> {
		try {
			if (
				wrapped.provider !== "aes-gcm-kek" ||
				wrapped.algorithm !== WRAP_VERSION ||
				!wrapped.iv ||
				!wrapped.authTag
			)
				throw new Error("unsupported wrapped key");
			const key = this.keys.get(wrapped.keyId);
			if (!key) throw new Error("unknown wrapping key");
			const decipher = createDecipheriv(
				"aes-256-gcm",
				key,
				Buffer.from(wrapped.iv, "base64url"),
			);
			decipher.setAAD(wrappingAad(context, wrapped.keyId));
			decipher.setAuthTag(Buffer.from(wrapped.authTag, "base64url"));
			const plaintextKey = Buffer.concat([
				decipher.update(Buffer.from(wrapped.wrappedKey, "base64url")),
				decipher.final(),
			]);
			if (plaintextKey.length !== 32)
				throw new Error("invalid data key length");
			return plaintextKey;
		} catch {
			throw new EvidenceVaultIntegrityError("Wrapped evidence key is invalid");
		}
	}
}

function assertContext(context: EvidenceVaultContext): void {
	if (!context.organizationId.trim() || !context.principalId.trim())
		throw new Error(
			"Evidence vault requires organization and principal identity",
		);
}

function assertMetadata(input: {
	contentType: string;
	subjectRef?: string;
	bindingRefHash?: string;
	retentionUntil?: string;
}): void {
	if (!/^[a-z0-9.+-]+\/[a-z0-9.+-]+$/i.test(input.contentType))
		throw new Error("Evidence content type is invalid");
	if (
		input.subjectRef &&
		!/^psr1_[0-9]+_[A-Za-z0-9_-]{43}$/.test(input.subjectRef)
	)
		throw new Error(
			"Evidence subjectRef must be a pairwise rotating reference",
		);
	if (
		input.bindingRefHash &&
		!/^sha256:[a-f0-9]{64}$/.test(input.bindingRefHash)
	)
		throw new Error(
			"Evidence bindingRefHash must be a normalized SHA-256 hash",
		);
	if (
		input.retentionUntil &&
		(!Number.isFinite(Date.parse(input.retentionUntil)) ||
			Date.parse(input.retentionUntil) <= Date.now())
	)
		throw new Error("Evidence retentionUntil must be in the future");
}

export class EvidenceVault {
	constructor(
		private readonly store: EvidenceVaultStore,
		private readonly keyProvider: EvidenceKeyProvider,
		private readonly maxBytes = DEFAULT_MAX_BYTES,
	) {}

	async storeEvidence(input: {
		context: EvidenceVaultContext;
		plaintext: Buffer;
		contentType: string;
		classification: EvidenceClassification;
		subjectRef?: string;
		bindingRefHash?: string;
		retentionUntil?: string;
	}): Promise<{
		evidenceId: string;
		plaintextHash: string;
		sizeBytes: number;
	}> {
		assertContext(input.context);
		assertMetadata(input);
		if (input.plaintext.length === 0 || input.plaintext.length > this.maxBytes)
			throw new Error(`Evidence must contain 1-${this.maxBytes} bytes`);
		const plaintext = Buffer.from(input.plaintext);
		const evidenceId = `ev1_${randomUUID()}`;
		const plaintextHash = `sha256:${createHash("sha256")
			.update(plaintext)
			.digest("hex")}`;
		const record: EvidenceVaultRecord = {
			version: ENVELOPE_VERSION,
			evidenceId,
			organizationId: input.context.organizationId,
			purpose: input.context.purpose,
			classification: input.classification,
			contentType: input.contentType.toLowerCase(),
			sizeBytes: plaintext.length,
			plaintextHash,
			subjectRef: input.subjectRef,
			bindingRefHash: input.bindingRefHash,
			retentionUntil: input.retentionUntil,
			createdAt: new Date().toISOString(),
			createdBy: input.context.principalId,
			iv: "",
			authTag: "",
			ciphertext: "",
			wrappedDataKey: {
				provider: "pending",
				keyId: "pending",
				algorithm: "pending",
				wrappedKey: "",
			},
			status: "active",
		};
		let generated: Awaited<ReturnType<EvidenceKeyProvider["generateDataKey"]>>;
		try {
			generated = await this.keyProvider.generateDataKey(
				dataKeyContext(record),
			);
		} catch (error) {
			plaintext.fill(0);
			throw error;
		}
		try {
			if (generated.plaintextKey.length !== 32)
				throw new Error("Evidence key provider returned an invalid data key");
			const iv = randomBytes(12);
			const cipher = createCipheriv("aes-256-gcm", generated.plaintextKey, iv);
			cipher.setAAD(envelopeAad(record));
			const ciphertext = Buffer.concat([
				cipher.update(plaintext),
				cipher.final(),
			]);
			record.iv = iv.toString("base64url");
			record.authTag = cipher.getAuthTag().toString("base64url");
			record.ciphertext = ciphertext.toString("base64url");
			record.wrappedDataKey = generated.wrapped;
			await this.store.put(input.context, record);
			return { evidenceId, plaintextHash, sizeBytes: plaintext.length };
		} finally {
			generated.plaintextKey.fill(0);
			plaintext.fill(0);
		}
	}

	async readEvidence(input: {
		context: EvidenceVaultContext;
		evidenceId: string;
	}): Promise<{
		plaintext: Buffer;
		contentType: string;
		plaintextHash: string;
	}> {
		assertContext(input.context);
		const record = await this.store.get(input.context, input.evidenceId);
		if (!record || record.status !== "active")
			throw new Error("Evidence object was not found");
		if (record.purpose !== input.context.purpose)
			throw new EvidenceVaultPurposeError();
		const dataKey = await this.keyProvider.unwrapDataKey(
			record.wrappedDataKey,
			dataKeyContext(record),
		);
		try {
			const decipher = createDecipheriv(
				"aes-256-gcm",
				dataKey,
				Buffer.from(record.iv, "base64url"),
			);
			decipher.setAAD(envelopeAad(record));
			decipher.setAuthTag(Buffer.from(record.authTag, "base64url"));
			const plaintext = Buffer.concat([
				decipher.update(Buffer.from(record.ciphertext, "base64url")),
				decipher.final(),
			]);
			const actualHash = createHash("sha256").update(plaintext).digest();
			const expectedHash = Buffer.from(record.plaintextHash.slice(7), "hex");
			if (
				plaintext.length !== record.sizeBytes ||
				expectedHash.length !== actualHash.length ||
				!timingSafeEqual(actualHash, expectedHash)
			)
				throw new EvidenceVaultIntegrityError();
			return {
				plaintext,
				contentType: record.contentType,
				plaintextHash: record.plaintextHash,
			};
		} catch (error) {
			if (error instanceof EvidenceVaultIntegrityError) throw error;
			throw new EvidenceVaultIntegrityError();
		} finally {
			dataKey.fill(0);
		}
	}

	async rotateWrappingKey(input: {
		context: EvidenceVaultContext;
		evidenceId: string;
		newKeyProvider: EvidenceKeyProvider;
	}): Promise<void> {
		assertContext(input.context);
		const record = await this.store.get(input.context, input.evidenceId);
		if (!record || record.status !== "active")
			throw new Error("Evidence object was not found");
		if (record.purpose !== input.context.purpose)
			throw new EvidenceVaultPurposeError();
		const oldDataKey = await this.keyProvider.unwrapDataKey(
			record.wrappedDataKey,
			dataKeyContext(record),
		);
		try {
			const replacement = await input.newKeyProvider.wrapDataKey(
				oldDataKey,
				dataKeyContext(record),
			);
			await this.store.replaceWrappedDataKey(
				input.context,
				input.evidenceId,
				replacement,
			);
		} finally {
			oldDataKey.fill(0);
		}
	}

	async destroyEvidence(input: {
		context: EvidenceVaultContext;
		evidenceId: string;
	}): Promise<boolean> {
		assertContext(input.context);
		const record = await this.store.get(input.context, input.evidenceId);
		if (!record || record.status !== "active") return false;
		if (record.purpose !== input.context.purpose)
			throw new EvidenceVaultPurposeError();
		if (record.retentionUntil && Date.parse(record.retentionUntil) > Date.now())
			throw new Error("Evidence is subject to an active retention requirement");
		return this.store.destroy(
			input.context,
			input.evidenceId,
			new Date().toISOString(),
		);
	}
}

export const EVIDENCE_VAULT_POSTGRES_DDL = `
CREATE TABLE IF NOT EXISTS privacy_evidence_objects (
	evidence_id TEXT PRIMARY KEY,
	organization_id TEXT NOT NULL,
	version TEXT NOT NULL,
	purpose TEXT NOT NULL,
	classification TEXT NOT NULL CHECK (classification IN ('restricted','regulated')),
	content_type TEXT NOT NULL,
	size_bytes BIGINT NOT NULL CHECK (size_bytes > 0),
	plaintext_hash TEXT NOT NULL,
	subject_ref TEXT,
	binding_ref_hash TEXT,
	retention_until TIMESTAMPTZ,
	created_at TIMESTAMPTZ NOT NULL,
	created_by TEXT NOT NULL,
	iv TEXT,
	auth_tag TEXT,
	ciphertext TEXT,
	wrapped_data_key JSONB,
	status TEXT NOT NULL CHECK (status IN ('active','destroyed')),
	destroyed_at TIMESTAMPTZ,
	destroyed_by TEXT,
	CHECK (purpose IN (
		'account_security','api_protection','fraud_prevention','identity_verification',
		'regulatory_compliance','credit_underwriting','custody_and_title','loan_servicing',
		'billing','audit_and_disputes','privacy_delivery','system_operations'
	)),
	CHECK (plaintext_hash ~ '^sha256:[a-f0-9]{64}$'),
	CHECK (
		(status='active' AND iv IS NOT NULL AND auth_tag IS NOT NULL AND ciphertext IS NOT NULL AND wrapped_data_key IS NOT NULL)
		OR (status='destroyed' AND iv IS NULL AND auth_tag IS NULL AND ciphertext IS NULL AND wrapped_data_key IS NULL)
	)
);
CREATE INDEX IF NOT EXISTS privacy_evidence_org_created_idx
	ON privacy_evidence_objects (organization_id,created_at DESC);
CREATE INDEX IF NOT EXISTS privacy_evidence_org_subject_idx
	ON privacy_evidence_objects (organization_id,subject_ref)
	WHERE subject_ref IS NOT NULL;
ALTER TABLE privacy_evidence_objects ENABLE ROW LEVEL SECURITY;
ALTER TABLE privacy_evidence_objects FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS privacy_evidence_org_isolation ON privacy_evidence_objects;
CREATE POLICY privacy_evidence_org_isolation ON privacy_evidence_objects
	USING (
		organization_id = NULLIF(current_setting('app.organization_id',true),'')
		AND NULLIF(current_setting('app.principal_id',true),'') IS NOT NULL
	)
	WITH CHECK (
		organization_id = NULLIF(current_setting('app.organization_id',true),'')
		AND NULLIF(current_setting('app.principal_id',true),'') IS NOT NULL
	);
`;

type EvidenceRow = {
	evidence_id: string;
	organization_id: string;
	version: typeof ENVELOPE_VERSION;
	purpose: DataPurpose;
	classification: EvidenceClassification;
	content_type: string;
	size_bytes: number | string;
	plaintext_hash: string;
	subject_ref: string | null;
	binding_ref_hash: string | null;
	retention_until: string | Date | null;
	created_at: string | Date;
	created_by: string;
	iv: string | null;
	auth_tag: string | null;
	ciphertext: string | null;
	wrapped_data_key: WrappedDataKey | null;
	status: "active" | "destroyed";
	destroyed_at: string | Date | null;
	destroyed_by: string | null;
};

function iso(value: string | Date): string {
	return value instanceof Date ? value.toISOString() : value;
}

function rowToRecord(row: EvidenceRow): EvidenceVaultRecord {
	return {
		version: row.version,
		evidenceId: row.evidence_id,
		organizationId: row.organization_id,
		purpose: row.purpose,
		classification: row.classification,
		contentType: row.content_type,
		sizeBytes: Number(row.size_bytes),
		plaintextHash: row.plaintext_hash,
		subjectRef: row.subject_ref ?? undefined,
		bindingRefHash: row.binding_ref_hash ?? undefined,
		retentionUntil: row.retention_until ? iso(row.retention_until) : undefined,
		createdAt: iso(row.created_at),
		createdBy: row.created_by,
		iv: row.iv ?? "",
		authTag: row.auth_tag ?? "",
		ciphertext: row.ciphertext ?? "",
		wrappedDataKey: row.wrapped_data_key ?? {
			provider: "destroyed",
			keyId: "destroyed",
			algorithm: "destroyed",
			wrappedKey: "",
		},
		status: row.status,
		destroyedAt: row.destroyed_at ? iso(row.destroyed_at) : undefined,
		destroyedBy: row.destroyed_by ?? undefined,
	};
}

export class PostgresEvidenceVaultStore implements EvidenceVaultStore {
	constructor(private readonly pool: Pool) {}

	async initialize(): Promise<void> {
		await this.pool.query(EVIDENCE_VAULT_POSTGRES_DDL);
	}

	async put(
		context: EvidenceVaultContext,
		record: EvidenceVaultRecord,
	): Promise<void> {
		await withOrganizationPgTransaction(this.pool, context, async (client) => {
			await client.query(
				`INSERT INTO privacy_evidence_objects
				 (evidence_id,organization_id,version,purpose,classification,content_type,size_bytes,plaintext_hash,
				  subject_ref,binding_ref_hash,retention_until,created_at,created_by,iv,auth_tag,ciphertext,
				  wrapped_data_key,status)
				 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,'active')`,
				[
					record.evidenceId,
					record.organizationId,
					record.version,
					record.purpose,
					record.classification,
					record.contentType,
					record.sizeBytes,
					record.plaintextHash,
					record.subjectRef ?? null,
					record.bindingRefHash ?? null,
					record.retentionUntil ?? null,
					record.createdAt,
					record.createdBy,
					record.iv,
					record.authTag,
					record.ciphertext,
					JSON.stringify(record.wrappedDataKey),
				],
			);
		});
	}

	async get(
		context: EvidenceVaultContext,
		evidenceId: string,
	): Promise<EvidenceVaultRecord | null> {
		return withOrganizationPgTransaction(this.pool, context, async (client) => {
			const { rows } = await client.query<EvidenceRow>(
				`SELECT * FROM privacy_evidence_objects
				 WHERE evidence_id=$1 AND organization_id=$2`,
				[evidenceId, context.organizationId],
			);
			return rows[0] ? rowToRecord(rows[0]) : null;
		});
	}

	async replaceWrappedDataKey(
		context: EvidenceVaultContext,
		evidenceId: string,
		wrappedDataKey: WrappedDataKey,
	): Promise<void> {
		await withOrganizationPgTransaction(this.pool, context, async (client) => {
			const { rows } = await client.query<{ evidence_id: string }>(
				`UPDATE privacy_evidence_objects SET wrapped_data_key=$1
				 WHERE evidence_id=$2 AND organization_id=$3 AND status='active'
				 RETURNING evidence_id`,
				[JSON.stringify(wrappedDataKey), evidenceId, context.organizationId],
			);
			if (rows.length === 0) throw new Error("Evidence object was not found");
		});
	}

	async destroy(
		context: EvidenceVaultContext,
		evidenceId: string,
		destroyedAt: string,
	): Promise<boolean> {
		return withOrganizationPgTransaction(this.pool, context, async (client) => {
			const { rows } = await client.query<{ evidence_id: string }>(
				`UPDATE privacy_evidence_objects
				 SET status='destroyed',iv=NULL,auth_tag=NULL,ciphertext=NULL,wrapped_data_key=NULL,
				     destroyed_at=$1,destroyed_by=$2
				 WHERE evidence_id=$3 AND organization_id=$4 AND status='active'
				 RETURNING evidence_id`,
				[destroyedAt, context.principalId, evidenceId, context.organizationId],
			);
			return rows.length > 0;
		});
	}
}

export class InMemoryEvidenceVaultStore implements EvidenceVaultStore {
	private readonly records = new Map<string, EvidenceVaultRecord>();

	private key(organizationId: string, evidenceId: string): string {
		return `${organizationId}\u0000${evidenceId}`;
	}

	async put(context: EvidenceVaultContext, record: EvidenceVaultRecord) {
		const key = this.key(context.organizationId, record.evidenceId);
		if (
			record.organizationId !== context.organizationId ||
			this.records.has(key)
		)
			throw new Error("Evidence object already exists or has invalid scope");
		this.records.set(key, structuredClone(record));
	}

	async get(context: EvidenceVaultContext, evidenceId: string) {
		const record = this.records.get(
			this.key(context.organizationId, evidenceId),
		);
		return record ? structuredClone(record) : null;
	}

	async replaceWrappedDataKey(
		context: EvidenceVaultContext,
		evidenceId: string,
		wrappedDataKey: WrappedDataKey,
	) {
		const key = this.key(context.organizationId, evidenceId);
		const record = this.records.get(key);
		if (!record || record.status !== "active")
			throw new Error("Evidence object was not found");
		record.wrappedDataKey = structuredClone(wrappedDataKey);
	}

	async destroy(
		context: EvidenceVaultContext,
		evidenceId: string,
		destroyedAt: string,
	) {
		const key = this.key(context.organizationId, evidenceId);
		const record = this.records.get(key);
		if (!record || record.status !== "active") return false;
		record.status = "destroyed";
		record.iv = "";
		record.authTag = "";
		record.ciphertext = "";
		record.wrappedDataKey = {
			provider: "destroyed",
			keyId: "destroyed",
			algorithm: "destroyed",
			wrappedKey: "",
		};
		record.destroyedAt = destroyedAt;
		record.destroyedBy = context.principalId;
		return true;
	}
}
