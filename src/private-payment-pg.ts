import { randomUUID } from "node:crypto";
import type { Pool } from "./pg-storage.js";
import {
	withOrganizationPgTransaction,
	withPrivatePaymentOutboxWorkerPgTransaction,
} from "./pg-storage.js";
import type { IndependentAuditEvidence } from "./private-payment-audits.js";
import { privatePaymentDomainHash } from "./private-payment-crypto.js";

export const PRIVATE_PAYMENT_POSTGRES_DDL = `
CREATE TABLE IF NOT EXISTS private_payment_aggregates (
  organization_id TEXT NOT NULL,
  instruction_id TEXT NOT NULL,
  version BIGINT NOT NULL DEFAULT 0,
  state TEXT NOT NULL,
  snapshot JSONB NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (organization_id,instruction_id)
);

CREATE TABLE IF NOT EXISTS private_payment_events (
  event_id UUID PRIMARY KEY,
  organization_id TEXT NOT NULL,
  instruction_id TEXT NOT NULL,
  aggregate_version BIGINT NOT NULL,
  event_type TEXT NOT NULL,
  payload JSONB NOT NULL,
  principal_id TEXT NOT NULL,
  previous_event_hash TEXT,
  event_hash TEXT NOT NULL UNIQUE,
  occurred_at TIMESTAMPTZ NOT NULL,
  UNIQUE (organization_id,instruction_id,aggregate_version)
);

CREATE TABLE IF NOT EXISTS private_payment_outbox (
  outbox_id UUID PRIMARY KEY,
  organization_id TEXT NOT NULL,
  instruction_id TEXT NOT NULL,
  topic TEXT NOT NULL,
  payload JSONB NOT NULL,
  idempotency_key TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  published_at TIMESTAMPTZ,
  attempts INTEGER NOT NULL DEFAULT 0,
  locked_at TIMESTAMPTZ,
  locked_by TEXT,
  available_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_error TEXT,
  UNIQUE (organization_id,idempotency_key)
);

CREATE TABLE IF NOT EXISTS private_payment_journals (
  journal_id TEXT PRIMARY KEY,
  organization_id TEXT NOT NULL,
  instruction_id TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('SETTLEMENT','REVERSAL')),
  currency TEXT NOT NULL,
  iso_event_hash TEXT NOT NULL,
  chain_receipt_hash TEXT NOT NULL,
  posted_by TEXT NOT NULL,
  posted_at TIMESTAMPTZ NOT NULL,
  reverses_journal_id TEXT REFERENCES private_payment_journals(journal_id),
  status TEXT NOT NULL DEFAULT 'DRAFT' CHECK (status IN ('DRAFT','POSTED'))
);

CREATE TABLE IF NOT EXISTS private_payment_journal_lines (
  journal_id TEXT NOT NULL REFERENCES private_payment_journals(journal_id) ON DELETE RESTRICT,
  organization_id TEXT NOT NULL,
  line_number INTEGER NOT NULL,
  account TEXT NOT NULL,
  debit_minor NUMERIC(39,0) NOT NULL DEFAULT 0 CHECK (debit_minor >= 0),
  credit_minor NUMERIC(39,0) NOT NULL DEFAULT 0 CHECK (credit_minor >= 0),
  PRIMARY KEY (journal_id,line_number),
  CHECK ((debit_minor = 0) <> (credit_minor = 0))
);

CREATE TABLE IF NOT EXISTS private_payment_audit_evidence (
  evidence_id UUID PRIMARY KEY,
  organization_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  auditor_organization_id TEXT NOT NULL,
  auditor_principal_id TEXT NOT NULL,
	 auditor_key_id TEXT NOT NULL,
	 auditor_public_key_hash TEXT NOT NULL,
  artifact_hash TEXT NOT NULL,
  report_signature_hash TEXT NOT NULL,
  signature_verified BOOLEAN NOT NULL CONSTRAINT private_payment_audit_signature_verified CHECK (signature_verified = TRUE),
  status TEXT NOT NULL CHECK (status IN ('ACCEPTED','REJECTED','REVOKED')),
  unresolved_critical_findings INTEGER NOT NULL DEFAULT 0 CHECK (unresolved_critical_findings >= 0),
  unresolved_high_findings INTEGER NOT NULL DEFAULT 0 CHECK (unresolved_high_findings >= 0),
  issued_at TIMESTAMPTZ NOT NULL,
  expires_at TIMESTAMPTZ,
  accepted_by TEXT NOT NULL,
  accepted_at TIMESTAMPTZ NOT NULL,
  CHECK (auditor_organization_id <> organization_id),
  CHECK (accepted_by <> auditor_principal_id),
	 CONSTRAINT private_payment_audit_report_unique
	   UNIQUE (organization_id,kind,artifact_hash,report_signature_hash)
);

CREATE OR REPLACE FUNCTION private_payment_assert_balanced_journal() RETURNS trigger AS $$
DECLARE debit_total NUMERIC(39,0); credit_total NUMERIC(39,0);
BEGIN
  IF NEW.status = 'POSTED' AND OLD.status <> 'POSTED' THEN
    SELECT COALESCE(SUM(debit_minor),0),COALESCE(SUM(credit_minor),0)
      INTO debit_total,credit_total FROM private_payment_journal_lines WHERE journal_id=NEW.journal_id;
    IF debit_total = 0 OR debit_total <> credit_total THEN
      RAISE EXCEPTION 'private payment journal % is not balanced',NEW.journal_id;
    END IF;
  END IF;
  RETURN NEW;
END; $$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS private_payment_journal_balance_trigger ON private_payment_journals;
CREATE TRIGGER private_payment_journal_balance_trigger
  BEFORE UPDATE OF status ON private_payment_journals
  FOR EACH ROW EXECUTE FUNCTION private_payment_assert_balanced_journal();

ALTER TABLE private_payment_audit_evidence
  ADD COLUMN IF NOT EXISTS signature_verified BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE private_payment_audit_evidence
	ADD COLUMN IF NOT EXISTS auditor_key_id TEXT;
ALTER TABLE private_payment_audit_evidence
	ADD COLUMN IF NOT EXISTS auditor_public_key_hash TEXT;
DO $$ BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint
		WHERE conname = 'private_payment_audit_signature_verified'
		  AND conrelid = 'private_payment_audit_evidence'::regclass
  ) THEN
    ALTER TABLE private_payment_audit_evidence
      ADD CONSTRAINT private_payment_audit_signature_verified
      CHECK (signature_verified = TRUE) NOT VALID;
  END IF;
END $$;
DO $$ BEGIN
	IF NOT EXISTS (
		SELECT 1 FROM pg_constraint
		WHERE conname = 'private_payment_audit_signer_binding'
		  AND conrelid = 'private_payment_audit_evidence'::regclass
	) THEN
		ALTER TABLE private_payment_audit_evidence
			ADD CONSTRAINT private_payment_audit_signer_binding
			CHECK (
				auditor_key_id IS NOT NULL AND length(auditor_key_id) > 0
				AND auditor_public_key_hash ~ '^sha256:[a-f0-9]{64}$'
			) NOT VALID;
	END IF;
END $$;
DO $$ DECLARE old_constraint TEXT; BEGIN
	SELECT constraint_name INTO old_constraint
	FROM information_schema.constraint_column_usage
	WHERE table_schema = current_schema()
	  AND table_name = 'private_payment_audit_evidence'
	  AND column_name = 'artifact_hash'
	  AND constraint_name <> 'private_payment_audit_report_unique'
	  AND constraint_name IN (
		SELECT conname FROM pg_constraint
		WHERE conrelid = 'private_payment_audit_evidence'::regclass
		  AND contype = 'u'
		  AND pg_get_constraintdef(oid) = 'UNIQUE (organization_id, kind, artifact_hash)'
	  )
	LIMIT 1;
	IF old_constraint IS NOT NULL THEN
		EXECUTE format(
			'ALTER TABLE private_payment_audit_evidence DROP CONSTRAINT %I',
			old_constraint
		);
	END IF;
	IF NOT EXISTS (
		SELECT 1 FROM pg_constraint
		WHERE conname = 'private_payment_audit_report_unique'
		  AND conrelid = 'private_payment_audit_evidence'::regclass
	) THEN
		ALTER TABLE private_payment_audit_evidence
			ADD CONSTRAINT private_payment_audit_report_unique
			UNIQUE (organization_id,kind,artifact_hash,report_signature_hash);
	END IF;
END $$;

DO $$ DECLARE table_name TEXT; BEGIN
  FOREACH table_name IN ARRAY ARRAY[
    'private_payment_aggregates','private_payment_events','private_payment_outbox',
    'private_payment_journals','private_payment_journal_lines','private_payment_audit_evidence'
  ] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY',table_name);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY',table_name);
    EXECUTE format('DROP POLICY IF EXISTS private_payment_org_isolation ON %I',table_name);
    EXECUTE format(
      'CREATE POLICY private_payment_org_isolation ON %I USING (organization_id = current_setting(''app.organization_id'',true)) WITH CHECK (organization_id = current_setting(''app.organization_id'',true))',
      table_name
    );
  END LOOP;
END $$;

DROP POLICY IF EXISTS private_payment_org_isolation ON private_payment_outbox;
CREATE POLICY private_payment_org_isolation ON private_payment_outbox
  USING (
    organization_id = current_setting('app.organization_id',true)
    OR (
      current_setting('app.system_worker',true) = 'private_payment_outbox'
      AND length(current_setting('app.worker_reason',true)) > 0
    )
  )
  WITH CHECK (
    organization_id = current_setting('app.organization_id',true)
    OR (
      current_setting('app.system_worker',true) = 'private_payment_outbox'
      AND length(current_setting('app.worker_reason',true)) > 0
    )
  );
`;

export type PrivatePaymentOutboxMessage = {
	outboxId: string;
	organizationId: string;
	instructionId: string;
	topic: string;
	payload: unknown;
	attempts: number;
};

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

function assertNormalizedHash(value: string, field: string): void {
	if (!/^sha256:[a-f0-9]{64}$/.test(value))
		throw new Error(`${field} must be a normalized SHA-256 hash`);
}

export class PrivatePaymentPgRepository {
	constructor(private readonly pool: Pool) {}

	async initialize(): Promise<void> {
		await this.pool.query(PRIVATE_PAYMENT_POSTGRES_DDL);
	}

	async listAuditEvidence(input: {
		organizationId: string;
		principalId: string;
	}): Promise<IndependentAuditEvidence[]> {
		return withOrganizationPgTransaction(this.pool, input, async (client) => {
			const result = await client.query<{
				kind: IndependentAuditEvidence["kind"];
				organization_id: string;
				auditor_organization_id: string;
				auditor_principal_id: string;
				auditor_key_id: string | null;
				auditor_public_key_hash:
					| IndependentAuditEvidence["auditorPublicKeyHash"]
					| null;
				artifact_hash: IndependentAuditEvidence["artifactHash"];
				report_signature_hash: IndependentAuditEvidence["reportSignatureHash"];
				signature_verified: boolean;
				status: IndependentAuditEvidence["status"];
				unresolved_critical_findings: number;
				unresolved_high_findings: number;
				issued_at: string;
				expires_at: string | null;
			}>(
				`SELECT kind,organization_id,auditor_organization_id,auditor_principal_id,auditor_key_id,auditor_public_key_hash,
					 artifact_hash,report_signature_hash,signature_verified,status,unresolved_critical_findings,
					 unresolved_high_findings,issued_at,expires_at
					 FROM private_payment_audit_evidence
					 WHERE organization_id=$1 ORDER BY issued_at DESC`,
				[input.organizationId],
			);
			return result.rows.map((row) => ({
				kind: row.kind,
				organizationId: row.organization_id,
				auditorOrganizationId: row.auditor_organization_id,
				auditorPrincipalId: row.auditor_principal_id,
				...(row.auditor_key_id ? { auditorKeyId: row.auditor_key_id } : {}),
				...(row.auditor_public_key_hash
					? { auditorPublicKeyHash: row.auditor_public_key_hash }
					: {}),
				artifactHash: row.artifact_hash,
				reportSignatureHash: row.report_signature_hash,
				signatureVerified: row.signature_verified,
				status: row.status,
				unresolvedCriticalFindings: row.unresolved_critical_findings,
				unresolvedHighFindings: row.unresolved_high_findings,
				issuedAt: new Date(row.issued_at).toISOString(),
				...(row.expires_at
					? { expiresAt: new Date(row.expires_at).toISOString() }
					: {}),
			}));
		});
	}

	async executeCommand(input: {
		organizationId: string;
		principalId: string;
		instructionId: string;
		expectedVersion: number;
		eventType: string;
		eventPayload: unknown;
		nextState: string;
		nextSnapshot: unknown;
		outboxTopic: string;
		idempotencyKey: string;
		occurredAt: string;
	}): Promise<{
		eventId: string;
		outboxId: string;
		version: number;
		eventHash: string;
	}> {
		if (
			!input.organizationId.trim() ||
			!input.principalId.trim() ||
			!input.instructionId.trim() ||
			!input.eventType.trim() ||
			!input.nextState.trim() ||
			!input.outboxTopic.trim() ||
			!input.idempotencyKey.trim()
		)
			throw new Error(
				"Private-payment command identity and routing are required",
			);
		if (!Number.isFinite(Date.parse(input.occurredAt)))
			throw new Error("Private-payment command time must be an ISO timestamp");
		return withOrganizationPgTransaction(
			this.pool,
			{ organizationId: input.organizationId, principalId: input.principalId },
			async (client) => {
				const aggregate = await client.query<{
					version: string;
					snapshot: unknown;
				}>(
					`SELECT version,snapshot FROM private_payment_aggregates
					 WHERE organization_id=$1 AND instruction_id=$2 FOR UPDATE`,
					[input.organizationId, input.instructionId],
				);
				const currentVersion = Number(aggregate.rows[0]?.version ?? 0);
				if (currentVersion !== input.expectedVersion)
					throw new Error("Private payment aggregate version conflict");
				const previous = await client.query<{ event_hash: string }>(
					`SELECT event_hash FROM private_payment_events
					 WHERE organization_id=$1 AND instruction_id=$2 ORDER BY aggregate_version DESC LIMIT 1`,
					[input.organizationId, input.instructionId],
				);
				const version = currentVersion + 1;
				const previousEventHash = previous.rows[0]?.event_hash ?? null;
				const eventHash = privatePaymentDomainHash(
					"pg-event",
					input.organizationId,
					input.instructionId,
					String(version),
					input.eventType,
					stable(input.eventPayload),
					previousEventHash ?? "genesis",
				);
				const eventId = randomUUID();
				const outboxId = randomUUID();
				await client.query(
					`INSERT INTO private_payment_events
					 (event_id,organization_id,instruction_id,aggregate_version,event_type,payload,principal_id,previous_event_hash,event_hash,occurred_at)
					 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
					[
						eventId,
						input.organizationId,
						input.instructionId,
						version,
						input.eventType,
						input.eventPayload,
						input.principalId,
						previousEventHash,
						eventHash,
						input.occurredAt,
					],
				);
				await client.query(
					`INSERT INTO private_payment_aggregates (organization_id,instruction_id,version,state,snapshot,updated_at)
					 VALUES ($1,$2,$3,$4,$5,$6)
					 ON CONFLICT (organization_id,instruction_id) DO UPDATE
					 SET version=EXCLUDED.version,state=EXCLUDED.state,snapshot=EXCLUDED.snapshot,updated_at=EXCLUDED.updated_at`,
					[
						input.organizationId,
						input.instructionId,
						version,
						input.nextState,
						input.nextSnapshot,
						input.occurredAt,
					],
				);
				await client.query(
					`INSERT INTO private_payment_outbox
					 (outbox_id,organization_id,instruction_id,topic,payload,idempotency_key)
					 VALUES ($1,$2,$3,$4,$5,$6)`,
					[
						outboxId,
						input.organizationId,
						input.instructionId,
						input.outboxTopic,
						{ eventId, eventHash, eventType: input.eventType, version },
						input.idempotencyKey,
					],
				);
				return { eventId, outboxId, version, eventHash };
			},
		);
	}

	async postJournal(input: {
		organizationId: string;
		principalId: string;
		evidenceOperatorPrincipalIds: readonly string[];
		instructionId: string;
		expectedVersion: number;
		journalId: string;
		kind: "SETTLEMENT" | "REVERSAL";
		currency: string;
		isoEventHash: string;
		chainReceiptHash: string;
		postedAt: string;
		reversesJournalId?: string;
		lines: Array<{
			account: string;
			debitMinor: string;
			creditMinor: string;
		}>;
		nextState: string;
		nextSnapshot: unknown;
		idempotencyKey: string;
	}): Promise<{
		journalId: string;
		eventId: string;
		outboxId: string;
		version: number;
	}> {
		if (input.evidenceOperatorPrincipalIds.includes(input.principalId))
			throw new Error(
				"Evidence operation and treasury journal posting require different principals",
			);
		if (!/^[A-Z]{3}$/.test(input.currency))
			throw new Error("Journal currency must be ISO 4217");
		assertNormalizedHash(input.isoEventHash, "isoEventHash");
		assertNormalizedHash(input.chainReceiptHash, "chainReceiptHash");
		if (!Number.isFinite(Date.parse(input.postedAt)))
			throw new Error("Journal posting time must be an ISO timestamp");
		if (input.kind === "REVERSAL" && !input.reversesJournalId)
			throw new Error("Reversal journal must reference the original journal");
		let debitTotal = 0n;
		let creditTotal = 0n;
		for (const line of input.lines) {
			if (!line.account.trim()) throw new Error("Journal account is required");
			const debit = BigInt(line.debitMinor);
			const credit = BigInt(line.creditMinor);
			if (debit < 0n || credit < 0n || (debit === 0n) === (credit === 0n))
				throw new Error(
					"Each journal line must contain exactly one positive side",
				);
			debitTotal += debit;
			creditTotal += credit;
		}
		if (debitTotal === 0n || debitTotal !== creditTotal)
			throw new Error("Private payment journal is not balanced");

		return withOrganizationPgTransaction(
			this.pool,
			{ organizationId: input.organizationId, principalId: input.principalId },
			async (client) => {
				const aggregate = await client.query<{ version: string }>(
					`SELECT version FROM private_payment_aggregates
					 WHERE organization_id=$1 AND instruction_id=$2 FOR UPDATE`,
					[input.organizationId, input.instructionId],
				);
				const currentVersion = Number(aggregate.rows[0]?.version ?? 0);
				if (currentVersion !== input.expectedVersion)
					throw new Error("Private payment aggregate version conflict");
				const version = currentVersion + 1;
				const previous = await client.query<{ event_hash: string }>(
					`SELECT event_hash FROM private_payment_events
					 WHERE organization_id=$1 AND instruction_id=$2 ORDER BY aggregate_version DESC LIMIT 1`,
					[input.organizationId, input.instructionId],
				);
				const previousEventHash = previous.rows[0]?.event_hash ?? null;
				const eventHash = privatePaymentDomainHash(
					"pg-journal-event",
					input.organizationId,
					input.instructionId,
					input.journalId,
					String(version),
					previousEventHash ?? "genesis",
				);
				const eventId = randomUUID();
				const outboxId = randomUUID();
				await client.query(
					`INSERT INTO private_payment_journals
					 (journal_id,organization_id,instruction_id,kind,currency,iso_event_hash,chain_receipt_hash,posted_by,posted_at,reverses_journal_id)
					 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
					[
						input.journalId,
						input.organizationId,
						input.instructionId,
						input.kind,
						input.currency,
						input.isoEventHash,
						input.chainReceiptHash,
						input.principalId,
						input.postedAt,
						input.reversesJournalId ?? null,
					],
				);
				for (const [index, line] of input.lines.entries()) {
					await client.query(
						`INSERT INTO private_payment_journal_lines
						 (journal_id,organization_id,line_number,account,debit_minor,credit_minor)
						 VALUES ($1,$2,$3,$4,$5,$6)`,
						[
							input.journalId,
							input.organizationId,
							index + 1,
							line.account,
							line.debitMinor,
							line.creditMinor,
						],
					);
				}
				await client.query(
					"UPDATE private_payment_journals SET status='POSTED' WHERE journal_id=$1",
					[input.journalId],
				);
				await client.query(
					`INSERT INTO private_payment_events
					 (event_id,organization_id,instruction_id,aggregate_version,event_type,payload,principal_id,previous_event_hash,event_hash,occurred_at)
					 VALUES ($1,$2,$3,$4,'TREASURY_JOURNAL_POSTED',$5,$6,$7,$8,$9)`,
					[
						eventId,
						input.organizationId,
						input.instructionId,
						version,
						{ journalId: input.journalId, kind: input.kind },
						input.principalId,
						previousEventHash,
						eventHash,
						input.postedAt,
					],
				);
				await client.query(
					`UPDATE private_payment_aggregates SET version=$3,state=$4,snapshot=$5,updated_at=$6
					 WHERE organization_id=$1 AND instruction_id=$2`,
					[
						input.organizationId,
						input.instructionId,
						version,
						input.nextState,
						input.nextSnapshot,
						input.postedAt,
					],
				);
				await client.query(
					`INSERT INTO private_payment_outbox
					 (outbox_id,organization_id,instruction_id,topic,payload,idempotency_key)
					 VALUES ($1,$2,$3,'private_payment.journal_posted',$4,$5)`,
					[
						outboxId,
						input.organizationId,
						input.instructionId,
						{ eventId, eventHash, journalId: input.journalId, version },
						input.idempotencyKey,
					],
				);
				return { journalId: input.journalId, eventId, outboxId, version };
			},
		);
	}

	async recordAuditEvidence(input: {
		organizationId: string;
		principalId: string;
		expectedVersion: number;
		evidence: IndependentAuditEvidence;
		acceptedAt: string;
		idempotencyKey: string;
		nextSnapshot: unknown;
	}): Promise<{
		evidenceId: string;
		eventId: string;
		outboxId: string;
		version: number;
	}> {
		const evidence = input.evidence;
		const auditorKeyId = evidence.auditorKeyId;
		const auditorPublicKeyHash = evidence.auditorPublicKeyHash;
		if (
			!input.principalId.trim() ||
			!input.idempotencyKey.trim() ||
			!evidence.auditorPrincipalId.trim() ||
			!evidence.auditorOrganizationId.trim() ||
			!auditorKeyId?.trim() ||
			!auditorPublicKeyHash
		)
			throw new Error("Audit evidence identities and idempotency are required");
		if (evidence.organizationId !== input.organizationId)
			throw new Error(
				"Audit evidence organization scope does not match the command",
			);
		if (evidence.auditorOrganizationId === input.organizationId)
			throw new Error("Private-payment audit evidence must be independent");
		if (evidence.auditorPrincipalId === input.principalId)
			throw new Error(
				"Auditor and audit-evidence acceptor must be different principals",
			);
		assertNormalizedHash(evidence.artifactHash, "artifactHash");
		assertNormalizedHash(evidence.reportSignatureHash, "reportSignatureHash");
		assertNormalizedHash(auditorPublicKeyHash, "auditorPublicKeyHash");
		if (evidence.signatureVerified !== true)
			throw new Error(
				"Audit report signature must be verified before persistence",
			);
		const issuedAt = Date.parse(evidence.issuedAt);
		const acceptedAt = Date.parse(input.acceptedAt);
		const expiresAt = evidence.expiresAt
			? Date.parse(evidence.expiresAt)
			: undefined;
		if (
			!Number.isFinite(issuedAt) ||
			!Number.isFinite(acceptedAt) ||
			issuedAt > acceptedAt ||
			(expiresAt !== undefined &&
				(!Number.isFinite(expiresAt) || expiresAt <= acceptedAt))
		)
			throw new Error("Audit evidence timestamps must be valid ISO timestamps");
		if (
			!Number.isSafeInteger(evidence.unresolvedCriticalFindings) ||
			!Number.isSafeInteger(evidence.unresolvedHighFindings) ||
			evidence.unresolvedCriticalFindings < 0 ||
			evidence.unresolvedHighFindings < 0
		)
			throw new Error("Audit finding counts cannot be negative");
		if (!["ACCEPTED", "REJECTED", "REVOKED"].includes(evidence.status))
			throw new Error("Audit evidence status is invalid");
		const instructionId = `launch:${input.organizationId}`;
		return withOrganizationPgTransaction(
			this.pool,
			{ organizationId: input.organizationId, principalId: input.principalId },
			async (client) => {
				const aggregate = await client.query<{ version: string }>(
					`SELECT version FROM private_payment_aggregates
					 WHERE organization_id=$1 AND instruction_id=$2 FOR UPDATE`,
					[input.organizationId, instructionId],
				);
				const currentVersion = Number(aggregate.rows[0]?.version ?? 0);
				if (currentVersion !== input.expectedVersion)
					throw new Error("Private payment audit aggregate version conflict");
				const version = currentVersion + 1;
				const previous = await client.query<{ event_hash: string }>(
					`SELECT event_hash FROM private_payment_events
					 WHERE organization_id=$1 AND instruction_id=$2 ORDER BY aggregate_version DESC LIMIT 1`,
					[input.organizationId, instructionId],
				);
				const previousEventHash = previous.rows[0]?.event_hash ?? null;
				const eventHash = privatePaymentDomainHash(
					"pg-audit-evidence-event",
					input.organizationId,
					evidence.kind,
					evidence.auditorOrganizationId,
					evidence.auditorPrincipalId,
					auditorKeyId,
					auditorPublicKeyHash,
					evidence.artifactHash,
					evidence.reportSignatureHash,
					evidence.status,
					String(evidence.unresolvedCriticalFindings),
					String(evidence.unresolvedHighFindings),
					evidence.issuedAt,
					evidence.expiresAt ?? "no-expiry",
					input.principalId,
					input.acceptedAt,
					String(version),
					previousEventHash ?? "genesis",
				);
				const evidenceId = randomUUID();
				const eventId = randomUUID();
				const outboxId = randomUUID();
				await client.query(
					`INSERT INTO private_payment_audit_evidence
					 (evidence_id,organization_id,kind,auditor_organization_id,auditor_principal_id,auditor_key_id,auditor_public_key_hash,artifact_hash,report_signature_hash,signature_verified,status,unresolved_critical_findings,unresolved_high_findings,issued_at,expires_at,accepted_by,accepted_at)
					 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,TRUE,$10,$11,$12,$13,$14,$15,$16)`,
					[
						evidenceId,
						input.organizationId,
						evidence.kind,
						evidence.auditorOrganizationId,
						evidence.auditorPrincipalId,
						auditorKeyId,
						auditorPublicKeyHash,
						evidence.artifactHash,
						evidence.reportSignatureHash,
						evidence.status,
						evidence.unresolvedCriticalFindings,
						evidence.unresolvedHighFindings,
						evidence.issuedAt,
						evidence.expiresAt ?? null,
						input.principalId,
						input.acceptedAt,
					],
				);
				await client.query(
					`INSERT INTO private_payment_events
					 (event_id,organization_id,instruction_id,aggregate_version,event_type,payload,principal_id,previous_event_hash,event_hash,occurred_at)
					 VALUES ($1,$2,$3,$4,'INDEPENDENT_AUDIT_RECORDED',$5,$6,$7,$8,$9)`,
					[
						eventId,
						input.organizationId,
						instructionId,
						version,
						{
							evidenceId,
							kind: evidence.kind,
							auditorOrganizationId: evidence.auditorOrganizationId,
							auditorPrincipalId: evidence.auditorPrincipalId,
							auditorKeyId,
							auditorPublicKeyHash,
							artifactHash: evidence.artifactHash,
							reportSignatureHash: evidence.reportSignatureHash,
							status: evidence.status,
						},
						input.principalId,
						previousEventHash,
						eventHash,
						input.acceptedAt,
					],
				);
				await client.query(
					`INSERT INTO private_payment_aggregates (organization_id,instruction_id,version,state,snapshot,updated_at)
					 VALUES ($1,$2,$3,'AUDIT_EVIDENCE_UPDATED',$4,$5)
					 ON CONFLICT (organization_id,instruction_id) DO UPDATE
					 SET version=EXCLUDED.version,state=EXCLUDED.state,snapshot=EXCLUDED.snapshot,updated_at=EXCLUDED.updated_at`,
					[
						input.organizationId,
						instructionId,
						version,
						input.nextSnapshot,
						input.acceptedAt,
					],
				);
				await client.query(
					`INSERT INTO private_payment_outbox
					 (outbox_id,organization_id,instruction_id,topic,payload,idempotency_key)
					 VALUES ($1,$2,$3,'private_payment.audit_evidence_recorded',$4,$5)`,
					[
						outboxId,
						input.organizationId,
						instructionId,
						{ evidenceId, eventId, eventHash, kind: evidence.kind, version },
						input.idempotencyKey,
					],
				);
				return { evidenceId, eventId, outboxId, version };
			},
		);
	}

	async claimOutbox(
		workerId: string,
		limit = 25,
	): Promise<PrivatePaymentOutboxMessage[]> {
		const boundedLimit = Math.max(1, Math.min(100, Math.trunc(limit)));
		return withPrivatePaymentOutboxWorkerPgTransaction(
			this.pool,
			{ workerId, reason: "claim ready private-payment outbox messages" },
			async (client) => {
				const result = await client.query<{
					outbox_id: string;
					organization_id: string;
					instruction_id: string;
					topic: string;
					payload: unknown;
					attempts: number;
				}>(
					`SELECT outbox_id,organization_id,instruction_id,topic,payload,attempts
					 FROM private_payment_outbox
					 WHERE published_at IS NULL AND locked_at IS NULL AND available_at <= now()
					 ORDER BY created_at FOR UPDATE SKIP LOCKED LIMIT $1`,
					[boundedLimit],
				);
				for (const row of result.rows)
					await client.query(
						`UPDATE private_payment_outbox SET locked_at=now(),locked_by=$1,attempts=attempts+1
						 WHERE outbox_id=$2`,
						[workerId, row.outbox_id],
					);
				return result.rows.map((row) => ({
					outboxId: row.outbox_id,
					organizationId: row.organization_id,
					instructionId: row.instruction_id,
					topic: row.topic,
					payload: row.payload,
					attempts: row.attempts + 1,
				}));
			},
		);
	}

	async markOutboxPublished(outboxId: string, workerId: string): Promise<void> {
		await withPrivatePaymentOutboxWorkerPgTransaction(
			this.pool,
			{ workerId, reason: "mark private-payment outbox message published" },
			async (client) => {
				await client.query(
					`UPDATE private_payment_outbox SET published_at=now(),locked_at=NULL,locked_by=NULL
					 WHERE outbox_id=$1 AND locked_by=$2`,
					[outboxId, workerId],
				);
			},
		);
	}
}
