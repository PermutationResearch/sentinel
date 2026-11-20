import { createHash, randomUUID, verify } from "node:crypto";
import {
	type Pool,
	type PoolClient,
	withCustodyOutboxWorkerPgTransaction,
	withOrganizationPgTransaction,
	withPrincipalPgTransaction,
} from "./pg-storage.js";
import {
	evaluatePrivacyAssurance,
	PRIVACY_LAUNCH_EVIDENCE_KINDS,
	privacyEvidenceProviderRoles,
} from "./privacy/assurance.js";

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

export const LAUNCH_EVIDENCE_KINDS = [
	"german_art_legal_opinion",
	"florida_vehicle_legal_opinion",
	"custodian_entitlement_acknowledgement",
	"application_security_audit",
	"smart_contract_audit",
	"operational_controls_audit",
	"penetration_test",
	"backup_restore_drill",
	"default_delivery_rehearsal",
	...PRIVACY_LAUNCH_EVIDENCE_KINDS,
] as const;
export type LaunchEvidenceKind = (typeof LAUNCH_EVIDENCE_KINDS)[number];

const LAUNCH_EVIDENCE_ROLE: Record<LaunchEvidenceKind, string[]> = {
	german_art_legal_opinion: ["legal_counsel"],
	florida_vehicle_legal_opinion: ["legal_counsel"],
	custodian_entitlement_acknowledgement: ["custodian"],
	application_security_audit: ["security_auditor"],
	smart_contract_audit: ["security_auditor"],
	operational_controls_audit: ["operational_auditor"],
	penetration_test: ["security_auditor"],
	backup_restore_drill: ["operational_auditor"],
	default_delivery_rehearsal: ["custodian", "operational_auditor"],
	privacy_threat_model_review: [
		...privacyEvidenceProviderRoles("privacy_threat_model_review"),
	],
	data_protection_impact_assessment: [
		...privacyEvidenceProviderRoles("data_protection_impact_assessment"),
	],
	privacy_legal_opinion: [
		...privacyEvidenceProviderRoles("privacy_legal_opinion"),
	],
	privacy_operational_controls_audit: [
		...privacyEvidenceProviderRoles("privacy_operational_controls_audit"),
	],
	retention_and_deletion_test: [
		...privacyEvidenceProviderRoles("retention_and_deletion_test"),
	],
	privacy_incident_response_tabletop: [
		...privacyEvidenceProviderRoles("privacy_incident_response_tabletop"),
	],
};

export function canonicalLaunchEvidencePayload(input: {
	organizationId: string;
	kind: LaunchEvidenceKind;
	jurisdiction: string;
	artifactHash: string;
	providerId: string;
	issuedAt: string;
	expiresAt?: string;
	unresolvedCriticalFindings: number;
	unresolvedHighFindings: number;
}): string {
	return JSON.stringify({
		organizationId: input.organizationId,
		kind: input.kind,
		jurisdiction: input.jurisdiction,
		artifactHash: input.artifactHash,
		providerId: input.providerId,
		issuedAt: input.issuedAt,
		expiresAt: input.expiresAt ?? null,
		unresolvedCriticalFindings: input.unresolvedCriticalFindings,
		unresolvedHighFindings: input.unresolvedHighFindings,
	});
}

export const CUSTODY_POSTGRES_DDL = `
CREATE TABLE IF NOT EXISTS custody_aggregates (
	organization_id TEXT NOT NULL,
  aggregate_type TEXT NOT NULL,
  aggregate_id TEXT NOT NULL,
  version BIGINT NOT NULL DEFAULT 0,
  state TEXT NOT NULL,
  snapshot JSONB NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (aggregate_type, aggregate_id)
);

CREATE TABLE IF NOT EXISTS custody_events (
  event_id UUID PRIMARY KEY,
	organization_id TEXT NOT NULL,
  aggregate_type TEXT NOT NULL,
  aggregate_id TEXT NOT NULL,
  aggregate_version BIGINT NOT NULL,
  event_type TEXT NOT NULL,
  payload JSONB NOT NULL,
  actor_ref TEXT NOT NULL,
	previous_event_hash TEXT,
	event_hash TEXT NOT NULL,
	event_hash_version SMALLINT NOT NULL DEFAULT 2 CHECK (event_hash_version IN (1,2)),
  occurred_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (aggregate_type, aggregate_id, aggregate_version)
);

CREATE TABLE IF NOT EXISTS custody_outbox (
  outbox_id UUID PRIMARY KEY,
	organization_id TEXT NOT NULL,
  topic TEXT NOT NULL,
  aggregate_id TEXT NOT NULL,
  payload JSONB NOT NULL,
  idempotency_key TEXT NOT NULL UNIQUE,
  attempts INTEGER NOT NULL DEFAULT 0 CHECK (attempts >= 0),
  available_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  locked_at TIMESTAMPTZ,
  locked_by TEXT,
  published_at TIMESTAMPTZ,
  last_error TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS custody_outbox_ready_idx
  ON custody_outbox (available_at, created_at)
  WHERE published_at IS NULL;

CREATE TABLE IF NOT EXISTS custody_audit_actions (
	action_id UUID PRIMARY KEY,
	organization_id TEXT NOT NULL,
	aggregate_type TEXT NOT NULL,
	aggregate_id TEXT NOT NULL,
	action_type TEXT NOT NULL,
	principal_id TEXT NOT NULL,
	payload JSONB NOT NULL,
	previous_action_hash TEXT,
	action_hash TEXT NOT NULL UNIQUE,
	created_at TIMESTAMPTZ NOT NULL,
	UNIQUE (aggregate_type,aggregate_id,action_hash)
);
CREATE INDEX IF NOT EXISTS custody_audit_actions_aggregate_idx
	ON custody_audit_actions (aggregate_type,aggregate_id,created_at);

CREATE TABLE IF NOT EXISTS custody_providers (
  provider_id TEXT PRIMARY KEY,
	organization_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  legal_name TEXT NOT NULL,
  jurisdictions TEXT[] NOT NULL,
  roles TEXT[] NOT NULL,
  public_key_pem TEXT NOT NULL,
  configuration_ref TEXT NOT NULL,
  kyb_case_id TEXT NOT NULL,
	compliance_subject_ref_hash TEXT NOT NULL,
	legal_entity_ref_hash TEXT NOT NULL,
  approved_by TEXT NOT NULL,
	approved_by_second TEXT,
  status TEXT NOT NULL CHECK (status IN ('pending','active','suspended','revoked')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
	CHECK (approved_by_second IS NULL OR approved_by <> approved_by_second)
);

CREATE TABLE IF NOT EXISTS custody_compliance_cases (
  case_id UUID PRIMARY KEY,
	organization_id TEXT NOT NULL,
  subject_type TEXT NOT NULL,
  subject_ref_hash TEXT NOT NULL,
  jurisdiction TEXT NOT NULL,
  case_type TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('pending','review','cleared','rejected','expired')),
  provider_ref TEXT,
  result_hash TEXT,
  reviewer_one TEXT,
  reviewer_two TEXT,
  expires_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CHECK (reviewer_one IS NULL OR reviewer_two IS NULL OR reviewer_one <> reviewer_two)
);
CREATE INDEX IF NOT EXISTS custody_compliance_subject_idx
  ON custody_compliance_cases (subject_type, subject_ref_hash, status);

CREATE TABLE IF NOT EXISTS custody_loans (
  loan_id TEXT PRIMARY KEY,
	organization_id TEXT NOT NULL,
  asset_id TEXT NOT NULL UNIQUE,
	borrower_ref TEXT NOT NULL,
	lender_ref TEXT NOT NULL,
  currency TEXT NOT NULL,
  principal_cents BIGINT NOT NULL CHECK (principal_cents > 0),
	apr_bps INTEGER NOT NULL CHECK (apr_bps >= 0),
	duration_days INTEGER NOT NULL CHECK (duration_days > 0),
	funded_at TIMESTAMPTZ NOT NULL,
	matures_at TIMESTAMPTZ NOT NULL,
	origination_fee_cents BIGINT NOT NULL DEFAULT 0,
	accrued_interest_cents BIGINT NOT NULL DEFAULT 0,
	accrued_fee_cents BIGINT NOT NULL DEFAULT 0,
	paid_interest_cents BIGINT NOT NULL DEFAULT 0,
	paid_fee_cents BIGINT NOT NULL DEFAULT 0,
	expense_cents BIGINT NOT NULL DEFAULT 0,
	written_off_cents BIGINT NOT NULL DEFAULT 0,
	recovery_income_cents BIGINT NOT NULL DEFAULT 0,
	realized_loss_cents BIGINT NOT NULL DEFAULT 0,
	compliance_case_ids UUID[] NOT NULL DEFAULT '{}',
	funding_evidence_hash TEXT NOT NULL,
  remaining_principal_cents BIGINT NOT NULL CHECK (remaining_principal_cents >= 0),
  defaulted_principal_cents BIGINT NOT NULL DEFAULT 0 CHECK (defaulted_principal_cents >= 0),
  recovered_cents BIGINT NOT NULL DEFAULT 0 CHECK (recovered_cents >= 0),
	status TEXT NOT NULL CHECK (status IN ('approved','funded','repaid','defaulted','recovered','written_off','closed')),
  version BIGINT NOT NULL DEFAULT 0,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS custody_journals (
  journal_id UUID PRIMARY KEY,
	organization_id TEXT NOT NULL,
  loan_id TEXT NOT NULL REFERENCES custody_loans(loan_id),
  command TEXT NOT NULL,
	actor_ref TEXT NOT NULL,
  currency TEXT NOT NULL,
  idempotency_key TEXT NOT NULL,
	command_payload_hash TEXT NOT NULL,
  external_settlement_ref TEXT,
  status TEXT NOT NULL DEFAULT 'draft' CHECK (status IN ('draft','posted')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (loan_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS custody_journal_lines (
	organization_id TEXT NOT NULL,
  journal_id UUID NOT NULL REFERENCES custody_journals(journal_id) ON DELETE RESTRICT,
  line_number INTEGER NOT NULL,
  account TEXT NOT NULL,
  debit_cents BIGINT NOT NULL DEFAULT 0 CHECK (debit_cents >= 0),
  credit_cents BIGINT NOT NULL DEFAULT 0 CHECK (credit_cents >= 0),
  PRIMARY KEY (journal_id, line_number),
  CHECK ((debit_cents = 0) <> (credit_cents = 0))
);

CREATE OR REPLACE FUNCTION custody_assert_balanced_journal() RETURNS trigger AS $$
DECLARE debit_total BIGINT; credit_total BIGINT;
BEGIN
  IF NEW.status = 'posted' AND OLD.status <> 'posted' THEN
    SELECT COALESCE(SUM(debit_cents),0), COALESCE(SUM(credit_cents),0)
      INTO debit_total, credit_total
      FROM custody_journal_lines WHERE journal_id = NEW.journal_id;
    IF debit_total = 0 OR debit_total <> credit_total THEN
      RAISE EXCEPTION 'journal % is not balanced', NEW.journal_id;
    END IF;
  END IF;
  RETURN NEW;
END; $$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS custody_journal_balance_trigger ON custody_journals;
CREATE TRIGGER custody_journal_balance_trigger
  BEFORE UPDATE OF status ON custody_journals
  FOR EACH ROW EXECUTE FUNCTION custody_assert_balanced_journal();

CREATE TABLE IF NOT EXISTS custody_launch_evidence (
  evidence_id UUID PRIMARY KEY,
	organization_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  jurisdiction TEXT NOT NULL,
  artifact_hash TEXT NOT NULL,
	issuer TEXT NOT NULL,
	issuer_provider_id TEXT NOT NULL,
	signature TEXT NOT NULL,
	unresolved_critical_findings INTEGER NOT NULL DEFAULT 0 CHECK (unresolved_critical_findings >= 0),
	unresolved_high_findings INTEGER NOT NULL DEFAULT 0 CHECK (unresolved_high_findings >= 0),
	status TEXT NOT NULL CHECK (status IN ('pending','accepted','superseded','revoked')),
  issued_at TIMESTAMPTZ NOT NULL,
  expires_at TIMESTAMPTZ,
  accepted_by TEXT NOT NULL,
	accepted_by_second TEXT,
	accepted_at TIMESTAMPTZ,
	CHECK (accepted_by_second IS NULL OR accepted_by <> accepted_by_second),
  UNIQUE (kind, jurisdiction, artifact_hash)
);

CREATE TABLE IF NOT EXISTS custody_organizations (
	organization_id TEXT PRIMARY KEY,
	status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','suspended','closed')),
	created_by_principal_id TEXT NOT NULL,
	created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
	updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS custody_authority_memberships (
	membership_id UUID PRIMARY KEY,
	organization_id TEXT NOT NULL,
	principal_id TEXT NOT NULL,
	roles TEXT[] NOT NULL,
	status TEXT NOT NULL CHECK (status IN ('active','suspended','revoked')),
	granted_by_principal_id TEXT NOT NULL,
	created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
	updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
	UNIQUE (organization_id, principal_id)
);
ALTER TABLE custody_authority_memberships ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT now();

CREATE TABLE IF NOT EXISTS custody_assets (
	asset_id TEXT PRIMARY KEY,
	organization_id TEXT NOT NULL,
	jurisdiction TEXT NOT NULL,
	state TEXT NOT NULL,
	snapshot JSONB NOT NULL,
	version BIGINT NOT NULL DEFAULT 0,
	updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS custody_attestations (
	attestation_id TEXT PRIMARY KEY,
	asset_id TEXT NOT NULL REFERENCES custody_assets(asset_id),
	organization_id TEXT NOT NULL,
	issuer_provider_id TEXT NOT NULL,
	schema_name TEXT NOT NULL,
	payload JSONB NOT NULL,
	signature TEXT NOT NULL,
	status TEXT NOT NULL CHECK (status IN ('active','revoked','superseded')),
	created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS custody_entitlements (
	entitlement_id TEXT PRIMARY KEY,
	asset_id TEXT NOT NULL UNIQUE REFERENCES custody_assets(asset_id),
	organization_id TEXT NOT NULL,
	snapshot JSONB NOT NULL,
	version BIGINT NOT NULL DEFAULT 0,
	updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS custody_policies (
	policy_id TEXT PRIMARY KEY,
	organization_id TEXT NOT NULL,
	snapshot JSONB NOT NULL,
	status TEXT NOT NULL CHECK (status IN ('draft','active','retired')),
	version BIGINT NOT NULL DEFAULT 0,
	updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS custody_credit_proposals (
	proposal_id TEXT PRIMARY KEY,
	organization_id TEXT NOT NULL,
	asset_id TEXT NOT NULL REFERENCES custody_assets(asset_id),
	snapshot JSONB NOT NULL,
	status TEXT NOT NULL,
	version BIGINT NOT NULL DEFAULT 0,
	updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS custody_committee_approvals (
	approval_id UUID PRIMARY KEY,
	proposal_id TEXT NOT NULL REFERENCES custody_credit_proposals(proposal_id),
	organization_id TEXT NOT NULL,
	principal_id TEXT NOT NULL,
	role TEXT NOT NULL,
	decision TEXT NOT NULL CHECK (decision IN ('approve','reject')),
	created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
	UNIQUE (proposal_id, principal_id),
	UNIQUE (proposal_id, role)
);

CREATE TABLE IF NOT EXISTS custody_payment_schedule (
	organization_id TEXT NOT NULL,
	loan_id TEXT NOT NULL REFERENCES custody_loans(loan_id),
	installment INTEGER NOT NULL,
	due_at TIMESTAMPTZ NOT NULL,
	principal_due_cents BIGINT NOT NULL,
	interest_due_cents BIGINT NOT NULL,
	fee_due_cents BIGINT NOT NULL,
	status TEXT NOT NULL,
	PRIMARY KEY (loan_id, installment)
);

CREATE TABLE IF NOT EXISTS custody_terminal_outcomes (
	loan_id TEXT PRIMARY KEY REFERENCES custody_loans(loan_id),
	organization_id TEXT NOT NULL,
	outcome JSONB NOT NULL,
	outcome_hash TEXT NOT NULL UNIQUE,
	finalized_at TIMESTAMPTZ NOT NULL,
	created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE custody_events ADD COLUMN IF NOT EXISTS previous_event_hash TEXT;
ALTER TABLE custody_events ADD COLUMN IF NOT EXISTS event_hash TEXT;
ALTER TABLE custody_events ADD COLUMN IF NOT EXISTS event_hash_version SMALLINT;
ALTER TABLE custody_aggregates ADD COLUMN IF NOT EXISTS organization_id TEXT;
ALTER TABLE custody_events ADD COLUMN IF NOT EXISTS organization_id TEXT;
ALTER TABLE custody_outbox ADD COLUMN IF NOT EXISTS organization_id TEXT;
ALTER TABLE custody_providers ADD COLUMN IF NOT EXISTS organization_id TEXT;
ALTER TABLE custody_providers ADD COLUMN IF NOT EXISTS compliance_subject_ref_hash TEXT;
ALTER TABLE custody_providers ADD COLUMN IF NOT EXISTS legal_entity_ref_hash TEXT;
ALTER TABLE custody_compliance_cases ADD COLUMN IF NOT EXISTS organization_id TEXT;
ALTER TABLE custody_launch_evidence ADD COLUMN IF NOT EXISTS organization_id TEXT;
ALTER TABLE custody_launch_evidence ADD COLUMN IF NOT EXISTS issuer_provider_id TEXT;
ALTER TABLE custody_launch_evidence ADD COLUMN IF NOT EXISTS signature TEXT;
ALTER TABLE custody_launch_evidence ADD COLUMN IF NOT EXISTS unresolved_critical_findings INTEGER NOT NULL DEFAULT 0;
ALTER TABLE custody_launch_evidence ADD COLUMN IF NOT EXISTS unresolved_high_findings INTEGER NOT NULL DEFAULT 0;
ALTER TABLE custody_providers ALTER COLUMN approved_by_second DROP NOT NULL;
ALTER TABLE custody_launch_evidence ALTER COLUMN accepted_by_second DROP NOT NULL;
ALTER TABLE custody_launch_evidence ALTER COLUMN accepted_at DROP NOT NULL;
ALTER TABLE custody_loans ADD COLUMN IF NOT EXISTS organization_id TEXT;
ALTER TABLE custody_loans ADD COLUMN IF NOT EXISTS borrower_ref TEXT;
ALTER TABLE custody_loans ADD COLUMN IF NOT EXISTS lender_ref TEXT;
ALTER TABLE custody_loans ADD COLUMN IF NOT EXISTS apr_bps INTEGER;
ALTER TABLE custody_loans ADD COLUMN IF NOT EXISTS duration_days INTEGER;
ALTER TABLE custody_loans ADD COLUMN IF NOT EXISTS funded_at TIMESTAMPTZ;
ALTER TABLE custody_loans ADD COLUMN IF NOT EXISTS matures_at TIMESTAMPTZ;
ALTER TABLE custody_loans ADD COLUMN IF NOT EXISTS origination_fee_cents BIGINT NOT NULL DEFAULT 0;
ALTER TABLE custody_loans ADD COLUMN IF NOT EXISTS accrued_interest_cents BIGINT NOT NULL DEFAULT 0;
ALTER TABLE custody_loans ADD COLUMN IF NOT EXISTS accrued_fee_cents BIGINT NOT NULL DEFAULT 0;
ALTER TABLE custody_loans ADD COLUMN IF NOT EXISTS paid_interest_cents BIGINT NOT NULL DEFAULT 0;
ALTER TABLE custody_loans ADD COLUMN IF NOT EXISTS paid_fee_cents BIGINT NOT NULL DEFAULT 0;
ALTER TABLE custody_loans ADD COLUMN IF NOT EXISTS expense_cents BIGINT NOT NULL DEFAULT 0;
ALTER TABLE custody_loans ADD COLUMN IF NOT EXISTS written_off_cents BIGINT NOT NULL DEFAULT 0;
ALTER TABLE custody_loans ADD COLUMN IF NOT EXISTS recovery_income_cents BIGINT NOT NULL DEFAULT 0;
ALTER TABLE custody_loans ADD COLUMN IF NOT EXISTS realized_loss_cents BIGINT NOT NULL DEFAULT 0;
ALTER TABLE custody_loans ADD COLUMN IF NOT EXISTS compliance_case_ids UUID[] NOT NULL DEFAULT '{}';
ALTER TABLE custody_loans ADD COLUMN IF NOT EXISTS funding_evidence_hash TEXT;
ALTER TABLE custody_journals ADD COLUMN IF NOT EXISTS command_payload_hash TEXT;
ALTER TABLE custody_journals ADD COLUMN IF NOT EXISTS actor_ref TEXT;
ALTER TABLE custody_journals ADD COLUMN IF NOT EXISTS organization_id TEXT;
ALTER TABLE custody_journal_lines ADD COLUMN IF NOT EXISTS organization_id TEXT;
ALTER TABLE custody_payment_schedule ADD COLUMN IF NOT EXISTS organization_id TEXT;
UPDATE custody_events SET event_hash_version=1 WHERE event_hash_version IS NULL;
ALTER TABLE custody_events ALTER COLUMN event_hash_version SET DEFAULT 2;
ALTER TABLE custody_events ALTER COLUMN event_hash_version SET NOT NULL;

-- Backfill tenant scope only where existing records contain authoritative
-- organization evidence. Ambiguous legacy rows deliberately stop migration.
UPDATE custody_aggregates
	SET organization_id = NULLIF(snapshot->>'organizationId','')
	WHERE organization_id IS NULL;
UPDATE custody_events AS event
	SET organization_id = COALESCE(
		NULLIF(event.payload->>'organizationId',''),
		aggregate.organization_id
	)
	FROM custody_aggregates AS aggregate
	WHERE event.organization_id IS NULL
		AND aggregate.aggregate_type=event.aggregate_type
		AND aggregate.aggregate_id=event.aggregate_id;
UPDATE custody_outbox
	SET organization_id = NULLIF(payload->>'organizationId','')
	WHERE organization_id IS NULL;
UPDATE custody_journals AS journal
	SET organization_id = loan.organization_id
	FROM custody_loans AS loan
	WHERE journal.organization_id IS NULL AND loan.loan_id=journal.loan_id;
UPDATE custody_journal_lines AS line
	SET organization_id = journal.organization_id
	FROM custody_journals AS journal
	WHERE line.organization_id IS NULL AND journal.journal_id=line.journal_id;
UPDATE custody_payment_schedule AS schedule
	SET organization_id = loan.organization_id
	FROM custody_loans AS loan
	WHERE schedule.organization_id IS NULL AND loan.loan_id=schedule.loan_id;

DO $custody_tenant_migration$
DECLARE
	target_table TEXT;
	has_unscoped_rows BOOLEAN;
	tenant_tables TEXT[] := ARRAY[
		'custody_aggregates','custody_events','custody_outbox',
		'custody_audit_actions','custody_providers','custody_compliance_cases',
		'custody_loans','custody_journals','custody_journal_lines',
		'custody_launch_evidence','custody_organizations','custody_authority_memberships','custody_assets',
		'custody_attestations','custody_entitlements','custody_policies',
		'custody_credit_proposals','custody_committee_approvals',
		'custody_payment_schedule','custody_terminal_outcomes'
	];
BEGIN
	FOREACH target_table IN ARRAY tenant_tables LOOP
		EXECUTE format(
			'SELECT EXISTS (SELECT 1 FROM %I WHERE organization_id IS NULL)',
			target_table
		) INTO has_unscoped_rows;
		IF has_unscoped_rows THEN
			RAISE EXCEPTION
				'RLS migration refused: table % contains records without authoritative organization scope',
				target_table;
		END IF;
		EXECUTE format(
			'ALTER TABLE %I ALTER COLUMN organization_id SET NOT NULL',
			target_table
		);
		EXECUTE format(
			'CREATE INDEX IF NOT EXISTS %I ON %I (organization_id)',
			target_table || '_organization_idx',
			target_table
		);
		EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', target_table);
		EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', target_table);
		EXECUTE format(
			'DROP POLICY IF EXISTS custody_org_isolation ON %I',
			target_table
		);
		EXECUTE format(
			'CREATE POLICY custody_org_isolation ON %I '
			|| 'USING (organization_id = NULLIF(current_setting(''app.organization_id'',true),'''') '
			|| 'AND NULLIF(current_setting(''app.principal_id'',true),'''') IS NOT NULL) '
			|| 'WITH CHECK (organization_id = NULLIF(current_setting(''app.organization_id'',true),'''') '
			|| 'AND NULLIF(current_setting(''app.principal_id'',true),'''') IS NOT NULL)',
			target_table
		);
	END LOOP;
END $custody_tenant_migration$;

-- Authenticated principals may discover only their own organization
-- memberships before selecting an organization. Organization-scoped sessions
-- retain the normal tenant policy for reads and all writes.
DROP POLICY IF EXISTS custody_org_isolation ON custody_authority_memberships;
CREATE POLICY custody_org_isolation ON custody_authority_memberships
	USING (
		(
			organization_id = NULLIF(current_setting('app.organization_id',true),'')
			AND NULLIF(current_setting('app.principal_id',true),'') IS NOT NULL
		) OR (
			current_setting('app.session_mode',true) = 'principal'
			AND principal_id = NULLIF(current_setting('app.principal_id',true),'')
		)
	)
	WITH CHECK (
		organization_id = NULLIF(current_setting('app.organization_id',true),'')
		AND NULLIF(current_setting('app.principal_id',true),'') IS NOT NULL
	);

-- The dispatcher is the sole cross-organization capability. It can touch only
-- outbox rows, and only inside the dedicated worker transaction helper.
DROP POLICY IF EXISTS custody_org_isolation ON custody_outbox;
CREATE POLICY custody_org_isolation ON custody_outbox
	USING (
		(
			organization_id = NULLIF(current_setting('app.organization_id',true),'')
			AND NULLIF(current_setting('app.principal_id',true),'') IS NOT NULL
		) OR (
			current_setting('app.system_worker',true) = 'custody_outbox'
			AND NULLIF(current_setting('app.principal_id',true),'') IS NOT NULL
			AND NULLIF(current_setting('app.worker_reason',true),'') IS NOT NULL
		)
	)
	WITH CHECK (
		(
			organization_id = NULLIF(current_setting('app.organization_id',true),'')
			AND NULLIF(current_setting('app.principal_id',true),'') IS NOT NULL
		) OR (
			current_setting('app.system_worker',true) = 'custody_outbox'
			AND NULLIF(current_setting('app.principal_id',true),'') IS NOT NULL
			AND NULLIF(current_setting('app.worker_reason',true),'') IS NOT NULL
		)
	);
ALTER TABLE custody_launch_evidence DROP CONSTRAINT IF EXISTS custody_launch_evidence_status_check;
ALTER TABLE custody_launch_evidence ADD CONSTRAINT custody_launch_evidence_status_check
	CHECK (status IN ('pending','accepted','superseded','revoked'));
ALTER TABLE custody_loans DROP CONSTRAINT IF EXISTS custody_loans_status_check;
ALTER TABLE custody_loans ADD CONSTRAINT custody_loans_status_check
	CHECK (status IN ('approved','funded','repaid','defaulted','recovered','written_off','closed'));
ALTER TABLE custody_launch_evidence DROP CONSTRAINT IF EXISTS custody_launch_evidence_kind_jurisdiction_artifact_hash_key;
CREATE UNIQUE INDEX IF NOT EXISTS custody_launch_evidence_org_artifact_idx
	ON custody_launch_evidence (organization_id,kind,jurisdiction,artifact_hash);
CREATE INDEX IF NOT EXISTS custody_compliance_org_subject_idx
	ON custody_compliance_cases (organization_id,subject_type,subject_ref_hash,status);
`;

export type OutboxMessage = {
	outboxId: string;
	organizationId: string;
	topic: string;
	aggregateId: string;
	payload: Record<string, unknown>;
	attempts: number;
};

export type CustodyAuthorityMembershipRecord = {
	membershipId: string;
	organizationId: string;
	principalId: string;
	roles: string[];
	status: "active" | "suspended" | "revoked";
	grantedByPrincipalId: string;
	createdAt: string;
	updatedAt: string;
};

type CustodyAuthorityMembershipRow = {
	membership_id: string;
	organization_id: string;
	principal_id: string;
	roles: string[];
	status: CustodyAuthorityMembershipRecord["status"];
	granted_by_principal_id: string;
	created_at: string | Date;
	updated_at: string | Date;
};

function membershipRecord(
	row: CustodyAuthorityMembershipRow,
): CustodyAuthorityMembershipRecord {
	return {
		membershipId: `membership_${row.membership_id}`,
		organizationId: row.organization_id,
		principalId: row.principal_id,
		roles: row.roles,
		status: row.status,
		grantedByPrincipalId: row.granted_by_principal_id,
		createdAt: new Date(row.created_at).toISOString(),
		updatedAt: new Date(row.updated_at).toISOString(),
	};
}

export class CustodyPgRepository {
	constructor(private readonly pool: Pool) {}

	async initialize(): Promise<void> {
		await this.pool.query(CUSTODY_POSTGRES_DDL);
	}

	async bootstrapOrganization(input: {
		organizationId: string;
		principalId: string;
		roles: string[];
	}): Promise<CustodyAuthorityMembershipRecord> {
		return withOrganizationPgTransaction(
			this.pool,
			{
				organizationId: input.organizationId,
				principalId: input.principalId,
			},
			async (client) => {
				const organization = await client.query<{ organization_id: string }>(
					`INSERT INTO custody_organizations
					 (organization_id,status,created_by_principal_id)
					 VALUES ($1,'active',$2)
					 ON CONFLICT (organization_id) DO NOTHING
					 RETURNING organization_id`,
					[input.organizationId, input.principalId],
				);
				if (organization.rows.length !== 1)
					throw new Error("Organization already exists");

				const membershipId = randomUUID();
				const result = await client.query<CustodyAuthorityMembershipRow>(
					`INSERT INTO custody_authority_memberships
					 (membership_id,organization_id,principal_id,roles,status,granted_by_principal_id)
					 VALUES ($1,$2,$3,$4,'active',$3)
					 RETURNING *`,
					[membershipId, input.organizationId, input.principalId, input.roles],
				);
				await this.appendAuditAction(client, {
					organizationId: input.organizationId,
					aggregateType: "organization",
					aggregateId: input.organizationId,
					actionType: "organization.created",
					principalId: input.principalId,
					payload: {
						membershipId: `membership_${membershipId}`,
						roles: input.roles,
					},
				});
				await client.query(
					`INSERT INTO custody_outbox
					 (outbox_id,organization_id,topic,aggregate_id,payload,idempotency_key)
					 VALUES ($1,$2,'custody.organization.created',$2,$3,$4)`,
					[
						randomUUID(),
						input.organizationId,
						JSON.stringify({
							organizationId: input.organizationId,
							principalId: input.principalId,
							membershipId: `membership_${membershipId}`,
						}),
						`organization-created:${input.organizationId}`,
					],
				);
				return membershipRecord(result.rows[0]);
			},
		);
	}

	async grantOrganizationMembership(input: {
		organizationId: string;
		principalId: string;
		roles: string[];
		grantedByPrincipalId: string;
	}): Promise<CustodyAuthorityMembershipRecord> {
		return withOrganizationPgTransaction(
			this.pool,
			{
				organizationId: input.organizationId,
				principalId: input.grantedByPrincipalId,
			},
			async (client) => {
				if (input.grantedByPrincipalId !== "system:admin") {
					const grantor = await client.query<{ membership_id: string }>(
						`SELECT membership_id FROM custody_authority_memberships
						 WHERE organization_id=$1 AND principal_id=$2 AND status='active'
						   AND 'organization_admin'=ANY(roles)
						 FOR UPDATE`,
						[input.organizationId, input.grantedByPrincipalId],
					);
					if (grantor.rows.length !== 1)
						throw new Error(
							`Authenticated principal lacks organization_admin in organization ${input.organizationId}`,
						);
				}
				const existing = await client.query<{ status: string }>(
					`SELECT status FROM custody_authority_memberships
					 WHERE organization_id=$1 AND principal_id=$2 FOR UPDATE`,
					[input.organizationId, input.principalId],
				);
				if (existing.rows[0]?.status === "active")
					throw new Error("Active membership already exists");
				const membershipId = randomUUID();
				const result = await client.query<CustodyAuthorityMembershipRow>(
					`INSERT INTO custody_authority_memberships
					 (membership_id,organization_id,principal_id,roles,status,granted_by_principal_id)
					 VALUES ($1,$2,$3,$4,'active',$5)
					 ON CONFLICT (organization_id,principal_id) DO UPDATE SET
					   roles=EXCLUDED.roles,status='active',
					   granted_by_principal_id=EXCLUDED.granted_by_principal_id,
					   updated_at=now()
					 RETURNING *`,
					[
						membershipId,
						input.organizationId,
						input.principalId,
						input.roles,
						input.grantedByPrincipalId,
					],
				);
				const membership = membershipRecord(result.rows[0]);
				await this.appendAuditAction(client, {
					organizationId: input.organizationId,
					aggregateType: "membership",
					aggregateId: membership.membershipId,
					actionType: "membership.granted",
					principalId: input.grantedByPrincipalId,
					payload: {
						principalId: input.principalId,
						roles: input.roles,
					},
				});
				await client.query(
					`INSERT INTO custody_outbox
					 (outbox_id,organization_id,topic,aggregate_id,payload,idempotency_key)
					 VALUES ($1,$2,'custody.membership.granted',$3,$4,$5)`,
					[
						randomUUID(),
						input.organizationId,
						membership.membershipId,
						JSON.stringify({
							organizationId: input.organizationId,
							membershipId: membership.membershipId,
							principalId: input.principalId,
							roles: input.roles,
						}),
						`membership-granted:${membership.membershipId}:${membership.updatedAt}`,
					],
				);
				return membership;
			},
		);
	}

	async listOrganizationMemberships(input: {
		organizationId: string;
		requestingPrincipalId: string;
	}): Promise<CustodyAuthorityMembershipRecord[]> {
		return withOrganizationPgTransaction(
			this.pool,
			{
				organizationId: input.organizationId,
				principalId: input.requestingPrincipalId,
			},
			async (client) => {
				if (input.requestingPrincipalId !== "system:admin") {
					const access = await client.query<{ membership_id: string }>(
						`SELECT membership_id FROM custody_authority_memberships
						 WHERE organization_id=$1 AND principal_id=$2 AND status='active'`,
						[input.organizationId, input.requestingPrincipalId],
					);
					if (access.rows.length !== 1)
						throw new Error("Organization membership access denied");
				}
				const result = await client.query<CustodyAuthorityMembershipRow>(
					`SELECT * FROM custody_authority_memberships
					 WHERE organization_id=$1 ORDER BY created_at,principal_id`,
					[input.organizationId],
				);
				return result.rows.map(membershipRecord);
			},
		);
	}

	async listPrincipalMemberships(
		principalId: string,
	): Promise<CustodyAuthorityMembershipRecord[]> {
		return withPrincipalPgTransaction(
			this.pool,
			{ principalId },
			async (client) => {
				const result = await client.query<CustodyAuthorityMembershipRow>(
					`SELECT * FROM custody_authority_memberships
					 WHERE principal_id=$1 ORDER BY created_at,organization_id`,
					[principalId],
				);
				return result.rows.map(membershipRecord);
			},
		);
	}

	async activeOrganizationMembership(input: {
		organizationId: string;
		principalId: string;
	}): Promise<CustodyAuthorityMembershipRecord | null> {
		return withOrganizationPgTransaction(this.pool, input, async (client) => {
			const result = await client.query<CustodyAuthorityMembershipRow>(
				`SELECT * FROM custody_authority_memberships
					 WHERE organization_id=$1 AND principal_id=$2 AND status='active'`,
				[input.organizationId, input.principalId],
			);
			return result.rows[0] ? membershipRecord(result.rows[0]) : null;
		});
	}

	async createProviderDraft(input: {
		organizationId: string;
		kind: string;
		legalName: string;
		jurisdictions: string[];
		roles: string[];
		publicKeyPem: string;
		configurationRef: string;
		kybCaseId: string;
		complianceSubjectRefHash: string;
		legalEntityRefHash: string;
		approvedBy: string;
	}): Promise<{ providerId: string; status: "pending" }> {
		const providerId = `provider_${randomUUID()}`;
		return withOrganizationPgTransaction(
			this.pool,
			{
				organizationId: input.organizationId,
				principalId: input.approvedBy,
			},
			async (client) => {
				const { rows: cases } = await client.query(
					`SELECT case_id FROM custody_compliance_cases WHERE case_id=$1
					 AND organization_id=$2 AND subject_type='provider'
					 AND subject_ref_hash=$3
					 AND case_type='kyb' AND status='cleared'
					 AND (expires_at IS NULL OR expires_at > now())`,
					[
						input.kybCaseId,
						input.organizationId,
						input.complianceSubjectRefHash,
					],
				);
				if (cases.length === 0)
					throw new Error(
						"Provider requires an organization- and subject-matched active KYB case",
					);
				await client.query(
					`INSERT INTO custody_providers
				 (provider_id,organization_id,kind,legal_name,jurisdictions,roles,public_key_pem,configuration_ref,kyb_case_id,compliance_subject_ref_hash,legal_entity_ref_hash,approved_by,status)
				 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,'pending')`,
					[
						providerId,
						input.organizationId,
						input.kind,
						input.legalName,
						input.jurisdictions,
						input.roles,
						input.publicKeyPem,
						input.configurationRef,
						input.kybCaseId,
						input.complianceSubjectRefHash,
						input.legalEntityRefHash,
						input.approvedBy,
					],
				);
				await this.appendAuditAction(client, {
					organizationId: input.organizationId,
					aggregateType: "provider",
					aggregateId: providerId,
					actionType: "provider.draft-created",
					principalId: input.approvedBy,
					payload: {
						kind: input.kind,
						legalName: input.legalName,
						jurisdictions: input.jurisdictions,
						roles: input.roles,
						kybCaseId: input.kybCaseId,
					},
				});
				await client.query(
					`INSERT INTO custody_outbox (outbox_id,organization_id,topic,aggregate_id,payload,idempotency_key)
				 VALUES ($1,$2,'custody.provider.pending',$3,$4,$5)`,
					[
						randomUUID(),
						input.organizationId,
						providerId,
						JSON.stringify({
							organizationId: input.organizationId,
							providerId,
						}),
						`provider-draft:${providerId}`,
					],
				);
				return { providerId, status: "pending" as const };
			},
		);
	}

	async updateOrganizationMembership(input: {
		organizationId: string;
		membershipId: string;
		roles?: string[];
		status?: CustodyAuthorityMembershipRecord["status"];
		changedByPrincipalId: string;
	}): Promise<CustodyAuthorityMembershipRecord> {
		return withOrganizationPgTransaction(
			this.pool,
			{
				organizationId: input.organizationId,
				principalId: input.changedByPrincipalId,
			},
			async (client) => {
				if (input.changedByPrincipalId !== "system:admin") {
					const grantor = await client.query<{ membership_id: string }>(
						`SELECT membership_id FROM custody_authority_memberships
						 WHERE organization_id=$1 AND principal_id=$2 AND status='active'
						   AND 'organization_admin'=ANY(roles)
						 FOR UPDATE`,
						[input.organizationId, input.changedByPrincipalId],
					);
					if (grantor.rows.length !== 1)
						throw new Error(
							`Authenticated principal lacks organization_admin in organization ${input.organizationId}`,
						);
				}
				const storedMembershipId = input.membershipId.replace(
					/^membership_/,
					"",
				);
				const target = await client.query<CustodyAuthorityMembershipRow>(
					`SELECT * FROM custody_authority_memberships
					 WHERE organization_id=$1 AND membership_id=$2 FOR UPDATE`,
					[input.organizationId, storedMembershipId],
				);
				if (target.rows.length !== 1)
					throw new Error("Organization membership not found");
				const current = target.rows[0];
				const nextRoles = input.roles ?? current.roles;
				const nextStatus = input.status ?? current.status;
				const removesActiveAdmin =
					current.status === "active" &&
					current.roles.includes("organization_admin") &&
					(nextStatus !== "active" ||
						!nextRoles.includes("organization_admin"));
				if (removesActiveAdmin) {
					const alternatives = await client.query<{ count: string }>(
						`SELECT count(*)::text AS count FROM custody_authority_memberships
						 WHERE organization_id=$1 AND membership_id<>$2 AND status='active'
						   AND 'organization_admin'=ANY(roles)`,
						[input.organizationId, storedMembershipId],
					);
					if (Number(alternatives.rows[0]?.count) < 1)
						throw new Error(
							"Cannot remove or suspend the final active organization administrator",
						);
				}
				const result = await client.query<CustodyAuthorityMembershipRow>(
					`UPDATE custody_authority_memberships
					 SET roles=$3,status=$4,granted_by_principal_id=$5,updated_at=now()
					 WHERE organization_id=$1 AND membership_id=$2
					 RETURNING *`,
					[
						input.organizationId,
						storedMembershipId,
						nextRoles,
						nextStatus,
						input.changedByPrincipalId,
					],
				);
				const membership = membershipRecord(result.rows[0]);
				await this.appendAuditAction(client, {
					organizationId: input.organizationId,
					aggregateType: "membership",
					aggregateId: membership.membershipId,
					actionType: "membership.updated",
					principalId: input.changedByPrincipalId,
					payload: {
						previousRoles: current.roles,
						roles: membership.roles,
						previousStatus: current.status,
						status: membership.status,
					},
				});
				await client.query(
					`INSERT INTO custody_outbox
					 (outbox_id,organization_id,topic,aggregate_id,payload,idempotency_key)
					 VALUES ($1,$2,'custody.membership.updated',$3,$4,$5)`,
					[
						randomUUID(),
						input.organizationId,
						membership.membershipId,
						JSON.stringify({
							organizationId: input.organizationId,
							membershipId: membership.membershipId,
							principalId: membership.principalId,
							roles: membership.roles,
							status: membership.status,
						}),
						`membership-updated:${membership.membershipId}:${membership.updatedAt}`,
					],
				);
				return membership;
			},
		);
	}

	async approveProvider(input: {
		providerId: string;
		organizationId: string;
		approvedBySecond: string;
	}): Promise<{ providerId: string; status: "active" }> {
		return withOrganizationPgTransaction(
			this.pool,
			{
				organizationId: input.organizationId,
				principalId: input.approvedBySecond,
			},
			async (client) => {
				const { rows } = await client.query<{ provider_id: string }>(
					`UPDATE custody_providers
				 SET approved_by_second=$1,status='active'
				 WHERE provider_id=$2 AND organization_id=$3 AND status='pending'
				   AND approved_by<>$1 RETURNING provider_id`,
					[input.approvedBySecond, input.providerId, input.organizationId],
				);
				if (rows.length === 0)
					throw new Error(
						"Provider approval requires a distinct second authority and a pending provider",
					);
				await this.appendAuditAction(client, {
					organizationId: input.organizationId,
					aggregateType: "provider",
					aggregateId: input.providerId,
					actionType: "provider.activated",
					principalId: input.approvedBySecond,
					payload: { status: "active" },
				});
				await client.query(
					`INSERT INTO custody_outbox (outbox_id,organization_id,topic,aggregate_id,payload,idempotency_key)
				 VALUES ($1,$2,'custody.provider.activated',$3,$4,$5)`,
					[
						randomUUID(),
						input.organizationId,
						input.providerId,
						JSON.stringify(input),
						`provider-activate:${input.providerId}`,
					],
				);
				return { providerId: input.providerId, status: "active" as const };
			},
		);
	}

	private async appendAuditAction(
		client: PoolClient,
		input: {
			organizationId: string;
			aggregateType: string;
			aggregateId: string;
			actionType: string;
			principalId: string;
			payload: Record<string, unknown>;
		},
	): Promise<string> {
		const { rows } = await client.query<{ action_hash: string }>(
			`SELECT action_hash FROM custody_audit_actions
			 WHERE organization_id=$1 AND aggregate_type=$2 AND aggregate_id=$3
			 ORDER BY created_at DESC LIMIT 1 FOR UPDATE`,
			[input.organizationId, input.aggregateType, input.aggregateId],
		);
		const actionId = randomUUID();
		const createdAt = new Date().toISOString();
		const previousActionHash = rows[0]?.action_hash ?? null;
		const actionHash = createHash("sha256")
			.update(
				stable({
					actionId,
					...input,
					previousActionHash,
					createdAt,
				}),
			)
			.digest("hex");
		await client.query(
			`INSERT INTO custody_audit_actions
			 (action_id,organization_id,aggregate_type,aggregate_id,action_type,principal_id,payload,previous_action_hash,action_hash,created_at)
			 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
			[
				actionId,
				input.organizationId,
				input.aggregateType,
				input.aggregateId,
				input.actionType,
				input.principalId,
				JSON.stringify(input.payload),
				previousActionHash,
				actionHash,
				createdAt,
			],
		);
		return actionHash;
	}

	async appendEvent(input: {
		organizationId: string;
		aggregateType: string;
		aggregateId: string;
		expectedVersion: number;
		newState: string;
		eventType: string;
		payload: Record<string, unknown>;
		actorRef: string;
		outboxTopic: string;
		idempotencyKey: string;
	}): Promise<{ eventId: string; version: number; outboxId: string }> {
		return withOrganizationPgTransaction(
			this.pool,
			{
				organizationId: input.organizationId,
				principalId: input.actorRef,
			},
			async (client) => {
				const version = input.expectedVersion + 1;
				const eventId = randomUUID();
				const outboxId = randomUUID();
				const { rows: previousRows } = await client.query<{
					event_hash: string | null;
				}>(
					`SELECT event_hash FROM custody_events
				 WHERE organization_id=$1 AND aggregate_type=$2 AND aggregate_id=$3
				 ORDER BY aggregate_version DESC LIMIT 1 FOR UPDATE`,
					[input.organizationId, input.aggregateType, input.aggregateId],
				);
				const previousEventHash = previousRows[0]?.event_hash ?? null;
				const eventHash = createHash("sha256")
					.update(
						stable({
							eventId,
							organizationId: input.organizationId,
							aggregateType: input.aggregateType,
							aggregateId: input.aggregateId,
							aggregateVersion: version,
							eventType: input.eventType,
							payload: input.payload,
							actorRef: input.actorRef,
							previousEventHash,
						}),
					)
					.digest("hex");
				const updated = await client.query(
					`UPDATE custody_aggregates SET version=$1,state=$2,snapshot=$3,updated_at=now()
				 WHERE organization_id=$4 AND aggregate_type=$5 AND aggregate_id=$6 AND version=$7 RETURNING aggregate_id`,
					[
						version,
						input.newState,
						JSON.stringify(input.payload),
						input.organizationId,
						input.aggregateType,
						input.aggregateId,
						input.expectedVersion,
					],
				);
				if (input.expectedVersion === 0 && updated.rows.length === 0) {
					await client.query(
						`INSERT INTO custody_aggregates (organization_id,aggregate_type,aggregate_id,version,state,snapshot)
					 VALUES ($1,$2,$3,$4,$5,$6)`,
						[
							input.organizationId,
							input.aggregateType,
							input.aggregateId,
							version,
							input.newState,
							JSON.stringify(input.payload),
						],
					);
				} else if (updated.rows.length === 0) {
					throw new Error("Custody aggregate version conflict");
				}
				await client.query(
					`INSERT INTO custody_events
				 (event_id,organization_id,aggregate_type,aggregate_id,aggregate_version,event_type,payload,actor_ref,previous_event_hash,event_hash)
				 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
					[
						eventId,
						input.organizationId,
						input.aggregateType,
						input.aggregateId,
						version,
						input.eventType,
						JSON.stringify(input.payload),
						input.actorRef,
						previousEventHash,
						eventHash,
					],
				);
				await client.query(
					`INSERT INTO custody_outbox
				 (outbox_id,organization_id,topic,aggregate_id,payload,idempotency_key)
				 VALUES ($1,$2,$3,$4,$5,$6)`,
					[
						outboxId,
						input.organizationId,
						input.outboxTopic,
						input.aggregateId,
						JSON.stringify(input.payload),
						input.idempotencyKey,
					],
				);
				return { eventId, version, outboxId };
			},
		);
	}

	async verifyEventChain(input: {
		organizationId: string;
		principalId: string;
		aggregateType: string;
		aggregateId: string;
	}): Promise<boolean> {
		return withOrganizationPgTransaction(
			this.pool,
			{
				organizationId: input.organizationId,
				principalId: input.principalId,
			},
			async (client) => {
				const { rows } = await client.query<{
					event_id: string;
					aggregate_version: number;
					event_type: string;
					payload: Record<string, unknown>;
					actor_ref: string;
					previous_event_hash: string | null;
					event_hash: string | null;
					event_hash_version: number;
				}>(
					`SELECT event_id,aggregate_version,event_type,payload,actor_ref,previous_event_hash,event_hash,event_hash_version
			 FROM custody_events WHERE organization_id=$1 AND aggregate_type=$2 AND aggregate_id=$3
			 ORDER BY aggregate_version`,
					[input.organizationId, input.aggregateType, input.aggregateId],
				);
				return rows.every((row, index) => {
					const expectedPrevious =
						index === 0 ? null : rows[index - 1].event_hash;
					const hashPayload = {
						eventId: row.event_id,
						...(Number(row.event_hash_version) >= 2
							? { organizationId: input.organizationId }
							: {}),
						aggregateType: input.aggregateType,
						aggregateId: input.aggregateId,
						aggregateVersion: Number(row.aggregate_version),
						eventType: row.event_type,
						payload: row.payload,
						actorRef: row.actor_ref,
						previousEventHash: row.previous_event_hash,
					};
					const expectedHash = createHash("sha256")
						.update(stable(hashPayload))
						.digest("hex");
					return (
						row.previous_event_hash === expectedPrevious &&
						row.event_hash === expectedHash
					);
				});
			},
		);
	}

	async claimOutbox(workerId: string, limit = 50): Promise<OutboxMessage[]> {
		if (!Number.isInteger(limit) || limit < 1 || limit > 500)
			throw new Error(
				"Outbox claim limit must be an integer between 1 and 500",
			);
		return withCustodyOutboxWorkerPgTransaction(
			this.pool,
			{ workerId, reason: "claim ready custody outbox messages" },
			async (client) => {
				const { rows } = await client.query<{
					outbox_id: string;
					organization_id: string;
					topic: string;
					aggregate_id: string;
					payload: Record<string, unknown>;
					attempts: number;
				}>(
					`SELECT outbox_id,organization_id,topic,aggregate_id,payload,attempts FROM custody_outbox
				 WHERE published_at IS NULL AND available_at <= now()
				   AND (locked_at IS NULL OR locked_at < now() - interval '5 minutes')
				 ORDER BY created_at FOR UPDATE SKIP LOCKED LIMIT $1`,
					[limit],
				);
				for (const row of rows)
					await client.query(
						`UPDATE custody_outbox SET locked_at=now(),locked_by=$1,attempts=attempts+1 WHERE outbox_id=$2`,
						[workerId, row.outbox_id],
					);
				return rows.map((row) => ({
					outboxId: row.outbox_id,
					organizationId: row.organization_id,
					topic: row.topic,
					aggregateId: row.aggregate_id,
					payload: row.payload,
					attempts: row.attempts + 1,
				}));
			},
		);
	}

	async markOutboxPublished(outboxId: string, workerId: string): Promise<void> {
		await withCustodyOutboxWorkerPgTransaction(
			this.pool,
			{ workerId, reason: "mark custody outbox message published" },
			async (client) => {
				await client.query(
					`UPDATE custody_outbox SET published_at=now(),locked_at=NULL,locked_by=NULL
					 WHERE outbox_id=$1 AND locked_by=$2`,
					[outboxId, workerId],
				);
			},
		);
	}

	async markOutboxFailed(
		outboxId: string,
		workerId: string,
		reason: string,
	): Promise<void> {
		await withCustodyOutboxWorkerPgTransaction(
			this.pool,
			{ workerId, reason: "record custody outbox delivery failure" },
			async (client) => {
				await client.query(
					`UPDATE custody_outbox SET locked_at=NULL,locked_by=NULL,last_error=$3,
					 available_at=now() + (LEAST(attempts,10) * interval '30 seconds')
					 WHERE outbox_id=$1 AND locked_by=$2`,
					[outboxId, workerId, reason.slice(0, 1_000)],
				);
			},
		);
	}

	async launchReadiness(
		organizationId: string,
		principalId: string,
		jurisdiction: string,
		required: LaunchEvidenceKind[],
	) {
		return withOrganizationPgTransaction(
			this.pool,
			{ organizationId, principalId },
			async (client) => {
				const { rows } = await client.query<{ kind: LaunchEvidenceKind }>(
					`SELECT DISTINCT kind FROM custody_launch_evidence
			 WHERE organization_id=$1 AND jurisdiction=$2 AND status='accepted'
			 AND unresolved_critical_findings=0 AND unresolved_high_findings=0
			 AND (expires_at IS NULL OR expires_at > now())`,
					[organizationId, jurisdiction],
				);
				const present = new Set(rows.map((row) => row.kind));
				const missing = required.filter((kind) => !present.has(kind));
				const privacy = evaluatePrivacyAssurance(present);
				return {
					ready: false,
					launchEvidenceReady: missing.length === 0,
					readyForLiveLending: false,
					organizationId,
					jurisdiction,
					required,
					missing,
					privacyAssuranceReady: privacy.privacyAssuranceReady,
					missingPrivacyEvidence: privacy.missing,
					realCapitalFundingEnabled: false,
					blockingGates: [
						"REAL_CAPITAL_FUNDING_DISABLED",
						"POSTGRESQL_DOMAIN_COMMAND_AUTHORITY_INCOMPLETE",
						"INDEPENDENT_CONTRACT_AND_LEGAL_AUDITS_REQUIRED",
					],
				};
			},
		);
	}

	async recordLaunchEvidence(input: {
		organizationId: string;
		kind: LaunchEvidenceKind;
		jurisdiction: string;
		artifactHash: string;
		providerId: string;
		issuedAt: string;
		expiresAt?: string;
		signature: string;
		acceptedBy: string;
		unresolvedCriticalFindings: number;
		unresolvedHighFindings: number;
	}): Promise<{ evidenceId: string; status: "pending" }> {
		const issuedAt = Date.parse(input.issuedAt);
		const expiresAt = input.expiresAt ? Date.parse(input.expiresAt) : undefined;
		if (
			!Number.isFinite(issuedAt) ||
			issuedAt > Date.now() + 5 * 60 * 1000 ||
			(expiresAt !== undefined &&
				(!Number.isFinite(expiresAt) ||
					expiresAt <= issuedAt ||
					expiresAt <= Date.now()))
		)
			throw new Error("Launch evidence validity period is invalid");
		if (!/^sha256:[a-f0-9]{64}$/.test(input.artifactHash))
			throw new Error(
				"Launch evidence requires a normalized SHA-256 artifact hash",
			);
		if (
			!Number.isInteger(input.unresolvedCriticalFindings) ||
			!Number.isInteger(input.unresolvedHighFindings) ||
			input.unresolvedCriticalFindings < 0 ||
			input.unresolvedHighFindings < 0
		)
			throw new Error(
				"Unresolved audit finding counts must be non-negative integers",
			);
		const evidenceId = randomUUID();
		return withOrganizationPgTransaction(
			this.pool,
			{
				organizationId: input.organizationId,
				principalId: input.acceptedBy,
			},
			async (client) => {
				const { rows: providers } = await client.query<{
					legal_name: string;
					roles: string[];
					public_key_pem: string;
				}>(
					`SELECT legal_name,roles,public_key_pem FROM custody_providers
				 WHERE provider_id=$1 AND organization_id=$2 AND status='active'
				 AND $3=ANY(jurisdictions)`,
					[input.providerId, input.organizationId, input.jurisdiction],
				);
				const provider = providers[0];
				if (!provider)
					throw new Error("Launch evidence provider is not active");
				if (
					!provider.roles.some((role) =>
						LAUNCH_EVIDENCE_ROLE[input.kind].includes(role),
					)
				)
					throw new Error("Provider lacks authority for this launch evidence");
				const signatureValid = verify(
					null,
					Buffer.from(canonicalLaunchEvidencePayload(input)),
					provider.public_key_pem,
					Buffer.from(input.signature, "base64"),
				);
				if (!signatureValid)
					throw new Error("Launch evidence signature verification failed");
				await client.query(
					`INSERT INTO custody_launch_evidence
				 (evidence_id,organization_id,kind,jurisdiction,artifact_hash,issuer,issuer_provider_id,signature,
				  unresolved_critical_findings,unresolved_high_findings,status,issued_at,expires_at,accepted_by)
				 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,'pending',$11,$12,$13)`,
					[
						evidenceId,
						input.organizationId,
						input.kind,
						input.jurisdiction,
						input.artifactHash,
						provider.legal_name,
						input.providerId,
						input.signature,
						input.unresolvedCriticalFindings,
						input.unresolvedHighFindings,
						input.issuedAt,
						input.expiresAt ?? null,
						input.acceptedBy,
					],
				);
				await this.appendAuditAction(client, {
					organizationId: input.organizationId,
					aggregateType: "launch_evidence",
					aggregateId: evidenceId,
					actionType: "launch-evidence.draft-created",
					principalId: input.acceptedBy,
					payload: {
						kind: input.kind,
						jurisdiction: input.jurisdiction,
						artifactHash: input.artifactHash,
						providerId: input.providerId,
						unresolvedCriticalFindings: input.unresolvedCriticalFindings,
						unresolvedHighFindings: input.unresolvedHighFindings,
					},
				});
				await client.query(
					`INSERT INTO custody_outbox (outbox_id,organization_id,topic,aggregate_id,payload,idempotency_key)
				 VALUES ($1,$2,'custody.launch-evidence.pending',$3,$4,$5)`,
					[
						randomUUID(),
						input.organizationId,
						evidenceId,
						JSON.stringify({
							organizationId: input.organizationId,
							evidenceId,
							kind: input.kind,
						}),
						`launch-evidence-draft:${evidenceId}`,
					],
				);
				return { evidenceId, status: "pending" as const };
			},
		);
	}

	async approveLaunchEvidence(input: {
		evidenceId: string;
		organizationId: string;
		acceptedBySecond: string;
	}): Promise<{ evidenceId: string; status: "accepted" }> {
		return withOrganizationPgTransaction(
			this.pool,
			{
				organizationId: input.organizationId,
				principalId: input.acceptedBySecond,
			},
			async (client) => {
				const { rows } = await client.query<{ evidence_id: string }>(
					`UPDATE custody_launch_evidence
				 SET accepted_by_second=$1,accepted_at=now(),status='accepted'
				 WHERE evidence_id=$2 AND organization_id=$3 AND status='pending'
				   AND accepted_by<>$1
				   AND unresolved_critical_findings=0
				   AND unresolved_high_findings=0
				 RETURNING evidence_id`,
					[input.acceptedBySecond, input.evidenceId, input.organizationId],
				);
				if (rows.length === 0)
					throw new Error(
						"Evidence acceptance requires a distinct second authority, zero unresolved critical/high findings, and a pending record",
					);
				await this.appendAuditAction(client, {
					organizationId: input.organizationId,
					aggregateType: "launch_evidence",
					aggregateId: input.evidenceId,
					actionType: "launch-evidence.accepted",
					principalId: input.acceptedBySecond,
					payload: { status: "accepted" },
				});
				await client.query(
					`INSERT INTO custody_outbox (outbox_id,organization_id,topic,aggregate_id,payload,idempotency_key)
				 VALUES ($1,$2,'custody.launch-evidence.accepted',$3,$4,$5)`,
					[
						randomUUID(),
						input.organizationId,
						input.evidenceId,
						JSON.stringify(input),
						`launch-evidence-accept:${input.evidenceId}`,
					],
				);
				return { evidenceId: input.evidenceId, status: "accepted" as const };
			},
		);
	}
}
