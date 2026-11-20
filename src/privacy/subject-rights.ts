import { createHash, randomUUID } from "node:crypto";
import {
	type Pool,
	type PoolClient,
	withOrganizationPgTransaction,
	withSubjectPgTransaction,
} from "../pg-storage.js";
import { ACCESS_GRANTS_POSTGRES_DDL } from "./access-grants.js";
import { EVIDENCE_VAULT_POSTGRES_DDL } from "./evidence-vault.js";
import { MINIMAL_CLAIMS_POSTGRES_DDL } from "./minimal-claims.js";
import { isPairwiseSubjectReference } from "./subject-reference.js";

export const PRIVACY_REQUEST_TYPES = [
	"access_export",
	"correction",
	"processing_restriction",
	"deletion",
	"consent_withdrawal",
	"automated_decision_explanation",
	"credit_decision_dispute",
] as const;
export type PrivacyRequestType = (typeof PRIVACY_REQUEST_TYPES)[number];

export const PRIVACY_REQUEST_STATUSES = [
	"submitted",
	"identity_verification",
	"in_review",
	"awaiting_subject",
	"fulfilled",
	"partially_fulfilled",
	"denied",
	"withdrawn",
] as const;
export type PrivacyRequestStatus = (typeof PRIVACY_REQUEST_STATUSES)[number];

export type SubjectBinding = {
	bindingId: string;
	organizationId: string;
	subjectRef: string;
	subjectPrincipalId: string;
	verificationClaimId: string;
	authorizationRefHash: string;
	issuedBy: string;
	approvedBy?: string;
	status: "pending" | "active" | "revoked";
	createdAt: string;
	approvedAt?: string;
	revokedAt?: string;
	revokedBy?: string;
};

export type SubjectPrivacyRequest = {
	requestId: string;
	organizationId: string;
	subjectRef: string;
	subjectPrincipalId: string;
	requestType: PrivacyRequestType;
	targetType: "all_records" | "evidence" | "claim" | "decision" | "facility";
	targetRefHash: string;
	detailsEvidenceId?: string;
	status: PrivacyRequestStatus;
	dueAt: string;
	submittedAt: string;
	submittedBy: string;
	assignedTo?: string;
	resolutionCode?: string;
	responseEvidenceId?: string;
	resolvedAt?: string;
	updatedAt: string;
};

export type PrivacyRequestEvent = {
	eventId: string;
	organizationId: string;
	requestId: string;
	subjectPrincipalId: string;
	fromStatus?: PrivacyRequestStatus;
	toStatus: PrivacyRequestStatus;
	actorPrincipalId: string;
	reasonCode: string;
	previousEventHash?: string;
	eventHash: string;
	createdAt: string;
};

export type SubjectDisclosure = {
	receiptId: string;
	evidenceId: string;
	purpose: string;
	operation: string;
	principalId: string;
	legalBasis?: string;
	decidedAt: string;
	receiptHash: string;
};

export type SubjectClaimSummary = {
	claimId: string;
	claimType: string;
	purpose: string;
	issuerId: string;
	issuedAt: string;
	expiresAt: string;
	revoked: boolean;
};

export type SubjectPrivacySnapshot = {
	organizationId: string;
	principalId: string;
	bindings: SubjectBinding[];
	requests: SubjectPrivacyRequest[];
	events: PrivacyRequestEvent[];
	disclosures: SubjectDisclosure[];
	claims: SubjectClaimSummary[];
};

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

function sha256(value: string): string {
	return `sha256:${createHash("sha256").update(value).digest("hex")}`;
}

function assertHash(value: string, field: string): void {
	if (!/^sha256:[a-f0-9]{64}$/.test(value))
		throw new Error(`${field} must be a normalized SHA-256 hash`);
}

function iso(value: string | Date): string {
	return value instanceof Date ? value.toISOString() : value;
}

export const SUBJECT_RIGHTS_POSTGRES_DDL = `
CREATE TABLE IF NOT EXISTS privacy_subject_bindings (
	binding_id UUID PRIMARY KEY,
	organization_id TEXT NOT NULL,
	subject_ref TEXT NOT NULL CHECK (subject_ref ~ '^psr1_[0-9]+_[A-Za-z0-9_-]{43}$'),
	subject_principal_id TEXT NOT NULL,
	verification_claim_id UUID NOT NULL,
	authorization_ref_hash TEXT NOT NULL CHECK (authorization_ref_hash ~ '^sha256:[a-f0-9]{64}$'),
	issued_by TEXT NOT NULL,
	approved_by TEXT,
	status TEXT NOT NULL CHECK (status IN ('pending','active','revoked')),
	created_at TIMESTAMPTZ NOT NULL,
	approved_at TIMESTAMPTZ,
	revoked_at TIMESTAMPTZ,
	revoked_by TEXT,
	CHECK (approved_by IS NULL OR approved_by<>issued_by),
	CHECK (status<>'active' OR (approved_by IS NOT NULL AND approved_at IS NOT NULL)),
	UNIQUE (organization_id,subject_ref,subject_principal_id),
	FOREIGN KEY (organization_id,verification_claim_id,subject_ref)
		REFERENCES privacy_minimal_claims(organization_id,claim_id,subject_ref) ON DELETE RESTRICT
);
CREATE INDEX IF NOT EXISTS privacy_subject_bindings_principal_idx
	ON privacy_subject_bindings (organization_id,subject_principal_id,status);

CREATE TABLE IF NOT EXISTS privacy_subject_requests (
	request_id UUID PRIMARY KEY,
	organization_id TEXT NOT NULL,
	subject_ref TEXT NOT NULL,
	subject_principal_id TEXT NOT NULL,
	request_type TEXT NOT NULL CHECK (request_type IN ('access_export','correction','processing_restriction','deletion','consent_withdrawal','automated_decision_explanation','credit_decision_dispute')),
	target_type TEXT NOT NULL CHECK (target_type IN ('all_records','evidence','claim','decision','facility')),
	target_ref_hash TEXT NOT NULL CHECK (target_ref_hash ~ '^sha256:[a-f0-9]{64}$'),
	details_evidence_id TEXT CHECK (details_evidence_id IS NULL OR details_evidence_id ~ '^ev1_[0-9a-f-]{36}$'),
	status TEXT NOT NULL CHECK (status IN ('submitted','identity_verification','in_review','awaiting_subject','fulfilled','partially_fulfilled','denied','withdrawn')),
	due_at TIMESTAMPTZ NOT NULL,
	submitted_at TIMESTAMPTZ NOT NULL,
	submitted_by TEXT NOT NULL,
	assigned_to TEXT,
	resolution_code TEXT,
	response_evidence_id TEXT CHECK (response_evidence_id IS NULL OR response_evidence_id ~ '^ev1_[0-9a-f-]{36}$'),
	resolved_at TIMESTAMPTZ,
	updated_at TIMESTAMPTZ NOT NULL,
	UNIQUE (organization_id,request_id),
	FOREIGN KEY (organization_id,subject_ref,subject_principal_id)
		REFERENCES privacy_subject_bindings(organization_id,subject_ref,subject_principal_id) ON DELETE RESTRICT
);
CREATE INDEX IF NOT EXISTS privacy_subject_requests_subject_idx
	ON privacy_subject_requests (organization_id,subject_principal_id,submitted_at DESC);
CREATE INDEX IF NOT EXISTS privacy_subject_requests_due_idx
	ON privacy_subject_requests (organization_id,status,due_at);

CREATE TABLE IF NOT EXISTS privacy_subject_request_events (
	event_id UUID PRIMARY KEY,
	organization_id TEXT NOT NULL,
	request_id UUID NOT NULL,
	subject_principal_id TEXT NOT NULL,
	from_status TEXT CHECK (from_status IS NULL OR from_status IN ('submitted','identity_verification','in_review','awaiting_subject','fulfilled','partially_fulfilled','denied','withdrawn')),
	to_status TEXT NOT NULL CHECK (to_status IN ('submitted','identity_verification','in_review','awaiting_subject','fulfilled','partially_fulfilled','denied','withdrawn')),
	actor_principal_id TEXT NOT NULL,
	reason_code TEXT NOT NULL,
	previous_event_hash TEXT,
	event_hash TEXT NOT NULL UNIQUE,
	created_at TIMESTAMPTZ NOT NULL,
	FOREIGN KEY (organization_id,request_id)
		REFERENCES privacy_subject_requests(organization_id,request_id) ON DELETE RESTRICT
);
CREATE INDEX IF NOT EXISTS privacy_subject_request_events_request_idx
	ON privacy_subject_request_events (organization_id,request_id,created_at);

DROP TRIGGER IF EXISTS privacy_subject_events_immutable ON privacy_subject_request_events;
ALTER TABLE privacy_subject_request_events
	ADD COLUMN IF NOT EXISTS subject_principal_id TEXT;
UPDATE privacy_subject_request_events AS event
	SET subject_principal_id=request.subject_principal_id
	FROM privacy_subject_requests AS request
	WHERE event.subject_principal_id IS NULL AND event.request_id=request.request_id;
DO $privacy_subject_event_migration$
BEGIN
	IF EXISTS (
		SELECT 1 FROM privacy_subject_request_events WHERE subject_principal_id IS NULL
	) THEN
		RAISE EXCEPTION 'subject RLS migration refused: request event lacks subject principal';
	END IF;
END $privacy_subject_event_migration$;
ALTER TABLE privacy_subject_request_events
	ALTER COLUMN subject_principal_id SET NOT NULL;
CREATE INDEX IF NOT EXISTS privacy_subject_request_events_subject_idx
	ON privacy_subject_request_events (organization_id,subject_principal_id,created_at);

CREATE OR REPLACE FUNCTION privacy_protect_subject_binding()
RETURNS trigger AS $$
BEGIN
	IF NEW.organization_id IS DISTINCT FROM OLD.organization_id
		OR NEW.subject_ref IS DISTINCT FROM OLD.subject_ref
		OR NEW.subject_principal_id IS DISTINCT FROM OLD.subject_principal_id
		OR NEW.verification_claim_id IS DISTINCT FROM OLD.verification_claim_id
		OR NEW.authorization_ref_hash IS DISTINCT FROM OLD.authorization_ref_hash
		OR NEW.issued_by IS DISTINCT FROM OLD.issued_by
		OR NEW.created_at IS DISTINCT FROM OLD.created_at
	THEN
		RAISE EXCEPTION 'verified subject binding scope is immutable';
	END IF;
	IF NOT (
		NEW.status=OLD.status
		OR (OLD.status='pending' AND NEW.status IN ('active','revoked'))
		OR (OLD.status='active' AND NEW.status='revoked')
	) THEN
		RAISE EXCEPTION 'invalid subject binding status transition';
	END IF;
	IF OLD.approved_by IS NOT NULL AND (
		NEW.approved_by IS DISTINCT FROM OLD.approved_by
		OR NEW.approved_at IS DISTINCT FROM OLD.approved_at
	) THEN
		RAISE EXCEPTION 'subject binding approval evidence is immutable';
	END IF;
	RETURN NEW;
END; $$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS privacy_subject_binding_scope_immutable ON privacy_subject_bindings;
CREATE TRIGGER privacy_subject_binding_scope_immutable
	BEFORE UPDATE ON privacy_subject_bindings
	FOR EACH ROW EXECUTE FUNCTION privacy_protect_subject_binding();

CREATE OR REPLACE FUNCTION privacy_protect_subject_request_scope()
RETURNS trigger AS $$
BEGIN
	IF NEW.organization_id IS DISTINCT FROM OLD.organization_id
		OR NEW.subject_ref IS DISTINCT FROM OLD.subject_ref
		OR NEW.subject_principal_id IS DISTINCT FROM OLD.subject_principal_id
		OR NEW.request_type IS DISTINCT FROM OLD.request_type
		OR NEW.target_type IS DISTINCT FROM OLD.target_type
		OR NEW.target_ref_hash IS DISTINCT FROM OLD.target_ref_hash
		OR NEW.details_evidence_id IS DISTINCT FROM OLD.details_evidence_id
		OR NEW.submitted_at IS DISTINCT FROM OLD.submitted_at
		OR NEW.submitted_by IS DISTINCT FROM OLD.submitted_by
	THEN
		RAISE EXCEPTION 'privacy request subject and scope are immutable';
	END IF;
	RETURN NEW;
END; $$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS privacy_subject_request_scope_immutable ON privacy_subject_requests;
CREATE TRIGGER privacy_subject_request_scope_immutable
	BEFORE UPDATE ON privacy_subject_requests
	FOR EACH ROW EXECUTE FUNCTION privacy_protect_subject_request_scope();

CREATE OR REPLACE FUNCTION privacy_reject_subject_audit_mutation()
RETURNS trigger AS $$
BEGIN
	RAISE EXCEPTION 'privacy subject audit records are append-only';
END; $$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS privacy_subject_events_immutable ON privacy_subject_request_events;
CREATE TRIGGER privacy_subject_events_immutable
	BEFORE UPDATE OR DELETE ON privacy_subject_request_events
	FOR EACH ROW EXECUTE FUNCTION privacy_reject_subject_audit_mutation();
DROP TRIGGER IF EXISTS privacy_subject_bindings_no_delete ON privacy_subject_bindings;
CREATE TRIGGER privacy_subject_bindings_no_delete
	BEFORE DELETE ON privacy_subject_bindings
	FOR EACH ROW EXECUTE FUNCTION privacy_reject_subject_audit_mutation();
DROP TRIGGER IF EXISTS privacy_subject_requests_no_delete ON privacy_subject_requests;
CREATE TRIGGER privacy_subject_requests_no_delete
	BEFORE DELETE ON privacy_subject_requests
	FOR EACH ROW EXECUTE FUNCTION privacy_reject_subject_audit_mutation();

DO $privacy_subject_rls$
DECLARE target_table TEXT;
BEGIN
	FOREACH target_table IN ARRAY ARRAY['privacy_subject_bindings','privacy_subject_requests','privacy_subject_request_events'] LOOP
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
END $privacy_subject_rls$;

DO $privacy_subject_scope_rls$
DECLARE target_table TEXT;
BEGIN
	FOREACH target_table IN ARRAY ARRAY['privacy_subject_bindings','privacy_subject_requests','privacy_subject_request_events'] LOOP
		EXECUTE format('DROP POLICY IF EXISTS privacy_org_isolation ON %I',target_table);
		EXECUTE format(
			'CREATE POLICY privacy_org_isolation ON %I '
			|| 'USING (organization_id=NULLIF(current_setting(''app.organization_id'',true),'''') '
			|| 'AND NULLIF(current_setting(''app.principal_id'',true),'''') IS NOT NULL '
			|| 'AND (NULLIF(current_setting(''app.subject_principal_id'',true),'''') IS NULL '
			|| 'OR (current_setting(''app.session_mode'',true)=''subject'' '
			|| 'AND subject_principal_id=current_setting(''app.subject_principal_id'',true) '
			|| 'AND subject_principal_id=current_setting(''app.principal_id'',true)))) '
			|| 'WITH CHECK (organization_id=NULLIF(current_setting(''app.organization_id'',true),'''') '
			|| 'AND NULLIF(current_setting(''app.principal_id'',true),'''') IS NOT NULL '
			|| 'AND (NULLIF(current_setting(''app.subject_principal_id'',true),'''') IS NULL '
			|| 'OR (current_setting(''app.session_mode'',true)=''subject'' '
			|| 'AND subject_principal_id=current_setting(''app.subject_principal_id'',true) '
			|| 'AND subject_principal_id=current_setting(''app.principal_id'',true))))',
			target_table
		);
	END LOOP;
END $privacy_subject_scope_rls$;
`;

type BindingRow = {
	binding_id: string;
	organization_id: string;
	subject_ref: string;
	subject_principal_id: string;
	verification_claim_id: string;
	authorization_ref_hash: string;
	issued_by: string;
	approved_by: string | null;
	status: SubjectBinding["status"];
	created_at: string | Date;
	approved_at: string | Date | null;
	revoked_at: string | Date | null;
	revoked_by: string | null;
};

type RequestRow = {
	request_id: string;
	organization_id: string;
	subject_ref: string;
	subject_principal_id: string;
	request_type: PrivacyRequestType;
	target_type: SubjectPrivacyRequest["targetType"];
	target_ref_hash: string;
	details_evidence_id: string | null;
	status: PrivacyRequestStatus;
	due_at: string | Date;
	submitted_at: string | Date;
	submitted_by: string;
	assigned_to: string | null;
	resolution_code: string | null;
	response_evidence_id: string | null;
	resolved_at: string | Date | null;
	updated_at: string | Date;
};

type EventRow = {
	event_id: string;
	organization_id: string;
	request_id: string;
	subject_principal_id: string;
	from_status: PrivacyRequestStatus | null;
	to_status: PrivacyRequestStatus;
	actor_principal_id: string;
	reason_code: string;
	previous_event_hash: string | null;
	event_hash: string;
	created_at: string | Date;
};

function rowToBinding(row: BindingRow): SubjectBinding {
	return {
		bindingId: row.binding_id,
		organizationId: row.organization_id,
		subjectRef: row.subject_ref,
		subjectPrincipalId: row.subject_principal_id,
		verificationClaimId: row.verification_claim_id,
		authorizationRefHash: row.authorization_ref_hash,
		issuedBy: row.issued_by,
		approvedBy: row.approved_by ?? undefined,
		status: row.status,
		createdAt: iso(row.created_at),
		approvedAt: row.approved_at ? iso(row.approved_at) : undefined,
		revokedAt: row.revoked_at ? iso(row.revoked_at) : undefined,
		revokedBy: row.revoked_by ?? undefined,
	};
}

function rowToRequest(row: RequestRow): SubjectPrivacyRequest {
	return {
		requestId: row.request_id,
		organizationId: row.organization_id,
		subjectRef: row.subject_ref,
		subjectPrincipalId: row.subject_principal_id,
		requestType: row.request_type,
		targetType: row.target_type,
		targetRefHash: row.target_ref_hash,
		detailsEvidenceId: row.details_evidence_id ?? undefined,
		status: row.status,
		dueAt: iso(row.due_at),
		submittedAt: iso(row.submitted_at),
		submittedBy: row.submitted_by,
		assignedTo: row.assigned_to ?? undefined,
		resolutionCode: row.resolution_code ?? undefined,
		responseEvidenceId: row.response_evidence_id ?? undefined,
		resolvedAt: row.resolved_at ? iso(row.resolved_at) : undefined,
		updatedAt: iso(row.updated_at),
	};
}

function rowToEvent(row: EventRow): PrivacyRequestEvent {
	return {
		eventId: row.event_id,
		organizationId: row.organization_id,
		requestId: row.request_id,
		subjectPrincipalId: row.subject_principal_id,
		fromStatus: row.from_status ?? undefined,
		toStatus: row.to_status,
		actorPrincipalId: row.actor_principal_id,
		reasonCode: row.reason_code,
		previousEventHash: row.previous_event_hash ?? undefined,
		eventHash: row.event_hash,
		createdAt: iso(row.created_at),
	};
}

const OPERATOR_TRANSITIONS: Record<
	PrivacyRequestStatus,
	PrivacyRequestStatus[]
> = {
	submitted: ["identity_verification", "in_review", "denied"],
	identity_verification: ["in_review", "awaiting_subject", "denied"],
	in_review: ["awaiting_subject", "fulfilled", "partially_fulfilled", "denied"],
	awaiting_subject: ["in_review", "fulfilled", "partially_fulfilled", "denied"],
	fulfilled: [],
	partially_fulfilled: [],
	denied: [],
	withdrawn: [],
};

export class PostgresSubjectRightsRepository {
	constructor(private readonly pool: Pool) {}

	async initialize(): Promise<void> {
		await this.pool.query(EVIDENCE_VAULT_POSTGRES_DDL);
		await this.pool.query(ACCESS_GRANTS_POSTGRES_DDL);
		await this.pool.query(MINIMAL_CLAIMS_POSTGRES_DDL);
		await this.pool.query(SUBJECT_RIGHTS_POSTGRES_DDL);
	}

	async createBinding(input: {
		organizationId: string;
		subjectRef: string;
		subjectPrincipalId: string;
		verificationClaimId: string;
		authorizationRefHash: string;
		issuedBy: string;
	}): Promise<SubjectBinding> {
		if (!isPairwiseSubjectReference(input.subjectRef))
			throw new Error("Subject binding requires a pairwise reference");
		assertHash(input.authorizationRefHash, "authorizationRefHash");
		if (
			![input.organizationId, input.subjectPrincipalId, input.issuedBy].every(
				(value) => value.trim(),
			)
		)
			throw new Error("Subject binding identities are required");
		return withOrganizationPgTransaction(
			this.pool,
			{ organizationId: input.organizationId, principalId: input.issuedBy },
			async (client) => {
				const { rows } = await client.query<BindingRow>(
					`INSERT INTO privacy_subject_bindings
					 (binding_id,organization_id,subject_ref,subject_principal_id,verification_claim_id,
					  authorization_ref_hash,issued_by,status,created_at)
					 VALUES ($1,$2,$3,$4,$5,$6,$7,'pending',$8) RETURNING *`,
					[
						randomUUID(),
						input.organizationId,
						input.subjectRef,
						input.subjectPrincipalId,
						input.verificationClaimId,
						input.authorizationRefHash,
						input.issuedBy,
						new Date().toISOString(),
					],
				);
				return rowToBinding(rows[0]);
			},
		);
	}

	async approveBinding(input: {
		organizationId: string;
		bindingId: string;
		approvedBy: string;
	}): Promise<SubjectBinding> {
		return withOrganizationPgTransaction(
			this.pool,
			{ organizationId: input.organizationId, principalId: input.approvedBy },
			async (client) => {
				const { rows } = await client.query<BindingRow>(
					`UPDATE privacy_subject_bindings
					 SET status='active',approved_by=$1,approved_at=now()
					 WHERE binding_id=$2 AND organization_id=$3 AND status='pending' AND issued_by<>$1
					 RETURNING *`,
					[input.approvedBy, input.bindingId, input.organizationId],
				);
				if (!rows[0])
					throw new Error("Subject binding requires an independent approver");
				return rowToBinding(rows[0]);
			},
		);
	}

	async activeBindings(
		organizationId: string,
		principalId: string,
	): Promise<SubjectBinding[]> {
		return withSubjectPgTransaction(
			this.pool,
			{ organizationId, principalId, subjectPrincipalId: principalId },
			async (client) => {
				const { rows } = await client.query<BindingRow>(
					`SELECT * FROM privacy_subject_bindings
					 WHERE organization_id=$1 AND subject_principal_id=$2 AND status='active'
					 ORDER BY created_at`,
					[organizationId, principalId],
				);
				return rows.map(rowToBinding);
			},
		);
	}

	private async appendEvent(
		client: PoolClient,
		input: {
			organizationId: string;
			requestId: string;
			subjectPrincipalId: string;
			fromStatus?: PrivacyRequestStatus;
			toStatus: PrivacyRequestStatus;
			actorPrincipalId: string;
			reasonCode: string;
		},
	): Promise<PrivacyRequestEvent> {
		const { rows: prior } = await client.query<{ event_hash: string }>(
			`SELECT event_hash FROM privacy_subject_request_events
			 WHERE organization_id=$1 AND request_id=$2
			 ORDER BY created_at DESC,event_id DESC LIMIT 1 FOR UPDATE`,
			[input.organizationId, input.requestId],
		);
		const eventId = randomUUID();
		const createdAt = new Date().toISOString();
		const previousEventHash = prior[0]?.event_hash;
		const eventHash = sha256(
			stable({
				eventId,
				...input,
				previousEventHash: previousEventHash ?? null,
				createdAt,
			}),
		);
		const { rows } = await client.query<EventRow>(
			`INSERT INTO privacy_subject_request_events
			 (event_id,organization_id,request_id,subject_principal_id,from_status,to_status,actor_principal_id,
			  reason_code,previous_event_hash,event_hash,created_at)
			 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) RETURNING *`,
			[
				eventId,
				input.organizationId,
				input.requestId,
				input.subjectPrincipalId,
				input.fromStatus ?? null,
				input.toStatus,
				input.actorPrincipalId,
				input.reasonCode,
				previousEventHash ?? null,
				eventHash,
				createdAt,
			],
		);
		return rowToEvent(rows[0]);
	}

	async submitRequest(input: {
		organizationId: string;
		subjectRef: string;
		subjectPrincipalId: string;
		requestType: PrivacyRequestType;
		targetType: SubjectPrivacyRequest["targetType"];
		targetRefHash: string;
		detailsEvidenceId?: string;
	}): Promise<SubjectPrivacyRequest> {
		assertHash(input.targetRefHash, "targetRefHash");
		return withSubjectPgTransaction(
			this.pool,
			{
				organizationId: input.organizationId,
				principalId: input.subjectPrincipalId,
				subjectPrincipalId: input.subjectPrincipalId,
			},
			async (client) => {
				const { rows: bindings } = await client.query<{ binding_id: string }>(
					`SELECT binding_id FROM privacy_subject_bindings
					 WHERE organization_id=$1 AND subject_ref=$2 AND subject_principal_id=$3 AND status='active'`,
					[input.organizationId, input.subjectRef, input.subjectPrincipalId],
				);
				if (!bindings[0])
					throw new Error("No active verified subject binding exists");
				const requestId = randomUUID();
				const submittedAt = new Date().toISOString();
				const dueAt = new Date(Date.now() + 30 * 86_400_000).toISOString();
				const { rows } = await client.query<RequestRow>(
					`INSERT INTO privacy_subject_requests
					 (request_id,organization_id,subject_ref,subject_principal_id,request_type,target_type,
					  target_ref_hash,details_evidence_id,status,due_at,submitted_at,submitted_by,updated_at)
					 VALUES ($1,$2,$3,$4,$5,$6,$7,$8,'submitted',$9,$10,$4,$10) RETURNING *`,
					[
						requestId,
						input.organizationId,
						input.subjectRef,
						input.subjectPrincipalId,
						input.requestType,
						input.targetType,
						input.targetRefHash,
						input.detailsEvidenceId ?? null,
						dueAt,
						submittedAt,
					],
				);
				await this.appendEvent(client, {
					organizationId: input.organizationId,
					requestId,
					subjectPrincipalId: input.subjectPrincipalId,
					toStatus: "submitted",
					actorPrincipalId: input.subjectPrincipalId,
					reasonCode: "SUBJECT_REQUEST_SUBMITTED",
				});
				return rowToRequest(rows[0]);
			},
		);
	}

	async withdrawRequest(input: {
		organizationId: string;
		requestId: string;
		subjectPrincipalId: string;
	}): Promise<boolean> {
		return withSubjectPgTransaction(
			this.pool,
			{
				organizationId: input.organizationId,
				principalId: input.subjectPrincipalId,
				subjectPrincipalId: input.subjectPrincipalId,
			},
			async (client) => {
				const { rows: currentRows } = await client.query<{
					status: PrivacyRequestStatus;
				}>(
					`SELECT status FROM privacy_subject_requests
					 WHERE request_id=$1 AND organization_id=$2 AND subject_principal_id=$3
					 FOR UPDATE`,
					[input.requestId, input.organizationId, input.subjectPrincipalId],
				);
				const currentStatus = currentRows[0]?.status;
				if (
					!currentStatus ||
					![
						"submitted",
						"identity_verification",
						"in_review",
						"awaiting_subject",
					].includes(currentStatus)
				)
					return false;
				const { rows } = await client.query<{
					request_id: string;
					status: PrivacyRequestStatus;
				}>(
					`UPDATE privacy_subject_requests SET status='withdrawn',updated_at=now()
					 WHERE request_id=$1 AND organization_id=$2 AND subject_principal_id=$3
					   AND status IN ('submitted','identity_verification','in_review','awaiting_subject')
					 RETURNING request_id,status`,
					[input.requestId, input.organizationId, input.subjectPrincipalId],
				);
				if (!rows[0]) return false;
				await this.appendEvent(client, {
					organizationId: input.organizationId,
					requestId: input.requestId,
					subjectPrincipalId: input.subjectPrincipalId,
					fromStatus: currentStatus,
					toStatus: "withdrawn",
					actorPrincipalId: input.subjectPrincipalId,
					reasonCode: "SUBJECT_REQUEST_WITHDRAWN",
				});
				return true;
			},
		);
	}

	async transitionRequest(input: {
		organizationId: string;
		requestId: string;
		toStatus: PrivacyRequestStatus;
		operatorPrincipalId: string;
		reasonCode: string;
		responseEvidenceId?: string;
	}): Promise<SubjectPrivacyRequest> {
		if (!input.reasonCode.trim())
			throw new Error("Transition reason is required");
		return withOrganizationPgTransaction(
			this.pool,
			{
				organizationId: input.organizationId,
				principalId: input.operatorPrincipalId,
			},
			async (client) => {
				const { rows: currentRows } = await client.query<RequestRow>(
					`SELECT * FROM privacy_subject_requests
					 WHERE request_id=$1 AND organization_id=$2 FOR UPDATE`,
					[input.requestId, input.organizationId],
				);
				const current = currentRows[0];
				if (!current) throw new Error("Privacy request was not found");
				if (!OPERATOR_TRANSITIONS[current.status].includes(input.toStatus))
					throw new Error("Invalid privacy request transition");
				const terminal = [
					"fulfilled",
					"partially_fulfilled",
					"denied",
				].includes(input.toStatus);
				if (terminal && !input.responseEvidenceId)
					throw new Error(
						"Terminal privacy decisions require response evidence",
					);
				const { rows } = await client.query<RequestRow>(
					`UPDATE privacy_subject_requests
					 SET status=$1,assigned_to=$2,resolution_code=$3,response_evidence_id=$4,
					     resolved_at=CASE WHEN $5 THEN now() ELSE NULL END,updated_at=now()
					 WHERE request_id=$6 AND organization_id=$7 RETURNING *`,
					[
						input.toStatus,
						input.operatorPrincipalId,
						input.reasonCode,
						input.responseEvidenceId ?? null,
						terminal,
						input.requestId,
						input.organizationId,
					],
				);
				await this.appendEvent(client, {
					organizationId: input.organizationId,
					requestId: input.requestId,
					subjectPrincipalId: current.subject_principal_id,
					fromStatus: current.status,
					toStatus: input.toStatus,
					actorPrincipalId: input.operatorPrincipalId,
					reasonCode: input.reasonCode,
				});
				return rowToRequest(rows[0]);
			},
		);
	}

	async snapshot(
		organizationId: string,
		principalId: string,
	): Promise<SubjectPrivacySnapshot> {
		return withSubjectPgTransaction(
			this.pool,
			{ organizationId, principalId, subjectPrincipalId: principalId },
			async (client) => {
				const { rows: bindingRows } = await client.query<BindingRow>(
					`SELECT * FROM privacy_subject_bindings
					 WHERE organization_id=$1 AND subject_principal_id=$2 AND status='active'
					 ORDER BY created_at`,
					[organizationId, principalId],
				);
				const bindings = bindingRows.map(rowToBinding);
				const refs = bindings.map((binding) => binding.subjectRef);
				if (refs.length === 0)
					return {
						organizationId,
						principalId,
						bindings: [],
						requests: [],
						events: [],
						disclosures: [],
						claims: [],
					};
				const { rows: requestRows } = await client.query<RequestRow>(
					`SELECT * FROM privacy_subject_requests
					 WHERE organization_id=$1 AND subject_principal_id=$2 AND subject_ref=ANY($3)
					 ORDER BY submitted_at DESC`,
					[organizationId, principalId, refs],
				);
				const requestIds = requestRows.map((row) => row.request_id);
				const eventRows =
					requestIds.length === 0
						? []
						: (
								await client.query<EventRow>(
									`SELECT * FROM privacy_subject_request_events
									 WHERE organization_id=$1 AND request_id=ANY($2)
									 ORDER BY created_at`,
									[organizationId, requestIds],
								)
							).rows;
				let disclosures: SubjectDisclosure[] = [];
				let claims: SubjectClaimSummary[] = [];
				{
					const result = await client.query<{
						receipt_id: string;
						evidence_id: string;
						purpose: string;
						operation: string;
						principal_id: string;
						legal_basis: string | null;
						decided_at: string | Date;
						receipt_hash: string;
					}>(
						`SELECT receipt.receipt_id,evidence.evidence_id,receipt.purpose,receipt.operation,
						        receipt.principal_id,receipt.legal_basis,receipt.decided_at,receipt.receipt_hash
						 FROM privacy_access_receipts AS receipt
						 JOIN privacy_evidence_objects AS evidence
						   ON evidence.organization_id=receipt.organization_id AND evidence.evidence_id=receipt.resource_id
						 WHERE receipt.organization_id=$1 AND evidence.subject_ref=ANY($2) AND receipt.decision='allow'
						 ORDER BY receipt.decided_at DESC LIMIT 200`,
						[organizationId, refs],
					);
					disclosures = result.rows.map((row) => ({
						receiptId: row.receipt_id,
						evidenceId: row.evidence_id,
						purpose: row.purpose,
						operation: row.operation,
						principalId: row.principal_id,
						legalBasis: row.legal_basis ?? undefined,
						decidedAt: iso(row.decided_at),
						receiptHash: row.receipt_hash,
					}));
				}
				{
					const result = await client.query<{
						claim_id: string;
						claim_type: string;
						purpose: string;
						issuer_id: string;
						issued_at: string | Date;
						expires_at: string | Date;
						revoked: boolean;
					}>(
						`SELECT claim.claim_id,claim.claim_type,claim.purpose,claim.issuer_id,
						        claim.issued_at,claim.expires_at,(revocation.claim_id IS NOT NULL) AS revoked
						 FROM privacy_minimal_claims AS claim
						 LEFT JOIN privacy_minimal_claim_revocations AS revocation
						   ON revocation.organization_id=claim.organization_id AND revocation.claim_id=claim.claim_id
						 WHERE claim.organization_id=$1 AND claim.subject_ref=ANY($2)
						 ORDER BY claim.issued_at DESC LIMIT 200`,
						[organizationId, refs],
					);
					claims = result.rows.map((row) => ({
						claimId: row.claim_id,
						claimType: row.claim_type,
						purpose: row.purpose,
						issuerId: row.issuer_id,
						issuedAt: iso(row.issued_at),
						expiresAt: iso(row.expires_at),
						revoked: row.revoked,
					}));
				}
				return {
					organizationId,
					principalId,
					bindings,
					requests: requestRows.map(rowToRequest),
					events: eventRows.map(rowToEvent),
					disclosures,
					claims,
				};
			},
		);
	}
}
