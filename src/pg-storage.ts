/**
 * PostgreSQL storage adapter.
 *
 * Activated when DATABASE_URL is set.  The schema is created on first use
 * (CREATE TABLE IF NOT EXISTS), so no migration runner is required for initial
 * deployment.
 *
 * When DATABASE_URL is absent the module is never imported — file-backed stores
 * remain active for dev/single-node deployments.
 *
 * Usage:
 *   const pg = await getPgStorage();
 *   if (pg) { ... use pg ... } else { /* fall back to file store *\/ }
 */

import { logger } from "./logger.js";
import { RETENTION_SCHEDULES } from "./privacy/retention-policy.js";
import { getErrorMessage } from "./utils/errors.js";

/** How long security records (the authentication audit) are kept. */
export const SECURITY_RECORD_DAYS =
	RETENTION_SCHEDULES.security_receipts.defaultDays;

export type PoolClient = {
	query<R = unknown>(text: string, values?: unknown[]): Promise<{ rows: R[] }>;
	release(): void;
};

export type Pool = {
	connect(): Promise<PoolClient>;
	query<R = unknown>(text: string, values?: unknown[]): Promise<{ rows: R[] }>;
	end(): Promise<void>;
};

export type PostgresRuntimeRole = {
	roleName: string;
	superuser: boolean;
	bypassRls: boolean;
};

export type OrganizationPgContext = {
	organizationId: string;
	principalId: string;
};

export type PrincipalPgContext = {
	principalId: string;
};

export type CustodyOutboxWorkerPgContext = {
	workerId: string;
	reason: string;
};

export type PrivatePaymentOutboxWorkerPgContext = {
	workerId: string;
	reason: string;
};

export type SubjectPgContext = OrganizationPgContext & {
	subjectPrincipalId: string;
};

function pgSessionIdentity(label: string, value: string): string {
	const normalized = value.trim();
	if (!normalized || normalized.length > 256 || normalized.includes("\0")) {
		throw new Error(`${label} must be a non-empty PostgreSQL session identity`);
	}
	return normalized;
}

/**
 * Tenant RLS is not a security boundary when the application connects as a
 * PostgreSQL superuser or a role with BYPASSRLS. Production startup must call
 * this before accepting traffic.
 */
export async function assertPostgresRuntimeRoleSafe(
	pool: Pool,
): Promise<PostgresRuntimeRole> {
	const result = await pool.query<{
		rolname: string;
		rolsuper: boolean;
		rolbypassrls: boolean;
	}>(
		`SELECT rolname,rolsuper,rolbypassrls
		 FROM pg_roles WHERE rolname=current_user`,
	);
	const role = result.rows[0];
	if (!role) throw new Error("Unable to inspect PostgreSQL runtime role");
	if (role.rolsuper || role.rolbypassrls)
		throw new Error(
			`Unsafe PostgreSQL runtime role '${role.rolname}': application roles must be NOSUPERUSER and NOBYPASSRLS`,
		);
	return {
		roleName: role.rolname,
		superuser: role.rolsuper,
		bypassRls: role.rolbypassrls,
	};
}

async function withPgTransaction<T>(
	pool: Pool,
	bindSession: (client: PoolClient) => Promise<void>,
	fn: (client: PoolClient) => Promise<T>,
): Promise<T> {
	const client = await pool.connect();
	let transactionStarted = false;
	try {
		await client.query("BEGIN");
		transactionStarted = true;
		// FORCE ROW LEVEL SECURITY protects table owners; explicitly enabling it
		// here also prevents a connection-level setting from weakening a request.
		await client.query("SET LOCAL row_security = on");
		await bindSession(client);
		const result = await fn(client);
		await client.query("COMMIT");
		return result;
	} catch (error) {
		if (transactionStarted)
			await client.query("ROLLBACK").catch(() => undefined);
		throw error;
	} finally {
		client.release();
	}
}

/**
 * Run tenant-owned PostgreSQL work with transaction-local RLS identity.
 * Callers receive only the bound client so domain code cannot accidentally
 * escape to an unscoped pool query midway through a command.
 */
export async function withOrganizationPgTransaction<T>(
	pool: Pool,
	context: OrganizationPgContext,
	fn: (client: PoolClient) => Promise<T>,
): Promise<T> {
	const organizationId = pgSessionIdentity(
		"organizationId",
		context.organizationId,
	);
	const principalId = pgSessionIdentity("principalId", context.principalId);
	return withPgTransaction(
		pool,
		async (client) => {
			await client.query(
				`SELECT
				 set_config('app.organization_id',$1,true),
				 set_config('app.principal_id',$2,true),
				 set_config('app.system_worker','',true),
				 set_config('app.worker_reason','',true),
				 set_config('app.subject_principal_id','',true),
				 set_config('app.session_mode','organization',true)`,
				[organizationId, principalId],
			);
		},
		fn,
	);
}

/**
 * Principal-scoped discovery for resources the authenticated principal owns.
 * RLS policies must explicitly opt into `session_mode=principal`; this helper
 * is not a cross-tenant administrator capability.
 */
export async function withPrincipalPgTransaction<T>(
	pool: Pool,
	context: PrincipalPgContext,
	fn: (client: PoolClient) => Promise<T>,
): Promise<T> {
	const principalId = pgSessionIdentity("principalId", context.principalId);
	return withPgTransaction(
		pool,
		async (client) => {
			await client.query(
				`SELECT
				 set_config('app.organization_id','',true),
				 set_config('app.principal_id',$1,true),
				 set_config('app.system_worker','',true),
				 set_config('app.worker_reason','',true),
				 set_config('app.subject_principal_id','',true),
				 set_config('app.session_mode','principal',true)`,
				[principalId],
			);
		},
		fn,
	);
}

/** Subject-facing reads and rights commands are constrained below tenant RLS. */
export async function withSubjectPgTransaction<T>(
	pool: Pool,
	context: SubjectPgContext,
	fn: (client: PoolClient) => Promise<T>,
): Promise<T> {
	const organizationId = pgSessionIdentity(
		"organizationId",
		context.organizationId,
	);
	const principalId = pgSessionIdentity("principalId", context.principalId);
	const subjectPrincipalId = pgSessionIdentity(
		"subjectPrincipalId",
		context.subjectPrincipalId,
	);
	if (subjectPrincipalId !== principalId)
		throw new Error(
			"Subject session principal must match the verified subject",
		);
	return withPgTransaction(
		pool,
		async (client) => {
			await client.query(
				`SELECT
				 set_config('app.organization_id',$1,true),
				 set_config('app.principal_id',$2,true),
				 set_config('app.system_worker','',true),
				 set_config('app.worker_reason','',true),
				 set_config('app.subject_principal_id',$2,true),
				 set_config('app.session_mode','subject',true)`,
				[organizationId, principalId],
			);
		},
		fn,
	);
}

/**
 * Narrow RLS capability for the custody outbox dispatcher. It intentionally
 * cannot be used as a general system/admin bypass.
 */
export async function withCustodyOutboxWorkerPgTransaction<T>(
	pool: Pool,
	context: CustodyOutboxWorkerPgContext,
	fn: (client: PoolClient) => Promise<T>,
): Promise<T> {
	const workerId = pgSessionIdentity("workerId", context.workerId);
	const reason = pgSessionIdentity("reason", context.reason);
	return withPgTransaction(
		pool,
		async (client) => {
			await client.query(
				`SELECT
				 set_config('app.organization_id','',true),
				 set_config('app.principal_id',$1,true),
				 set_config('app.system_worker','custody_outbox',true),
				 set_config('app.worker_reason',$2,true),
				 set_config('app.subject_principal_id','',true),
				 set_config('app.session_mode','system',true)`,
				[workerId, reason],
			);
		},
		fn,
	);
}

/** Narrow cross-tenant capability for dispatching private-payment outbox rows. */
export async function withPrivatePaymentOutboxWorkerPgTransaction<T>(
	pool: Pool,
	context: PrivatePaymentOutboxWorkerPgContext,
	fn: (client: PoolClient) => Promise<T>,
): Promise<T> {
	const workerId = pgSessionIdentity("workerId", context.workerId);
	const reason = pgSessionIdentity("reason", context.reason);
	return withPgTransaction(
		pool,
		async (client) => {
			await client.query(
				`SELECT
				 set_config('app.organization_id','',true),
				 set_config('app.principal_id',$1,true),
				 set_config('app.system_worker','private_payment_outbox',true),
				 set_config('app.worker_reason',$2,true),
				 set_config('app.subject_principal_id','',true),
				 set_config('app.session_mode','system',true)`,
				[workerId, reason],
			);
		},
		fn,
	);
}

// ─── Schema ───────────────────────────────────────────────────────────────────

const DDL = `
CREATE TABLE IF NOT EXISTS rep_users (
  api_key               TEXT PRIMARY KEY,
  api_key_hash          TEXT,
  api_key_ciphertext    TEXT,
  id                    TEXT NOT NULL,
  email                 TEXT,
  wallet_address        TEXT,
  privy_user_id         TEXT,
  auth_method           TEXT NOT NULL DEFAULT 'email',
  plan                  TEXT NOT NULL DEFAULT 'free',
  reads_used            INTEGER NOT NULL DEFAULT 0,
  writes_used           INTEGER NOT NULL DEFAULT 0,
  billing_cycle_start   TEXT NOT NULL,
  credits_cents         INTEGER NOT NULL DEFAULT 0,
  stripe_customer_id    TEXT,
  stripe_subscription_id TEXT,
  created_at            TEXT NOT NULL,
  email_verified        BOOLEAN NOT NULL DEFAULT FALSE,
  email_verify_token_hash TEXT,
  email_verify_token_expires_at TEXT
);

ALTER TABLE rep_users ADD COLUMN IF NOT EXISTS email_verified BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE rep_users ADD COLUMN IF NOT EXISTS email_verify_token_hash TEXT;
ALTER TABLE rep_users ADD COLUMN IF NOT EXISTS email_verify_token_expires_at TEXT;
ALTER TABLE rep_users ADD COLUMN IF NOT EXISTS api_key_hash TEXT;
ALTER TABLE rep_users ADD COLUMN IF NOT EXISTS api_key_ciphertext TEXT;

CREATE UNIQUE INDEX IF NOT EXISTS rep_users_email_idx       ON rep_users(email)         WHERE email IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS rep_users_privy_idx       ON rep_users(privy_user_id) WHERE privy_user_id IS NOT NULL;
CREATE INDEX        IF NOT EXISTS rep_users_wallet_idx      ON rep_users(wallet_address);
CREATE INDEX        IF NOT EXISTS rep_users_stripe_cust_idx ON rep_users(stripe_customer_id);
CREATE UNIQUE INDEX IF NOT EXISTS rep_users_verify_token_idx ON rep_users(email_verify_token_hash) WHERE email_verify_token_hash IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS rep_users_api_key_hash_idx ON rep_users(api_key_hash) WHERE api_key_hash IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS rep_users_id_idx ON rep_users(id);

-- Stripe Checkout Sessions already credited, so a notice delivered twice
-- credits once (written in the same transaction as the credit).
CREATE TABLE IF NOT EXISTS rep_stripe_fulfilments (
  checkout_session_id TEXT PRIMARY KEY,
  api_key_hash        TEXT NOT NULL,
  fulfilled_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS rep_auth_sessions (
  session_id          UUID PRIMARY KEY,
  token_hash          TEXT NOT NULL UNIQUE,
  user_id             TEXT NOT NULL,
  auth_method         TEXT NOT NULL CHECK (auth_method IN ('api_key','privy','enterprise')),
  assurance_level     TEXT NOT NULL CHECK (assurance_level IN ('aal1','aal2')),
  mfa_verified_at     TIMESTAMPTZ,
  ip_hash             TEXT,
  user_agent_hash     TEXT,
  created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_seen_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at          TIMESTAMPTZ NOT NULL,
  idle_expires_at     TIMESTAMPTZ NOT NULL,
  revoked_at          TIMESTAMPTZ,
  revocation_reason   TEXT,
  rotated_from        UUID REFERENCES rep_auth_sessions(session_id)
);
CREATE INDEX IF NOT EXISTS rep_auth_sessions_user_idx
  ON rep_auth_sessions(user_id,created_at DESC);
CREATE INDEX IF NOT EXISTS rep_auth_sessions_active_idx
  ON rep_auth_sessions(token_hash,expires_at,idle_expires_at)
  WHERE revoked_at IS NULL;
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname='rep_auth_sessions_user_fk') THEN
    ALTER TABLE rep_auth_sessions ADD CONSTRAINT rep_auth_sessions_user_fk
      FOREIGN KEY (user_id) REFERENCES rep_users(id);
  END IF;
END $$;

CREATE TABLE IF NOT EXISTS rep_auth_audit (
  sequence            BIGSERIAL UNIQUE,
  event_id            UUID PRIMARY KEY,
  user_id             TEXT NOT NULL,
  session_id          UUID,
  action              TEXT NOT NULL CHECK (action IN ('session_issued','session_rotated','session_revoked','sessions_revoked','mfa_enrolled','mfa_verified','mfa_recovery_used','mfa_revoked','privy_linked','privy_unlinked')),
  actor_ref           TEXT NOT NULL,
  payload              JSONB NOT NULL DEFAULT '{}',
  previous_event_hash TEXT,
  event_hash          TEXT NOT NULL UNIQUE,
  created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS rep_auth_audit_user_idx
  ON rep_auth_audit(user_id,sequence);

-- Rows never change. A row past the security-records schedule may be deleted
-- (privacy/retention-jobs.ts); the chain is global, so only by age, oldest first.
CREATE OR REPLACE FUNCTION rep_reject_auth_audit_mutation() RETURNS trigger AS $$
BEGIN
  IF TG_OP = 'DELETE'
     AND OLD.created_at < now() - make_interval(days => ${SECURITY_RECORD_DAYS}) THEN
    RETURN OLD;
  END IF;
  RAISE EXCEPTION 'authentication audit events are append-only';
END;
$$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS rep_auth_audit_immutable ON rep_auth_audit;
CREATE TRIGGER rep_auth_audit_immutable
  BEFORE UPDATE OR DELETE ON rep_auth_audit
  FOR EACH ROW EXECUTE FUNCTION rep_reject_auth_audit_mutation();

CREATE TABLE IF NOT EXISTS rep_mfa_factors (
  factor_id          UUID PRIMARY KEY,
  user_id            TEXT NOT NULL,
  factor_type        TEXT NOT NULL CHECK (factor_type IN ('totp')),
  label              TEXT,
  secret_ciphertext  TEXT NOT NULL,
  status             TEXT NOT NULL CHECK (status IN ('pending','active','revoked')),
  created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
  verified_at        TIMESTAMPTZ,
  revoked_at         TIMESTAMPTZ,
  last_used_step     BIGINT
);
ALTER TABLE rep_mfa_factors ADD COLUMN IF NOT EXISTS last_used_step BIGINT;
CREATE UNIQUE INDEX IF NOT EXISTS rep_mfa_active_totp_idx
  ON rep_mfa_factors(user_id,factor_type)
  WHERE status='active';
CREATE INDEX IF NOT EXISTS rep_mfa_user_idx
  ON rep_mfa_factors(user_id,created_at DESC);
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname='rep_mfa_factors_user_fk') THEN
    ALTER TABLE rep_mfa_factors ADD CONSTRAINT rep_mfa_factors_user_fk
      FOREIGN KEY (user_id) REFERENCES rep_users(id);
  END IF;
END $$;

CREATE TABLE IF NOT EXISTS rep_mfa_recovery_codes (
  factor_id        UUID NOT NULL REFERENCES rep_mfa_factors(factor_id),
  code_hash        TEXT NOT NULL,
  created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  used_at          TIMESTAMPTZ,
  PRIMARY KEY (factor_id,code_hash)
);

CREATE TABLE IF NOT EXISTS rep_user_audit (
  sequence            BIGSERIAL UNIQUE,
  event_id            UUID PRIMARY KEY,
  user_id             TEXT NOT NULL,
  event_type          TEXT NOT NULL,
  payload             JSONB NOT NULL DEFAULT '{}',
  previous_event_hash TEXT,
  event_hash          TEXT NOT NULL UNIQUE,
  created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
ALTER TABLE rep_user_audit ADD COLUMN IF NOT EXISTS sequence BIGSERIAL;
CREATE UNIQUE INDEX IF NOT EXISTS rep_user_audit_sequence_idx ON rep_user_audit(sequence);
CREATE INDEX IF NOT EXISTS rep_user_audit_user_created_idx ON rep_user_audit(user_id, created_at DESC);

CREATE TABLE IF NOT EXISTS rep_user_outbox (
  outbox_id       UUID PRIMARY KEY,
  aggregate_id    TEXT NOT NULL,
  topic           TEXT NOT NULL,
  payload         JSONB NOT NULL,
  idempotency_key TEXT NOT NULL UNIQUE,
  attempts        INTEGER NOT NULL DEFAULT 0,
  available_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
  locked_at       TIMESTAMPTZ,
  locked_by       TEXT,
  published_at    TIMESTAMPTZ,
  dead_lettered_at TIMESTAMPTZ,
  last_error      TEXT,
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
ALTER TABLE rep_user_outbox ADD COLUMN IF NOT EXISTS dead_lettered_at TIMESTAMPTZ;
CREATE INDEX IF NOT EXISTS rep_user_outbox_ready_idx ON rep_user_outbox(available_at, created_at)
  WHERE published_at IS NULL AND dead_lettered_at IS NULL;
CREATE INDEX IF NOT EXISTS rep_user_outbox_dispatch_ready_idx ON rep_user_outbox(available_at, created_at)
  WHERE published_at IS NULL AND dead_lettered_at IS NULL;

CREATE TABLE IF NOT EXISTS rep_trust_receipts (
  receipt_id       TEXT PRIMARY KEY,
  tenant_id        TEXT NOT NULL,
  decision_id      TEXT NOT NULL UNIQUE,
  issued_at        TIMESTAMPTZ NOT NULL,
  request_id       TEXT NOT NULL,
  trace_id         TEXT NOT NULL,
  decision         TEXT NOT NULL CHECK (decision IN ('allow','observe','challenge','block')),
  policy_version   TEXT NOT NULL,
  payload_sha256   TEXT NOT NULL UNIQUE,
  payload          JSONB NOT NULL,
  envelope         JSONB NOT NULL,
  created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS rep_trust_receipts_tenant_issued_idx
  ON rep_trust_receipts(tenant_id,issued_at DESC);
CREATE INDEX IF NOT EXISTS rep_trust_receipts_request_idx
  ON rep_trust_receipts(tenant_id,request_id);

CREATE OR REPLACE FUNCTION rep_reject_trust_receipt_mutation() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'trust receipts are append-only';
END;
$$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS rep_trust_receipts_immutable ON rep_trust_receipts;
CREATE TRIGGER rep_trust_receipts_immutable
  BEFORE UPDATE OR DELETE ON rep_trust_receipts
  FOR EACH ROW EXECUTE FUNCTION rep_reject_trust_receipt_mutation();

-- receipt.v1 (HSM-II docs/company-os/RECEIPT_V1.md): one hash chain per tenant,
-- written in the transaction that issues the signed verdict.
CREATE TABLE IF NOT EXISTS rep_receipt_chain (
  tenant_id   TEXT NOT NULL,
  seq         BIGINT NOT NULL CHECK (seq >= 1),
  receipt_id  TEXT NOT NULL UNIQUE REFERENCES rep_trust_receipts(receipt_id),
  hash        TEXT NOT NULL,
  body        TEXT NOT NULL,
  PRIMARY KEY (tenant_id, seq)
);
DROP TRIGGER IF EXISTS rep_receipt_chain_immutable ON rep_receipt_chain;
CREATE TRIGGER rep_receipt_chain_immutable
  BEFORE UPDATE OR DELETE ON rep_receipt_chain
  FOR EACH ROW EXECUTE FUNCTION rep_reject_trust_receipt_mutation();

CREATE TABLE IF NOT EXISTS rep_security_outbox (
  outbox_id         UUID PRIMARY KEY,
  tenant_id         TEXT NOT NULL,
  aggregate_type    TEXT NOT NULL,
  aggregate_id      TEXT NOT NULL,
  topic             TEXT NOT NULL,
  payload           JSONB NOT NULL,
  idempotency_key   TEXT NOT NULL UNIQUE,
  attempts          INTEGER NOT NULL DEFAULT 0,
  available_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  locked_at         TIMESTAMPTZ,
  locked_by         TEXT,
  published_at      TIMESTAMPTZ,
  dead_lettered_at  TIMESTAMPTZ,
  last_error        TEXT,
  created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS rep_security_outbox_ready_idx
  ON rep_security_outbox(available_at,created_at)
  WHERE published_at IS NULL AND dead_lettered_at IS NULL;

CREATE TABLE IF NOT EXISTS rep_security_outbox_replays (
  replay_id                   UUID PRIMARY KEY,
  outbox_id                   UUID NOT NULL REFERENCES rep_security_outbox(outbox_id),
  actor_ref                   TEXT NOT NULL,
  reason                      TEXT NOT NULL,
  previous_attempts           INTEGER NOT NULL,
  previous_dead_lettered_at   TIMESTAMPTZ NOT NULL,
  previous_error              TEXT,
  created_at                  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS rep_security_outbox_replays_outbox_idx
  ON rep_security_outbox_replays(outbox_id,created_at);

CREATE OR REPLACE FUNCTION rep_reject_security_outbox_replay_mutation() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'security outbox replay evidence is append-only';
END;
$$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS rep_security_outbox_replays_immutable ON rep_security_outbox_replays;
CREATE TRIGGER rep_security_outbox_replays_immutable
  BEFORE UPDATE OR DELETE ON rep_security_outbox_replays
  FOR EACH ROW EXECUTE FUNCTION rep_reject_security_outbox_replay_mutation();

CREATE TABLE IF NOT EXISTS rep_compliance_audit (
  sequence          BIGSERIAL UNIQUE,
  event_id          TEXT PRIMARY KEY,
  occurred_at       TIMESTAMPTZ NOT NULL,
  event_type        TEXT NOT NULL CHECK (event_type IN ('policy-update','ai-incident')),
  actor_ref         TEXT NOT NULL,
  client_id         TEXT,
  severity          TEXT CHECK (severity IS NULL OR severity IN ('low','medium','high','critical')),
  summary           TEXT NOT NULL,
  details           JSONB,
  previous_event_hash TEXT NOT NULL,
  event_hash        TEXT NOT NULL UNIQUE
);
CREATE INDEX IF NOT EXISTS rep_compliance_audit_client_time_idx
  ON rep_compliance_audit(client_id,occurred_at DESC);
CREATE INDEX IF NOT EXISTS rep_compliance_audit_type_time_idx
  ON rep_compliance_audit(event_type,occurred_at DESC);

CREATE OR REPLACE FUNCTION rep_reject_compliance_audit_mutation() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'compliance audit events are append-only';
END;
$$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS rep_compliance_audit_immutable ON rep_compliance_audit;
CREATE TRIGGER rep_compliance_audit_immutable
  BEFORE UPDATE OR DELETE ON rep_compliance_audit
  FOR EACH ROW EXECUTE FUNCTION rep_reject_compliance_audit_mutation();

CREATE TABLE IF NOT EXISTS rep_proxy_clients (
  client_id       TEXT PRIMARY KEY,
  organization_id TEXT,
  name            TEXT NOT NULL,
  adapter         TEXT NOT NULL DEFAULT 'generic-json',
  target_base_url TEXT NOT NULL,
  auth_header     TEXT NOT NULL,
  auth_value      TEXT NOT NULL,
  prompt_fields   JSONB NOT NULL DEFAULT '[]',
  block_on_flag   BOOLEAN NOT NULL DEFAULT TRUE,
  contacts        JSONB NOT NULL DEFAULT '[]',
  policy          JSONB,
  route_policies  JSONB NOT NULL DEFAULT '[]',
  content_policy  JSONB,
  siem_export     JSONB,
  escalate_webhook TEXT,
  secure_mode     JSONB,
  registered_at   BIGINT NOT NULL,
  registered_by   TEXT NOT NULL,
  version         BIGINT NOT NULL DEFAULT 1,
  updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
ALTER TABLE rep_proxy_clients ADD COLUMN IF NOT EXISTS organization_id TEXT;
ALTER TABLE rep_proxy_clients ADD COLUMN IF NOT EXISTS adapter TEXT NOT NULL DEFAULT 'generic-json';
ALTER TABLE rep_proxy_clients ADD COLUMN IF NOT EXISTS route_policies JSONB NOT NULL DEFAULT '[]';
ALTER TABLE rep_proxy_clients ADD COLUMN IF NOT EXISTS content_policy JSONB;
ALTER TABLE rep_proxy_clients ADD COLUMN IF NOT EXISTS siem_export JSONB;
ALTER TABLE rep_proxy_clients ADD COLUMN IF NOT EXISTS escalate_webhook TEXT;
ALTER TABLE rep_proxy_clients ADD COLUMN IF NOT EXISTS secure_mode JSONB;
ALTER TABLE rep_proxy_clients ADD COLUMN IF NOT EXISTS version BIGINT NOT NULL DEFAULT 1;
ALTER TABLE rep_proxy_clients ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT now();
CREATE INDEX IF NOT EXISTS rep_proxy_clients_org_idx
  ON rep_proxy_clients(organization_id,registered_at DESC);
CREATE INDEX IF NOT EXISTS rep_proxy_clients_principal_idx
  ON rep_proxy_clients(registered_by,registered_at DESC);

CREATE TABLE IF NOT EXISTS rep_proxy_audit (
  sequence            BIGSERIAL UNIQUE,
  event_id            UUID PRIMARY KEY,
  organization_id     TEXT NOT NULL,
  client_id           TEXT NOT NULL,
  action              TEXT NOT NULL CHECK (action IN ('registered','policy_updated','route_policies_updated','migrated')),
  actor_ref           TEXT NOT NULL,
  reason              TEXT,
  payload              JSONB NOT NULL,
  previous_event_hash TEXT,
  event_hash          TEXT NOT NULL UNIQUE,
  created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS rep_proxy_audit_client_idx
  ON rep_proxy_audit(organization_id,client_id,sequence);

CREATE OR REPLACE FUNCTION rep_reject_proxy_audit_mutation() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'proxy audit events are append-only';
END;
$$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS rep_proxy_audit_immutable ON rep_proxy_audit;
CREATE TRIGGER rep_proxy_audit_immutable
  BEFORE UPDATE OR DELETE ON rep_proxy_audit
  FOR EACH ROW EXECUTE FUNCTION rep_reject_proxy_audit_mutation();

CREATE TABLE IF NOT EXISTS rep_proxy_tokens (
  token_id             TEXT PRIMARY KEY,
  token_hash           TEXT NOT NULL UNIQUE,
  client_id            TEXT NOT NULL REFERENCES rep_proxy_clients(client_id),
  organization_id      TEXT NOT NULL,
  owner_user_id        TEXT NOT NULL,
  owner_principal_ref  TEXT NOT NULL,
  environment          TEXT NOT NULL,
  scopes               JSONB NOT NULL,
  label                TEXT,
  created_at           TIMESTAMPTZ NOT NULL,
  expires_at           TIMESTAMPTZ NOT NULL,
  revoked_at           TIMESTAMPTZ,
  revocation_reason    TEXT
);
CREATE INDEX IF NOT EXISTS rep_proxy_tokens_client_idx
  ON rep_proxy_tokens(organization_id,client_id,created_at DESC);
CREATE INDEX IF NOT EXISTS rep_proxy_tokens_owner_idx
  ON rep_proxy_tokens(owner_user_id,created_at DESC);
CREATE INDEX IF NOT EXISTS rep_proxy_tokens_active_idx
  ON rep_proxy_tokens(token_hash,expires_at) WHERE revoked_at IS NULL;
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname='rep_proxy_tokens_owner_user_fk') THEN
    ALTER TABLE rep_proxy_tokens ADD CONSTRAINT rep_proxy_tokens_owner_user_fk
      FOREIGN KEY (owner_user_id) REFERENCES rep_users(id);
  END IF;
END $$;

CREATE TABLE IF NOT EXISTS rep_proxy_token_audit (
  sequence            BIGSERIAL UNIQUE,
  event_id            UUID PRIMARY KEY,
  organization_id     TEXT NOT NULL,
  client_id           TEXT NOT NULL,
  token_id            TEXT NOT NULL,
  action              TEXT NOT NULL CHECK (action IN ('issued','revoked','migrated')),
  actor_ref           TEXT NOT NULL,
  payload              JSONB NOT NULL DEFAULT '{}',
  previous_event_hash TEXT,
  event_hash          TEXT NOT NULL UNIQUE,
  created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS rep_proxy_token_audit_client_idx
  ON rep_proxy_token_audit(organization_id,client_id,sequence);

CREATE OR REPLACE FUNCTION rep_reject_proxy_token_audit_mutation() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'proxy token audit events are append-only';
END;
$$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS rep_proxy_token_audit_immutable ON rep_proxy_token_audit;
CREATE TRIGGER rep_proxy_token_audit_immutable
  BEFORE UPDATE OR DELETE ON rep_proxy_token_audit
  FOR EACH ROW EXECUTE FUNCTION rep_reject_proxy_token_audit_mutation();

CREATE TABLE IF NOT EXISTS rep_agent_security_history (
  sequence       BIGSERIAL UNIQUE,
  event_id       TEXT PRIMARY KEY,
  tenant_id      TEXT NOT NULL,
  client_id      TEXT,
  request_id     TEXT NOT NULL,
  agent_id       BIGINT NOT NULL,
  decision       TEXT NOT NULL CHECK (decision IN
                   ('blocked-injection','blocked-output-scan','blocked-reputation','escalated')),
  observed_at    TIMESTAMPTZ NOT NULL,
  previous_hash  TEXT,
  event_hash     TEXT NOT NULL UNIQUE,
  created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tenant_id,request_id)
);
CREATE INDEX IF NOT EXISTS rep_agent_security_history_agent_idx
  ON rep_agent_security_history(tenant_id,agent_id,observed_at DESC);
CREATE INDEX IF NOT EXISTS rep_agent_security_history_client_idx
  ON rep_agent_security_history(tenant_id,client_id,observed_at DESC);

CREATE OR REPLACE FUNCTION rep_reject_agent_security_history_mutation() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'agent security history is append-only';
END;
$$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS rep_agent_security_history_immutable ON rep_agent_security_history;
CREATE TRIGGER rep_agent_security_history_immutable
  BEFORE UPDATE OR DELETE ON rep_agent_security_history
  FOR EACH ROW EXECUTE FUNCTION rep_reject_agent_security_history_mutation();

CREATE TABLE IF NOT EXISTS rep_reputation_providers (
  provider_id            TEXT PRIMARY KEY,
  organization_id        TEXT NOT NULL,
  name                   TEXT NOT NULL,
  roles                  JSONB NOT NULL,
  trust_tier             TEXT NOT NULL CHECK (trust_tier IN ('standard','accredited')),
  public_key_pem         TEXT NOT NULL,
  legal_entity_ref_hash  TEXT NOT NULL,
  status                 TEXT NOT NULL CHECK (status IN ('pending','active','suspended','revoked')),
  submitted_by           TEXT NOT NULL,
  approved_by            TEXT,
  created_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
  approved_at            TIMESTAMPTZ,
  revoked_at             TIMESTAMPTZ,
  revocation_reason      TEXT,
  CHECK (approved_by IS NULL OR approved_by<>submitted_by),
  UNIQUE (organization_id,name)
);
CREATE INDEX IF NOT EXISTS rep_reputation_providers_org_idx
  ON rep_reputation_providers(organization_id,status,created_at DESC);

CREATE TABLE IF NOT EXISTS rep_agent_identity_bindings (
  binding_id             UUID PRIMARY KEY,
  organization_id        TEXT NOT NULL,
  canonical_agent_id     BIGINT NOT NULL CHECK (canonical_agent_id>=0),
  namespace              TEXT NOT NULL CHECK (namespace IN ('internal','erc8004','did','wallet','privy','spiffe')),
  identifier_hash        TEXT NOT NULL,
  display_ref            TEXT NOT NULL,
  provider_id            TEXT NOT NULL REFERENCES rep_reputation_providers(provider_id),
  proof_type             TEXT NOT NULL CHECK (proof_type IN ('provider_attestation','signed_challenge','onchain_ownership','enterprise_identity')),
  proof_hash             TEXT NOT NULL,
  payload_hash           TEXT NOT NULL,
  provider_signature     TEXT NOT NULL,
  status                 TEXT NOT NULL CHECK (status IN ('pending','verified','revoked','expired')),
  submitted_by           TEXT NOT NULL,
  approved_by            TEXT,
  valid_from             TIMESTAMPTZ NOT NULL,
  expires_at             TIMESTAMPTZ,
  created_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
  approved_at            TIMESTAMPTZ,
  revoked_at             TIMESTAMPTZ,
  revocation_reason      TEXT,
  CHECK (approved_by IS NULL OR approved_by<>submitted_by)
);
CREATE UNIQUE INDEX IF NOT EXISTS rep_agent_identity_verified_unique_idx
  ON rep_agent_identity_bindings(namespace,identifier_hash)
  WHERE status='verified';
CREATE INDEX IF NOT EXISTS rep_agent_identity_canonical_idx
  ON rep_agent_identity_bindings(canonical_agent_id,status,created_at DESC);
CREATE INDEX IF NOT EXISTS rep_agent_identity_org_idx
  ON rep_agent_identity_bindings(organization_id,status,created_at DESC);

CREATE TABLE IF NOT EXISTS rep_agent_identity_assertion_nonces (
  binding_id             UUID NOT NULL REFERENCES rep_agent_identity_bindings(binding_id),
  organization_id        TEXT NOT NULL,
  nonce_hash             TEXT NOT NULL,
  assertion_hash         TEXT NOT NULL,
  issued_at              TIMESTAMPTZ NOT NULL,
  expires_at             TIMESTAMPTZ NOT NULL,
  created_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (binding_id,nonce_hash),
  CHECK (expires_at>issued_at)
);
CREATE INDEX IF NOT EXISTS rep_agent_identity_nonce_expiry_idx
  ON rep_agent_identity_assertion_nonces(expires_at);

CREATE TABLE IF NOT EXISTS rep_reputation_provider_evidence (
  evidence_id           UUID PRIMARY KEY,
  organization_id       TEXT NOT NULL,
  canonical_agent_id    BIGINT NOT NULL CHECK (canonical_agent_id>=0),
  provider_id           TEXT NOT NULL REFERENCES rep_reputation_providers(provider_id),
  evidence_type         TEXT NOT NULL CHECK (evidence_type IN ('behavior_positive','behavior_negative','security_clearance','security_incident')),
  value                 INTEGER NOT NULL CHECK (value BETWEEN -100 AND 100),
  confidence            NUMERIC(5,4) NOT NULL CHECK (confidence>=0 AND confidence<=1),
  occurred_at           TIMESTAMPTZ NOT NULL,
  expires_at            TIMESTAMPTZ,
  evidence_hash         TEXT NOT NULL,
  payload_hash          TEXT NOT NULL,
  provider_signature    TEXT NOT NULL,
  idempotency_key       TEXT NOT NULL,
  status                TEXT NOT NULL CHECK (status IN ('accepted','revoked')),
  submitted_by          TEXT NOT NULL,
  created_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
  revoked_at            TIMESTAMPTZ,
  revoked_by            TEXT,
  revocation_reason     TEXT,
  UNIQUE (organization_id,idempotency_key)
);
CREATE INDEX IF NOT EXISTS rep_reputation_provider_evidence_agent_idx
  ON rep_reputation_provider_evidence(organization_id,canonical_agent_id,occurred_at DESC);

CREATE TABLE IF NOT EXISTS rep_reputation_authority_audit (
  sequence             BIGSERIAL UNIQUE,
  event_id             UUID PRIMARY KEY,
  organization_id      TEXT NOT NULL,
  aggregate_type       TEXT NOT NULL,
  aggregate_id         TEXT NOT NULL,
  action               TEXT NOT NULL CHECK (action IN ('provider_submitted','provider_approved','provider_revoked','identity_submitted','identity_verified','identity_revoked','evidence_recorded','evidence_revoked')),
  actor_ref            TEXT NOT NULL,
  payload              JSONB NOT NULL DEFAULT '{}',
  previous_event_hash  TEXT,
  event_hash           TEXT NOT NULL UNIQUE,
  created_at           TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS rep_reputation_authority_audit_org_idx
  ON rep_reputation_authority_audit(organization_id,sequence);
CREATE OR REPLACE FUNCTION rep_reject_reputation_authority_audit_mutation() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'reputation authority audit is append-only';
END;
$$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS rep_reputation_authority_audit_immutable ON rep_reputation_authority_audit;
CREATE TRIGGER rep_reputation_authority_audit_immutable
  BEFORE UPDATE OR DELETE ON rep_reputation_authority_audit
  FOR EACH ROW EXECUTE FUNCTION rep_reject_reputation_authority_audit_mutation();

CREATE TABLE IF NOT EXISTS rep_reputation (
  agent_id BIGINT PRIMARY KEY,
  count    INTEGER NOT NULL DEFAULT 0,
  total    INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS rep_metrics (
  date_key   TEXT NOT NULL,
  client_id  TEXT NOT NULL,
  stats      JSONB NOT NULL,
  PRIMARY KEY (date_key, client_id)
);

CREATE TABLE IF NOT EXISTS rep_report_state (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS rep_bandit_state (
  client_id  TEXT    NOT NULL,
  tier       TEXT    NOT NULL,
  state      JSONB   NOT NULL,
  updated_at BIGINT  NOT NULL,
  PRIMARY KEY (client_id, tier)
);

CREATE TABLE IF NOT EXISTS rep_events (
  id        BIGSERIAL PRIMARY KEY,
  agent_id  BIGINT  NOT NULL,
  value     INTEGER NOT NULL,
  source    TEXT    NOT NULL DEFAULT 'feedback',
  client_id TEXT,
  ts        BIGINT  NOT NULL,
  metadata  JSONB
);
CREATE INDEX IF NOT EXISTS rep_events_agent_ts ON rep_events (agent_id, ts DESC);

CREATE TABLE IF NOT EXISTS rep_verified_outcomes (
  receipt_id           UUID PRIMARY KEY,
  idempotency_key      TEXT NOT NULL UNIQUE,
  company_id           TEXT NOT NULL,
  subject              TEXT NOT NULL,
  task_id              UUID NOT NULL,
  run_id               UUID NOT NULL,
  terminal_receipt_id  UUID NOT NULL UNIQUE,
  terminal_receipt_hash TEXT NOT NULL,
  evidence_hash        TEXT NOT NULL,
  human_correction_ids JSONB NOT NULL DEFAULT '[]',
  outcome              TEXT NOT NULL CHECK (outcome IN ('verified_success','verified_failure','human_corrected')),
  agent_id              BIGINT NOT NULL,
  reputation_value     INTEGER NOT NULL CHECK (reputation_value BETWEEN -100 AND 100),
  payload               JSONB NOT NULL,
  created_at            TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS rep_verified_outcomes_subject_created
  ON rep_verified_outcomes(subject,created_at DESC);
`;

// ─── Singleton pool ───────────────────────────────────────────────────────────

let _pool: Pool | null = null;
let _initialized = false;
let _lastConnectAttempt = 0;

const PG_CONNECT_RETRY_MS = Math.max(
	1_000,
	Number(process.env.PG_CONNECT_RETRY_MS ?? 30_000),
);

export async function getPgPool(): Promise<Pool | null> {
	if (_pool) return _pool;

	const url = process.env.DATABASE_URL;
	if (!url) {
		_initialized = false;
		return null;
	}

	const now = Date.now();
	if (_initialized && now - _lastConnectAttempt < PG_CONNECT_RETRY_MS) {
		return null;
	}
	_initialized = true;
	_lastConnectAttempt = now;

	try {
		const { Pool: PgPool } = await import("pg");
		_pool = new PgPool({ connectionString: url, max: 10 }) as unknown as Pool;
		await _pool.query(DDL);
		logger.info("Postgres connected and schema ready");
	} catch (e: unknown) {
		logger.error({ err: getErrorMessage(e) }, "Postgres failed to connect");
		_pool = null;
	}
	return _pool;
}

// ─── Event-based reputation operations ───────────────────────────────────────

// Half-life of 7 days: λ = ln(2) / (7 × 24 × 3600 × 1000 ms)
export const DECAY_LAMBDA = 1.14622e-9;

export async function pgWriteRepEvent(
	pool: Pool,
	agentId: number,
	value: number,
	source: string,
	clientId?: string,
	metadata?: Record<string, unknown>,
): Promise<void> {
	await pool.query(
		`INSERT INTO rep_events (agent_id, value, source, client_id, ts, metadata)
     VALUES ($1, $2, $3, $4, $5, $6)`,
		[
			agentId,
			value,
			source,
			clientId ?? null,
			Date.now(),
			metadata ? JSON.stringify(metadata) : null,
		],
	);
	// Prune to 500 events per agent (FIFO) — fire-and-forget
	pool
		.query(
			`DELETE FROM rep_events
     WHERE agent_id = $1
       AND ts < (
         SELECT ts FROM rep_events WHERE agent_id = $1
         ORDER BY ts DESC LIMIT 1 OFFSET 499
       )`,
			[agentId],
		)
		.catch(() => {
			/* non-fatal */
		});
}

export async function pgRecordVerifiedOutcome(
	pool: Pool,
	input: {
		receiptId: string;
		idempotencyKey: string;
		companyId: string;
		subject: string;
		taskId: string;
		runId: string;
		terminalReceiptId: string;
		terminalReceiptHash: string;
		evidenceHash: string;
		humanCorrectionIds: string[];
		outcome: "verified_success" | "verified_failure" | "human_corrected";
		agentId: number;
		reputationValue: number;
		payload: Record<string, unknown>;
	},
): Promise<{ receiptId: string; duplicate: boolean }> {
	const client = await pool.connect();
	try {
		await client.query("BEGIN");
		const existing = await client.query<{ receipt_id: string }>(
			"SELECT receipt_id FROM rep_verified_outcomes WHERE idempotency_key=$1 FOR UPDATE",
			[input.idempotencyKey],
		);
		if (existing.rows[0]) {
			await client.query("COMMIT");
			return { receiptId: existing.rows[0].receipt_id, duplicate: true };
		}
		await client.query(
			`INSERT INTO rep_verified_outcomes(
			 receipt_id,idempotency_key,company_id,subject,task_id,run_id,
			 terminal_receipt_id,terminal_receipt_hash,evidence_hash,human_correction_ids,
			 outcome,agent_id,reputation_value,payload
			) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`,
			[
				input.receiptId,
				input.idempotencyKey,
				input.companyId,
				input.subject,
				input.taskId,
				input.runId,
				input.terminalReceiptId,
				input.terminalReceiptHash,
				input.evidenceHash,
				JSON.stringify(input.humanCorrectionIds),
				input.outcome,
				input.agentId,
				input.reputationValue,
				JSON.stringify(input.payload),
			],
		);
		await client.query(
			`INSERT INTO rep_events(agent_id,value,source,client_id,ts,metadata)
			 VALUES($1,$2,'company_os_verified_outcome',$3,$4,$5)`,
			[
				input.agentId,
				input.reputationValue,
				input.companyId,
				Date.now(),
				JSON.stringify({
					receiptId: input.receiptId,
					terminalReceiptId: input.terminalReceiptId,
					terminalReceiptHash: input.terminalReceiptHash,
					evidenceHash: input.evidenceHash,
					outcome: input.outcome,
				}),
			],
		);
		await client.query("COMMIT");
		return { receiptId: input.receiptId, duplicate: false };
	} catch (error) {
		await client.query("ROLLBACK").catch(() => undefined);
		throw error;
	} finally {
		client.release();
	}
}

export async function pgGetDecayedScore(
	pool: Pool,
	agentId: bigint,
	nowMs: number,
	lambda = DECAY_LAMBDA,
): Promise<{ score: number; eventCount: number }> {
	const { rows } = await pool.query<{
		score: number | string;
		event_count: number | string;
	}>(
		`SELECT
       COALESCE(SUM(value::float8 * EXP($3::float8 * (ts::float8 - $2::float8))), 0.0) AS score,
       COUNT(*) AS event_count
     FROM (
       SELECT r.value, r.ts FROM rep_events r
       WHERE r.agent_id = $1
         AND (
           r.source <> 'verified-provider-evidence'
           OR EXISTS (
             SELECT 1
             FROM rep_reputation_provider_evidence e
             JOIN rep_reputation_providers p ON p.provider_id=e.provider_id
             WHERE e.evidence_id::text=r.metadata->>'evidenceId'
               AND e.status='accepted' AND p.status='active'
               AND (e.expires_at IS NULL OR e.expires_at>to_timestamp($2::float8/1000.0))
           )
         )
       ORDER BY ts DESC
       LIMIT 500
     ) sub`,
		[agentId.toString(), nowMs, -lambda],
	);
	return {
		score: Number(rows[0]?.score ?? 0),
		eventCount: Number(rows[0]?.event_count ?? 0),
	};
}

// ─── Reputation operations (legacy count/total) ───────────────────────────────

export async function pgGetRepSummary(pool: Pool, agentId: bigint) {
	const { rows } = await pool.query<{
		count: number | string;
		total: number | string;
	}>("SELECT count, total FROM rep_reputation WHERE agent_id=$1", [
		agentId.toString(),
	]);
	if (!rows[0]) return [BigInt(0), BigInt(0), 0] as const;
	return [BigInt(rows[0].count), BigInt(rows[0].total), 0] as const;
}

export async function pgWriteRepFeedback(
	pool: Pool,
	agentId: number,
	value: number,
): Promise<string> {
	await pool.query(
		`
    INSERT INTO rep_reputation (agent_id, count, total) VALUES ($1, 1, $2)
    ON CONFLICT (agent_id) DO UPDATE SET
      count = rep_reputation.count + 1,
      total = rep_reputation.total + EXCLUDED.total
  `,
		[agentId, value],
	);
	return `pg_${agentId}_${Date.now()}`;
}

// ─── Metrics operations ───────────────────────────────────────────────────────

export async function pgMergeMetric(
	pool: Pool,
	dateKey: string,
	clientId: string,
	delta: Record<string, number>,
): Promise<void> {
	const client = await pool.connect();
	try {
		await client.query("BEGIN");
		await client.query(
			`INSERT INTO rep_metrics (date_key, client_id, stats)
       VALUES ($1, $2, '{}'::jsonb)
       ON CONFLICT (date_key, client_id) DO NOTHING`,
			[dateKey, clientId],
		);
		const { rows } = await client.query<{ stats: Record<string, number> }>(
			`SELECT stats FROM rep_metrics
       WHERE date_key=$1 AND client_id=$2
       FOR UPDATE`,
			[dateKey, clientId],
		);
		const current = rows[0]?.stats ?? {};
		const merged = { ...current };
		for (const [k, v] of Object.entries(delta)) {
			merged[k] = Number(merged[k] ?? 0) + v;
		}
		await client.query(
			`UPDATE rep_metrics SET stats=$3::jsonb
       WHERE date_key=$1 AND client_id=$2`,
			[dateKey, clientId, JSON.stringify(merged)],
		);
		await client.query("COMMIT");
	} catch (e) {
		await client.query("ROLLBACK").catch(() => {});
		throw e;
	} finally {
		client.release();
	}
}

export async function pgGetMetric(
	pool: Pool,
	dateKey: string,
	clientId: string,
): Promise<Record<string, number> | null> {
	const { rows } = await pool.query<{ stats: Record<string, number> }>(
		"SELECT stats FROM rep_metrics WHERE date_key=$1 AND client_id=$2",
		[dateKey, clientId],
	);
	return rows[0]?.stats ?? null;
}

// ─── Report state ─────────────────────────────────────────────────────────────

export async function pgGetReportState(
	pool: Pool,
	key: string,
): Promise<string | null> {
	const { rows } = await pool.query<{ value: string }>(
		"SELECT value FROM rep_report_state WHERE key=$1",
		[key],
	);
	return rows[0]?.value ?? null;
}

export async function pgSetReportState(
	pool: Pool,
	key: string,
	value: string,
): Promise<void> {
	await pool.query(
		`
    INSERT INTO rep_report_state (key, value) VALUES ($1,$2)
    ON CONFLICT (key) DO UPDATE SET value=$2
  `,
		[key, value],
	);
}

// ─── Health check ─────────────────────────────────────────────────────────────

export async function pgHealthCheck(pool: Pool): Promise<boolean> {
	try {
		await pool.query("SELECT 1");
		return true;
	} catch {
		return false;
	}
}
