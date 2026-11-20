# Paid design-partner launch gates

## Launch perimeter

The first commercial release is the Reputation and agent-security API. It may inspect and protect traffic, calculate reputation, issue signed decision receipts, enforce policy, and bill customers. It has no authority to fund a loan, release an asset, transfer an entitlement, or activate learned credit terms.

Real-capital funding remains disabled throughout this launch phase.

## Gate register

| Gate | Current evidence | Status | Exit criterion |
| --- | --- | --- | --- |
| PostgreSQL user authority | `src/user-authority.ts`; `npm run verify:user-postgres` | Implemented, staging proof required | Registration, verification, API-key auth, Privy identity, quotas, credits, Stripe, audit chain, and outbox pass against the deployment database |
| Production dependency strictness | `DATABASE_URL` and `REDIS_URL` required by `assertProductionEnv()` | Implemented | Process refuses production startup when either authority is missing or unreachable |
| PostgreSQL runtime role | `assertPostgresRuntimeRoleSafe()`; isolated `rep_app_verify` rehearsal | Implemented, deployment cutover proof required | Deployment connects as a dedicated `NOSUPERUSER NOBYPASSRLS` role and unscoped RLS reads return zero rows |
| User event audit and outbox | `rep_user_audit`, `rep_user_outbox`, `src/user-outbox.ts` | Implemented, deployment sink proof required | Hash-linked events reconcile one-to-one with outbox work; the configured receiver proves idempotent acceptance, retry/dead-letter behavior, backlog alerts, and replay reconciliation |
| Legacy user migration | `scripts/migrate-users-to-postgres.ts`; isolated PostgreSQL rehearsal | Implemented, deployment cutover approval required | Staging dry-run, apply, idempotency rerun, encrypted-key check, row counts, rollback artifact, and cutover owner are accepted |
| Organization and RBAC authority | `custody_organizations`, `custody_authority_memberships`, forced RLS, audited/outbox-backed membership commands; `npm run verify:organization-postgres` | Implemented, deployment cutover proof required | Bootstrap, discovery, grant, role change, suspension, revocation, last-admin protection, cross-tenant denial, audit and outbox reconciliation pass under the deployment-shaped application role |
| Signed trust receipts | `rep_trust_receipts`; `npm run verify:receipts-postgres` | Implemented, deployment cutover proof required | Receipt and outbox commit atomically, tenant-scoped reads deny cross-tenant access, signatures verify, and append-only mutation tests pass against deployment PostgreSQL |
| Operational compliance audit | `rep_compliance_audit`; `npm run verify:compliance-postgres` | Implemented, deployment cutover proof required | Concurrent appends preserve the global hash chain, audit/outbox rows reconcile, and append-only mutation tests pass against deployment PostgreSQL |
| Security event outbox dispatch | `rep_security_outbox`; `src/security-outbox.ts`; `npm run verify:security-outbox-postgres` | Implemented, deployment sink proof required | Signed idempotent delivery, retry/dead-letter behavior, replay reconciliation and backlog paging pass against the configured production sink |
| Proxy clients and security policies | `rep_proxy_clients`, `rep_proxy_audit`; `npm run verify:proxy-postgres`; `npm run verify:proxy-migration-postgres` | Implemented, deployment cutover proof required | Full configuration and encrypted credentials round-trip; organization isolation, stable principals, transactional audit/outbox, migration reconciliation and production runtime reads pass against deployment PostgreSQL |
| Remaining evidence and security history | Proxy tokens and several security-history command paths remain file-backed | Pending | Every production mutation is PostgreSQL-transactional, tenant-scoped, audited, and outbox-backed |
| Privy and enterprise authentication | Server token verification exists | Pending | Client login/linking, MFA, recovery, revocation, organization RBAC, session rotation, and audit evidence pass end-to-end tests |
| KYC design-partner integration | Provider interface exists; no named production provider | Pending | One contracted provider passes signed webhook, replay, outage, mismatch, reconciliation, and retention tests |
| Production monitoring | Structured logs and control checks exist | Pending | SLO dashboards, paging, audit/outbox backlog, database, Redis, auth, provider, and receipt-signing alerts exercise successfully |
| Security and privacy assurance | Internal controls exist | Pending | Threat model, penetration test, application audit, privacy review, restore drill, and incident tabletop close every critical/high finding |
| Commercial readiness | Pricing and Stripe paths exist | Pending | Design-partner agreement, DPA, SLA, support/on-call ownership, subprocessor list, privacy terms, and incident notification process are executed |

## Verified PostgreSQL authority behavior

The integration verifier proves against an isolated PostgreSQL database that:

- raw verification tokens are not stored;
- email verification is one-time;
- concurrent credit additions and quota consumption serialize correctly;
- Privy identity creation is idempotent;
- wallet lookup resolves the same user;
- user mutations create a continuous audit chain;
- every audit mutation creates a transactional outbox row; and
- no development file fallback is touched.

The legacy migration rehearsal on 2026-07-17 imported 343 users into an
isolated PostgreSQL cluster. A second dry run reported all 343 as
`already-present`; 343 encrypted API-key ciphertexts, zero plaintext API keys,
343 hash-linked audit events, and 343 transactional outbox events reconciled.
This proves the migration mechanics, not approval to mutate the deployment
database. Production cutover still requires a deployment-specific backup,
rollback artifact, owner, window, and accepted reconciliation report.

The organization-authority rehearsal on 2026-07-17 used a dedicated
`NOSUPERUSER NOBYPASSRLS` PostgreSQL role. It proved two isolated organizations,
principal-scoped organization discovery, grant/change/suspend/revoke behavior,
last-admin protection, incompatible-role rejection, six hash-linked audit
events reconciled to six transactional outbox events, cross-tenant denial, and
zero rows visible to an unscoped query. Production still requires the same
checks against the deployment role and database before cutover.

The security-outbox rehearsal on 2026-07-17 used the same production-shaped
role and an isolated database. It delivered trust-receipt and compliance-audit
topics with stable idempotency keys, scheduled retry backoff, moved a repeatedly
failing event to dead letter, replayed it after an operator supplied an identity
and reason, rejected mutation of the append-only replay evidence, and recovered
an expired worker lock without changing the receiver de-duplication key. The
dispatcher signs each raw webhook body with a dedicated HMAC secret and exposes
ready, locked, delayed-retry, dead-letter and oldest-event health. This proves
the delivery mechanics, not the production receiver: its signature validation,
timestamp window, durable acceptance, de-duplication, paging and reconciliation
must still be exercised before launch.

The proxy-authority rehearsal on 2026-07-17 registered complete configurations
for two organizations under stable `user:<id>` principals. PostgreSQL stored the
upstream credential and secure-mode secret only as AES-GCM ciphertext, returned
plaintext only to the runtime path, kept public/list responses redacted, denied
a cross-organization policy mutation, preserved adapter, content, SIEM and route
policy state, and reconciled four mutations to four immutable audit events and
four security-outbox events. A duplicate registration rolled back without audit
or outbox residue. Production still requires the deployment role, database,
secret/key source and organization memberships to pass the same verifier.

The legacy proxy migration rehearsal resolved a raw API-key owner to the
PostgreSQL user principal, required its single active organization membership,
preserved the original registration time and adapter, encrypted the upstream
credential, wrote one `migrated` audit event and one matching outbox event, and
reported `already-present` on the idempotency rerun. Real cutover must first run
the dry-run with an explicit mapping file for every unresolved or multi-org row.

Run:

```bash
DEV_MODE=true \
DATABASE_URL=postgres://.../isolated_verification_database \
USER_DB_FILE=/tmp/must-not-exist.json \
npm run verify:user-postgres
```

Run the security-event delivery rehearsal against the same isolated database:

```bash
DATABASE_URL=postgres://.../isolated_verification_database \
npm run verify:security-outbox-postgres
```

Run the proxy authority and migration rehearsals:

```bash
DATABASE_URL=postgres://.../isolated_verification_database \
npm run verify:proxy-postgres

DATABASE_URL=postgres://.../isolated_verification_database \
npm run verify:proxy-migration-postgres
```

## Go/no-go rule

The paid design-partner API may launch only when every first-release gate above is accepted. Custody and lending milestones remain separate later-stage gates and cannot be inferred from a successful API launch.
