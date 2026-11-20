# Business Continuity & Disaster Recovery Plan

**Document Owner:** Engineering Lead
**Last Reviewed:** 2026-05-15
**Review Cadence:** Semi-annually
**SOC 2 Mapping:** A1.2, A1.3

---

## 1. Purpose

Define the procedures to maintain service availability and recover from disruptive events. Sentinel operates as inline security infrastructure for customer APIs — downtime directly impacts customer traffic.

## 2. Service Architecture & Dependencies

### Critical Path (Customer Traffic)

```
Client → Sentinel Proxy → Upstream API
         ↓
    Trust Decision Engine
    (reputation store, content policy, behavioral anomaly)
         ↓
    Redis (cache, distributed rate limiting, lockouts, idempotency) — REQUIRED
         ↓
    PostgreSQL (users, billing, audit, outbox, reputation persistence) — REQUIRED
```

### Key Design Principle: Fail Closed for Authority

Read-only cached reputation may degrade where policy permits. Identity, billing, quota, organization, evidence, and audit authority never fall back to process memory or local JSON in production:

| Component | Failure Mode | Behavior |
|-----------|-------------|----------|
| Redis | Unreachable | Production startup fails. Runtime degradation pages operators; distributed security controls cannot silently become per-process controls. |
| PostgreSQL | Unreachable | Production startup fails; authenticated and state-changing operations fail closed during a runtime outage. No file-store fallback. |
| Development file storage | Disk full / read-only | Development-only operations fail; it is not part of the production recovery path. |
| Stripe | Unreachable | Billing operations fail. Proxy traffic continues unaffected. |
| Privy | Unreachable | Wallet auth fails. API key auth continues. |

## 3. Recovery Objectives

| Metric | Target | Justification |
|--------|--------|--------------|
| **RTO (Recovery Time Objective)** | < 30 minutes | Sentinel is inline — extended downtime forces customers to bypass or suffer outage |
| **RPO (Recovery Point Objective)** | < 1 hour | Reputation data is append-mostly. Losing 1 hour of feedback data is acceptable. |
| **MTTR (Mean Time To Recovery)** | < 15 minutes for known failure modes | Automated health checks + container restart handles most cases |

## 4. Backup Strategy

### 4.1 Application Data

| Data | Storage | Backup Method | Frequency | Retention |
|------|---------|--------------|-----------|-----------|
| User accounts | PostgreSQL (`rep_users`) | Encrypted database backup + point-in-time recovery | Continuous/PITR | 30 days |
| Proxy client registry and policy audit | PostgreSQL (`rep_proxy_clients`, `rep_proxy_audit`) | Encrypted database backup + point-in-time recovery | Continuous/PITR | 30 days |
| Reputation scores | PostgreSQL | Automated DB backups | Daily | 30 days |
| Compliance audit log | PostgreSQL (`rep_compliance_audit`) | Encrypted database backup + immutable off-account export | Continuous + daily anchor | 1 year minimum |
| Probe reports | `data/probe-reports/` | Persistent volume snapshot | Daily | 90 days |

### 4.2 Source Code & Configuration

| Artifact | Backup | Retention |
|----------|--------|-----------|
| Source code | GitHub (primary) + local clones | Permanent |
| CI/CD configuration | In-repo (`.github/workflows/`) | Permanent |
| Environment variables | Encrypted secrets in deployment platform | Versioned |
| Docker images | Container registry | 90 days |

### 4.3 Secrets & Keys

| Secret | Storage | Rotation |
|--------|---------|----------|
| `ADMIN_API_KEY` | Deployment platform encrypted secrets | Quarterly or on suspected compromise |
| `PROXY_ENCRYPTION_KEY` | Deployment platform encrypted secrets | Annually (requires re-encryption migration) |
| `DASHBOARD_SESSION_SECRET` | Deployment platform encrypted secrets | Quarterly |
| `VEILSTREAM_SESSION_SECRET` | Deployment platform encrypted secrets | Quarterly |
| `STRIPE_SECRET_KEY` | Deployment platform encrypted secrets | On rotation via Stripe dashboard |
| Tenant API keys | `data/users.json` (to be migrated to hashed storage) | Customer-initiated |

## 5. Disaster Scenarios & Recovery Procedures

### 5.1 Single Instance Failure

**Trigger:** Container crash, OOM kill, unhandled exception
**Detection:** Health check failure at `/health` endpoint
**Recovery:**
1. Container orchestrator automatically restarts the instance
2. Application reloads state from persistent volume on startup
3. Redis/PostgreSQL connections re-established automatically
4. RTO: < 2 minutes (automated)

### 5.2 Persistent Volume Loss

**Trigger:** Disk corruption, storage provider failure
**Recovery:**
1. Restore from most recent volume snapshot (hourly)
2. Redeploy application
3. Verify data integrity via compliance audit log hash chain (`GET /admin/compliance/audit/verify`)
4. RPO: < 1 hour
5. RTO: < 30 minutes

### 5.3 Database Failure (PostgreSQL)

**Trigger:** Database unreachable, corruption, provider outage
**Recovery:**
1. Stop or drain state-changing traffic; authority-dependent routes fail closed.
2. Fail over to the PostgreSQL standby or restore the latest point-in-time backup.
3. Verify user audit-chain continuity, unpublished outbox rows, balances, quotas, and organization isolation.
4. Replay unpublished outbox work idempotently, then restore traffic gradually.
5. RPO: defined by the managed PostgreSQL synchronous-replication/PITR configuration.
6. RTO: < 30 minutes for the design-partner deployment; prove this in a restore drill.

### 5.4 Complete Region Failure

**Trigger:** Cloud provider region outage
**Recovery:**
1. Deploy to alternate region using existing Docker image and configuration
2. Restore data from offsite backups
3. Update DNS to point to new deployment
4. Verify service health
5. RTO: < 1 hour
6. RPO: < 1 hour (depends on backup recency)

### 5.5 Security Breach — Compromised Credentials

**Trigger:** API key leaked, admin key compromised, unauthorized access detected
**Recovery:**
1. Follow Incident Response Plan (Section 5, Phase 2: Containment)
2. Rotate all potentially compromised keys
3. Review compliance audit log for unauthorized operations
4. Notify affected customers per IRP notification guidelines
5. RTO: < 1 hour (service continues while keys rotate)

## 6. Testing Schedule

| Test | Frequency | Scope |
|------|-----------|-------|
| Container restart recovery | Monthly | Verify state reloads correctly from persistent volume |
| Redis failover simulation | Quarterly | Disable Redis, verify production fails closed and alerts fire |
| Database failover simulation | Quarterly | Disable PostgreSQL, verify authority routes fail closed and standby/restore recovery succeeds |
| Backup restore drill | Semi-annually | Restore from backup to a staging environment, verify data integrity |
| Full disaster simulation | Annually | Simulate region failure, deploy to alternate region from backups |

## 7. Communication During Outage

| Audience | Channel | Responsible |
|----------|---------|-------------|
| Customers | Status page + email | Communications Lead |
| Internal team | Incident channel (Slack/Discord) | Incident Commander |
| Upstream vendors | Direct contact | Technical Lead |

## 8. Document History

| Date | Change | Author |
|------|--------|--------|
| 2026-05-15 | Initial version | Engineering Lead |
