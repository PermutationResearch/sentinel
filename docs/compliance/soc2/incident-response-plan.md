# Incident Response Plan

**Document Owner:** Security Lead
**Last Reviewed:** 2026-05-15
**Review Cadence:** Quarterly
**SOC 2 Mapping:** CC7.3, CC7.4, CC7.5

---

## 1. Purpose

This document defines the procedures for identifying, responding to, containing, and recovering from security incidents affecting Sentinel or any Sentinel-protected tenant.

## 2. Scope

All production systems, customer data, internal infrastructure, and third-party integrations. Applies to all team members with production access.

## 3. Definitions

| Term | Definition |
|------|-----------|
| **Security Event** | Any observable occurrence relevant to information security (e.g., failed login, anomalous traffic spike) |
| **Security Incident** | A security event that has been confirmed to violate security policy or cause harm (e.g., data breach, unauthorized access, service compromise) |
| **Severity 1 (Critical)** | Active data breach, complete service outage, or compromised customer credentials |
| **Severity 2 (High)** | Partial service degradation, attempted breach with evidence of data access, vulnerability actively exploited |
| **Severity 3 (Medium)** | Vulnerability discovered but not yet exploited, single-tenant impact, anomalous but contained behavior |
| **Severity 4 (Low)** | Policy violation with no data impact, informational security event, failed attack attempt |

## 4. Incident Response Team

| Role | Responsibility |
|------|---------------|
| **Incident Commander** | Owns the incident lifecycle. Makes escalation decisions. Communicates status. |
| **Technical Lead** | Investigates root cause. Implements containment and remediation. |
| **Communications Lead** | Drafts customer notifications, status page updates, regulatory filings. |

During early-stage operations with a small team, one person may hold multiple roles. The Incident Commander role is always explicitly assigned.

## 5. Response Phases

### Phase 1: Detection & Triage (Target: < 15 minutes)

**Detection Sources:**
- Sentinel's own behavioral anomaly detection system
- Structured log alerts (Pino → log aggregator → alerting)
- Customer reports via support channels
- Automated uptime monitoring
- Dependency vulnerability notifications (GitHub Dependabot, npm audit)

**Triage Actions:**
1. Assess severity level (S1-S4)
2. Assign Incident Commander
3. Create incident record in the compliance audit log via `POST /admin/compliance/audit`
4. Open a dedicated incident channel (Slack/Discord)

### Phase 2: Containment (Target: < 1 hour for S1/S2)

**Immediate containment options (ordered by impact):**

| Action | Command / Procedure | Impact |
|--------|-------------------|--------|
| Block specific actor | `POST /feedback` with score=-1.0 | Single actor blocked across all tenants |
| Revoke tenant API key | Rotate key in `data/users.json`, restart service | Tenant loses access until re-keyed |
| Enable IP allowlist | Set `ADMIN_IP_ALLOWLIST` env var, restart | Restricts admin access to specific IPs |
| Disable admin HTTP routes | Set `ADMIN_HTTP_DISABLED=true`, restart | Admin routes return 404 on public listeners |
| Rotate admin key | Update `ADMIN_API_KEY` env var, restart | Invalidates all admin sessions |
| Take service offline | Scale deployment to 0 replicas | Full service outage — last resort |

**Evidence preservation:**
- Export structured logs for the incident time window
- Export the compliance audit log (`GET /admin/compliance/audit`)
- Capture the hash chain verification (`GET /admin/compliance/audit/verify`)
- Screenshot or export relevant dashboard/metrics data

### Phase 3: Eradication & Recovery (Target: < 24 hours for S1)

1. Identify root cause through log analysis and code review
2. Develop and test fix in a non-production environment
3. Deploy fix through standard change management process (PR → review → CI → deploy)
4. Verify fix resolves the root cause without introducing regressions
5. Restore any degraded services to full operation
6. Rotate any potentially compromised credentials

### Phase 4: Post-Incident Review (Target: within 72 hours)

1. Write post-incident report covering:
   - Timeline of events
   - Root cause analysis
   - What worked well in the response
   - What could be improved
   - Action items with owners and deadlines
2. File the report in `docs/compliance/soc2/incidents/`
3. Append a summary to the compliance audit log
4. Update this IRP if gaps were identified
5. Notify affected customers with appropriate detail level

## 6. Customer Notification Guidelines

| Severity | Notification | Timeline | Channel |
|----------|-------------|----------|---------|
| S1 — Data breach | Mandatory | Within 72 hours (GDPR), immediately for active exploitation | Email + status page + in-app banner |
| S2 — Service impact | Required | Within 24 hours | Email + status page |
| S3 — Vulnerability found | Discretionary | After remediation | Changelog / security advisory |
| S4 — Low impact | Not required | N/A | Internal record only |

## 7. Regulatory Reporting

- **GDPR (EU):** Supervisory authority notification within 72 hours of confirmed personal data breach
- **CCPA (California):** Notification to affected residents if unencrypted PII is compromised
- **SOC 2:** Incident logged in compliance audit trail with hash-chain integrity

## 8. Testing & Drills

- **Quarterly:** Tabletop exercise simulating an S2 incident
- **Annually:** Full simulation of S1 response including customer notification draft
- **After every real incident:** Review and update this plan

## 9. Document History

| Date | Change | Author |
|------|--------|--------|
| 2026-05-15 | Initial version | Security Lead |
