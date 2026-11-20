# SOC 2 Readiness

**Status:** Evidence collection in progress
**Target:** Type I audit within 6 months of 5th paying customer
**Last Updated:** 2026-05-15

---

## Trust Service Criteria Coverage

### Security (CC — Common Criteria)

| Control | Requirement | Status | Evidence |
|---------|-------------|--------|----------|
| CC1.4 | Security awareness & training | Done | [Security Training Policy](security-training-policy.md) |
| CC3.1 | Risk assessment | Done | [Vendor Risk Assessment](vendor-risk-assessment.md) |
| CC5.2 | Logical access controls | Done | Admin API key auth with `timingSafeEqual`, IP allowlist, lockout protection |
| CC6.1 | Logical access audit logging | Done | [Admin audit middleware](../../../src/middleware/admin-audit.ts) — structured JSON + hash-chained compliance log |
| CC6.2 | Access credentials management | Done | Hashed proxy tokens, encrypted upstream keys (AES-256-GCM), scoped session tokens |
| CC6.6 | Encryption in transit | Done | TLS enforced in production for all external connections |
| CC6.7 | Encryption at rest | Done | AES-256-GCM for stored credentials (`src/proxy-store.ts`) |
| CC7.2 | System monitoring | Done | Structured logging (Pino), observability metrics, behavioral anomaly detection |
| CC7.3 | Incident detection | Done | Automated anomaly detection, rate limiting alerts, reputation-based blocking |
| CC7.4 | Incident response | Done | [Incident Response Plan](incident-response-plan.md) |
| CC8.1 | Change management | Done | [Change Management Policy](change-management-policy.md), GitHub PR workflow, CI/CD pipeline |
| CC9.2 | Vendor management | Done | [Vendor Risk Assessment](vendor-risk-assessment.md) |

### Availability (A Criteria)

| Control | Requirement | Status | Evidence |
|---------|-------------|--------|----------|
| A1.2 | Business continuity | Done | [Business Continuity Plan](business-continuity-plan.md) |
| A1.3 | Disaster recovery | Done | [Business Continuity Plan](business-continuity-plan.md) — recovery procedures + testing schedule |

### Processing Integrity (PI Criteria)

| Control | Requirement | Status | Evidence |
|---------|-------------|--------|----------|
| PI1.1 | Accurate processing | Done | Hash-chained compliance audit log with tamper detection (`src/compliance.ts`) |
| PI1.2 | Complete processing | Done | Trust receipts (Ed25519 signed) for every decision (`src/trust-receipts.ts`) |

### Confidentiality (C Criteria)

| Control | Requirement | Status | Evidence |
|---------|-------------|--------|----------|
| C1.1 | Confidential data identification | Done | VeilStream PII detection and pseudonymization (`src/veilstream/`) |
| C1.2 | Confidential data disposal | Partial | VeilStream session-scoped vault with TTL. Need formal data retention policy doc. |

### Privacy (P Criteria — optional for SOC 2)

Not in scope for initial audit. VeilStream provides the technical foundation if needed later.

## Technical Controls Summary

| Control Area | Implementation | File |
|-------------|---------------|------|
| Admin access audit trail | Middleware logs every admin op to structured logger + hash-chained audit log | `src/middleware/admin-audit.ts` |
| Hash-chained audit log | SHA-256 chained entries, tamper-detectable via `/admin/compliance/audit/verify` | `src/compliance.ts` |
| Trust receipts | Ed25519-signed receipts for every trust decision, verifiable via `/admin/receipts/:id` | `src/trust-receipts.ts` |
| Credential encryption | AES-256-GCM with scrypt-derived keys, random IVs, auth tags | `src/proxy-store.ts` |
| Auth lockout | Progressive lockout after failed attempts | `src/auth-lockout.ts` |
| Rate limiting | Redis-backed atomic rate limiter with Lua script | `src/rate-limiter.ts` |
| Bot detection | Cloudflare Turnstile on registration | `src/turnstile.ts` |
| SSRF prevention | DNS-pinned fetches for proxy + probe systems | `src/helpers/dns-safety.ts` |
| Header injection prevention | Validated request IDs, stripped internal headers on proxy forwarding | `src/observability.ts`, `src/helpers/proxy-headers.ts` |
| Error message sanitization | Production returns generic errors, logs full details server-side | `src/utils/errors.ts` |
| Global error handler | `app.onError()` catches unhandled exceptions, prevents stack trace leakage | `src/index.ts` |
| ISO 42001 readiness | Readiness checks at `/admin/compliance/iso42001` | `src/compliance.ts` |

## Remaining Items Before Type I Audit

- [ ] Formal data retention and disposal policy document
- [ ] Status page setup (e.g., Instatus, Statuspage) for availability SLA evidence
- [ ] Automated backup verification testing (currently manual)
- [ ] Onboard compliance automation platform (Vanta or Drata) for continuous monitoring
- [ ] Complete one quarterly tabletop incident response exercise
- [ ] Engage SOC 2 auditor (CPA firm) for Type I examination
