# Vendor Risk Assessment

**Document Owner:** Security Lead
**Last Reviewed:** 2026-05-15
**Review Cadence:** Annually (or when adding a new vendor)
**SOC 2 Mapping:** CC9.2

---

## 1. Purpose

Sentinel relies on third-party services for infrastructure, payments, authentication, and monitoring. This document assesses the security posture of each vendor, classifies their risk tier, and defines ongoing monitoring requirements.

## 2. Risk Classification

| Tier | Criteria | Review Cadence | Requirements |
|------|----------|---------------|--------------|
| **Critical** | Processes or stores customer data; service outage causes Sentinel outage | Quarterly | SOC 2 Type II or equivalent, DPA signed, incident notification SLA |
| **High** | Handles payment data or authentication credentials | Semi-annually | PCI DSS or SOC 2, DPA signed |
| **Medium** | Infrastructure provider without direct data access | Annually | SOC 2 or ISO 27001, SLA documented |
| **Low** | Development tooling, no production data access | Annually | Security practices reviewed |

## 3. Current Vendor Inventory

### 3.1 Critical Tier

#### Fly.io (Application Hosting)
- **Service:** Application runtime, container orchestration
- **Data handled:** All application data in transit and at rest (encrypted volumes)
- **Compliance:** SOC 2 Type II
- **DPA:** Available on request
- **SLA:** 99.99% uptime
- **Risk notes:** Single hosting provider — outage = full service outage. Mitigated by multi-region deployment capability.
- **Last reviewed:** 2026-05-15

#### Redis Provider (Cache / Rate Limiting)
- **Service:** In-memory data store for rate limiting, caching, session state
- **Data handled:** Rate limit counters, cache entries, reputation score cache
- **Compliance:** SOC 2 Type II (verify with chosen provider)
- **Risk notes:** Redis failure is non-fatal — system falls back to in-memory counters. No PII stored in Redis.
- **Last reviewed:** 2026-05-15

#### PostgreSQL Provider (Persistent Storage)
- **Service:** Relational database for reputation scores, entity data
- **Data handled:** Agent reputation scores, entity reputation data, decision history
- **Compliance:** SOC 2 Type II (verify with chosen provider)
- **Risk notes:** Database contains reputation scores (not PII). Encrypted at rest and in transit.
- **Last reviewed:** 2026-05-15

### 3.2 High Tier

#### Stripe (Payment Processing)
- **Service:** Subscription billing, credit purchases, webhook events
- **Data handled:** Payment method tokens (Stripe handles raw card data), customer IDs, invoice data
- **Compliance:** PCI DSS Level 1, SOC 2 Type II
- **DPA:** Included in terms of service
- **Risk notes:** No raw payment card data touches Sentinel systems. Stripe.js handles card collection client-side. Webhook signatures verified via `stripe-signature` header (production only).
- **Last reviewed:** 2026-05-15

#### Privy (Web3 Authentication)
- **Service:** Wallet-based authentication, user identity verification
- **Data handled:** Wallet addresses, authentication tokens, user sessions
- **Compliance:** SOC 2 Type II
- **Risk notes:** Privy handles the authentication flow. Sentinel receives verified wallet addresses and user IDs. No private keys transit through Sentinel.
- **Last reviewed:** 2026-05-15

### 3.3 Medium Tier

#### GitHub (Source Code & CI/CD)
- **Service:** Source code repository, CI/CD pipeline (GitHub Actions), code scanning (CodeQL)
- **Data handled:** Source code, CI/CD secrets (encrypted), PR reviews
- **Compliance:** SOC 2 Type II, ISO 27001
- **Risk notes:** Repository access is restricted. Secrets stored in GitHub encrypted secrets. Branch protection rules enforced.
- **Last reviewed:** 2026-05-15

#### Cloudflare (DNS / CDN / Turnstile)
- **Service:** DNS resolution, CDN caching, Turnstile bot detection
- **Data handled:** DNS queries, HTTP headers (including IP addresses), Turnstile challenge tokens
- **Compliance:** SOC 2 Type II, ISO 27001
- **Risk notes:** Cloudflare sees all HTTP traffic when used as CDN/proxy. Turnstile is used for registration bot detection only.
- **Last reviewed:** 2026-05-15

### 3.4 Low Tier

#### npm Registry (Package Management)
- **Service:** JavaScript package distribution
- **Data handled:** None (read-only dependency downloads)
- **Risk notes:** Supply chain risk mitigated by `package-lock.json` pinning, `npm audit` scanning, and Dependabot alerts.
- **Last reviewed:** 2026-05-15

## 4. Vendor Onboarding Checklist

Before integrating a new vendor:

- [ ] Classify risk tier (Critical / High / Medium / Low)
- [ ] Verify compliance certifications (SOC 2, ISO 27001, PCI DSS as applicable)
- [ ] Review data processing agreement (DPA) for Critical/High tier
- [ ] Confirm encryption in transit (TLS 1.2+) and at rest
- [ ] Document incident notification SLA for Critical tier
- [ ] Verify data residency meets regulatory requirements
- [ ] Add to this vendor inventory with review date
- [ ] Set calendar reminder for next review

## 5. Vendor Offboarding Checklist

When removing a vendor:

- [ ] Revoke all API keys, tokens, and access credentials
- [ ] Confirm data deletion or return per DPA terms
- [ ] Remove vendor integrations from codebase
- [ ] Update this inventory
- [ ] Verify no residual data remains in logs or backups

## 6. Document History

| Date | Change | Author |
|------|--------|--------|
| 2026-05-15 | Initial version | Security Lead |
