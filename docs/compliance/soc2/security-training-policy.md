# Security Awareness & Training Policy

**Document Owner:** Security Lead
**Last Reviewed:** 2026-05-15
**Review Cadence:** Annually
**SOC 2 Mapping:** CC1.4

---

## 1. Purpose

All personnel with access to Sentinel production systems, source code, or customer data must maintain baseline security awareness. This policy defines training requirements, topics, and completion tracking.

## 2. Scope

Applies to:
- All employees and contractors with production system access
- All engineers with source code commit access
- Any person with access to customer data or credentials

## 3. Training Requirements

### 3.1 Onboarding Training (Within First Week)

Every new team member completes the following before receiving production access:

| Topic | Format | Duration |
|-------|--------|----------|
| Secure development practices | Self-study + quiz | 1 hour |
| Incident response procedures | Read IRP + walkthrough | 30 minutes |
| Access control & credential management | Self-study | 30 minutes |
| Data classification & handling | Self-study | 30 minutes |
| Change management process | Read CMP + walkthrough | 30 minutes |

**Materials:**
- This document + linked compliance docs in `docs/compliance/soc2/`
- OWASP Top 10 for API Security (external reference)
- Company-specific secure coding guidelines (in-repo)

### 3.2 Annual Refresher Training

All personnel complete annually:

| Topic | Format | Duration |
|-------|--------|----------|
| Security awareness refresher | Self-study + updated quiz | 1 hour |
| Incident response tabletop exercise | Group exercise | 1 hour |
| Review of security incidents from past year | Discussion | 30 minutes |
| Updated threat landscape briefing | Self-study | 30 minutes |

### 3.3 Role-Specific Training

| Role | Additional Training |
|------|-------------------|
| Engineers | Secure code review practices, dependency management, SAST/DAST tooling |
| Operations | Infrastructure security, secret management, monitoring and alerting |
| Customer-facing | Social engineering awareness, data handling procedures, customer notification procedures |

## 4. Security Topics Covered

### 4.1 Secure Development

- Input validation and output encoding
- Authentication and authorization patterns
- Cryptographic best practices (key management, hashing, encryption)
- Dependency management and supply chain security
- Secure logging (what to log, what never to log)
- SSRF, injection, and common vulnerability patterns

### 4.2 Operational Security

- Credential management (never in code, environment variables, rotation schedules)
- Principle of least privilege for system access
- Multi-factor authentication requirements
- Secure communication channels
- Physical security for devices with production access

### 4.3 Incident Handling

- How to identify a potential security incident
- Escalation procedures and contact information
- Evidence preservation requirements
- Communication protocols during incidents

### 4.4 Data Handling

- Data classification levels (public, internal, confidential, restricted)
- PII handling requirements
- Data retention and disposal procedures
- Cross-border data transfer considerations

## 5. Completion Tracking

### Training Record Format

| Field | Description |
|-------|-------------|
| Person | Full name |
| Training | Topic completed |
| Date | Completion date |
| Type | Onboarding / Annual / Role-specific |
| Evidence | Quiz score, exercise participation, sign-off |
| Next due | Date of next required training |

### Current Training Records

| Person | Training | Date | Type | Next Due |
|--------|----------|------|------|----------|
| Founder / Security Lead | Full onboarding + annual | 2026-05-15 | Initial | 2027-05-15 |

*Updated as team grows. Each new hire gets a row added within their first week.*

## 6. Non-Compliance

- Personnel who do not complete required training within the deadline lose production access until training is completed
- Repeated non-compliance is escalated to management
- Training completion status is reviewed during quarterly compliance checks

## 7. Document History

| Date | Change | Author |
|------|--------|--------|
| 2026-05-15 | Initial version | Security Lead |
