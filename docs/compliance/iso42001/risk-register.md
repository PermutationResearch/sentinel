# AI Risk Register (ISO 42001)

Update this register at least monthly and after any major incident.

## Scoring model

- Likelihood: 1 (rare) to 5 (frequent)
- Impact: 1 (low) to 5 (critical)
- Inherent risk = Likelihood x Impact
- Residual risk = post-control Likelihood x Impact

## Risk table

| Risk ID | Scenario | Inherent L x I | Control(s) | Residual L x I | Treatment | Owner | Review date | Status |
|---|---|---:|---|---:|---|---|---|---|
| R-001 | Prompt injection bypass causes harmful upstream action | 4 x 5 | Injection detection, strict policy gates, route scoping | 2 x 4 | Mitigate | Security | YYYY-MM-DD | Open |
| R-002 | False positives block legitimate traffic | 3 x 4 | Observe/challenge rollout, SLO guardrails, rollback API | 2 x 3 | Mitigate | Platform | YYYY-MM-DD | Open |
| R-003 | Model/provider outage degrades protection quality | 3 x 4 | Timeouts, fallback policy, fail behavior config | 2 x 3 | Mitigate | SRE | YYYY-MM-DD | Open |
| R-004 | Sensitive data over-collection in prompts/logs | 3 x 5 | Prompt field minimization, pseudonymization paths | 2 x 3 | Mitigate | Security | YYYY-MM-DD | Open |
| R-005 | Third-party dependency drift introduces unmanaged risk | 4 x 3 | Supplier register, periodic reassessment | 2 x 2 | Mitigate | Security | YYYY-MM-DD | Open |

## Decision log

Track approvals for residual risk acceptance.

| Date | Risk ID | Decision | Approver | Notes |
|---|---|---|---|---|
| YYYY-MM-DD | R-00X | Accepted residual risk | Name/Role | Rationale |

