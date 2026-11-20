# ISO/IEC 42001 Readiness Pack (Sentinel)

This document operationalizes ISO/IEC 42001 readiness for Sentinel.
It is a readiness and evidence framework, not a certification claim.

## Scope

- Product scope: Sentinel trust-layer controls for AI/API traffic.
- Included capabilities:
  - Prompt injection and abuse detection.
  - Reputation scoring and policy enforcement.
  - Tenant policies and rollout controls (`observe -> challenge -> enforce`).
  - Trust decision telemetry and SLO monitoring.
- Excluded from this document:
  - Legal interpretations of certification requirements.
  - Third-party controls outside Sentinel's operating boundary.

## Certification posture

- Allowed claim: "ISO 42001 readiness program in place."
- Not allowed claim: "ISO 42001 certified" unless a formal external audit is completed.

## AI management system (AIMS) control matrix

Use this table as the working tracker for audit readiness.

| Domain | Sentinel coverage today | Required evidence artifact | Current status | Owner |
|---|---|---|---|---|
| AI governance and accountability | Named product controls and admin governance endpoints exist. | Governance charter, RACI, control owner list. | Partial | Product + Security |
| AI risk assessment and treatment | Risk controls in policy engine and staged rollout ladder are implemented. | Risk register with likelihood/impact, treatment plan, review cadence. | Partial | Security |
| Human oversight | Observe/challenge modes and rollback exist; manual policy changes supported. | Human override SOP, approval chain, on-call escalation matrix. | Partial | Ops |
| Transparency and explainability | Decision reasons, reason codes, and trust decision receipts are available. | Decision rationale examples and customer-facing explanation policy. | Partial | Product |
| Data governance and minimization | Prompt field scoping and sanitization paths exist; tenant boundaries supported. | Data inventory, retention schedule, DPIA/PIA where applicable. | Partial | Security + Legal |
| Performance monitoring | `/admin/metrics` and `/admin/slo` provide measurable quality/latency data. | Weekly SLO reports, model efficacy snapshots by attack class. | Implemented | Engineering |
| Incident response for AI harms | Rollback path and policy updates exist; incident packet docs exist. | AI incident runbook, post-incident template, tabletop records. | Partial | Ops + Security |
| Third-party dependency control | External model/provider dependencies are known but not formally governed in one place. | Supplier register, vendor risk assessments, fallback strategy. | Gap | Security |
| Change management | Policy updates and deployment docs exist. | Change approval record and release signoff checklist for AI-impacting changes. | Partial | Engineering |
| Continuous improvement | Pilot benchmark loop exists with measurable outputs. | Quarterly management review minutes and corrective action log. | Partial | Leadership |

## Mandatory artifacts to create or maintain

Store artifacts in `docs/compliance/iso42001/` unless another system of record is required.

1. `aims-governance-charter.md`
2. `risk-register.md`
3. `model-and-dependency-register.md`
4. `human-oversight-sop.md`
5. `ai-incident-response-runbook.md`
6. `supplier-risk-register.md`
7. `change-control-checklist.md`
8. `management-review-template.md`

## Minimum operational controls (must pass before customer-facing claim)

- Governance
  - Control owners assigned for each AIMS domain.
  - Monthly AIMS review meeting scheduled.
- Risk
  - Top 10 AI risk scenarios scored and treatment-defined.
  - Residual risk accepted explicitly by accountable owner.
- Monitoring
  - SLO checks reported weekly (`p95/p99`, false-positive proxy, upstream error).
  - Efficacy segmented by attack class and traffic quality labels.
- Safety and response
  - Rollback validated in under 5 minutes in a dry-run.
  - AI incident response runbook tested at least once per quarter.
- Data controls
  - Prompt fields minimized per route.
  - Retention periods and deletion workflow documented.
- Supplier controls
  - Third-party model/provider register complete.
  - Supplier failure fallback documented and tested.

## Evidence collection cadence

- Weekly:
  - `/admin/slo` and `/admin/metrics` snapshots for pilot tenants.
  - Notable policy changes and rationale.
- Monthly:
  - Risk register update and residual risk signoff.
  - Supplier dependency review.
- Quarterly:
  - AI incident tabletop simulation.
  - Management review with corrective actions.

## Internal audit checklist (go/no-go)

Mark each item `Pass` before external positioning as "audit-ready."

- [ ] Governance charter approved and signed.
- [ ] AIMS scope and boundary diagram published.
- [ ] Risk register current (<= 30 days old).
- [ ] Human oversight and override procedures trained.
- [ ] Incident runbook tested with recorded outcomes.
- [ ] Data inventory + retention map complete.
- [ ] Supplier risk register complete and reviewed.
- [ ] SLO reporting history available for last 8 weeks.
- [ ] Benchmark evidence includes attack-class segmentation.
- [ ] Change-control evidence linked to AI-impacting releases.

## External messaging guardrails

- Say: "Sentinel provides compliance-enabling controls aligned to ISO 42001 practices."
- Say: "Certification status depends on formal audit scope and assessor outcome."
- Do not say: "Guaranteed compliance" or "automatically ISO-certified."

