# AI Incident Response Runbook (ISO 42001)

Use this runbook for incidents involving AI safety, harmful outputs, control bypass, or material false positive/false negative behavior.

## Severity levels

- Sev 1: Active harmful impact with customer/business critical risk.
- Sev 2: Significant degradation or high-risk near miss.
- Sev 3: Localized issue with low immediate impact.

## Immediate response (first 15 minutes)

1. Declare incident in on-call channel and assign commander.
2. Freeze risky changes (pause non-essential deploys).
3. Contain blast radius:
   - Set affected tenant(s) to safer mode via policy update.
   - Trigger rollback to `observe` if enforcement quality is uncertain.
4. Capture evidence:
   - Relevant `/admin/metrics` and `/admin/slo` snapshots.
   - Decision events, reason codes, and receipt IDs.

## Containment actions

- If false positives spike:
  - Reduce strictness (challenge/observe).
  - Narrow prompt fields and bypass non-sensitive routes.
- If false negatives spike:
  - Tighten strict policy bundle for high-risk routes.
  - Raise scrutiny for suspicious traffic labels or agents.
- If provider dependency fails:
  - Apply fallback policy behavior.
  - Enforce documented fail-open/fail-closed route strategy.

## Communication

- Internal update cadence:
  - Sev 1: every 30 minutes
  - Sev 2: every 60 minutes
- Customer comms must include:
  - Impact summary
  - Temporary mitigation
  - Expected next update time

## Recovery criteria

Do not close incident until:

- SLOs return within target for two consecutive intervals.
- Root cause identified and documented.
- Corrective action owner and due date assigned.

## Post-incident review (within 5 business days)

- Incident timeline
- Root cause analysis
- Control gaps
- Corrective/preventive actions (CAPA)
- Evidence links

## Evidence checklist

- [ ] Metrics and SLO snapshots saved
- [ ] Policy changes with timestamps
- [ ] Sample decision events and reason codes
- [ ] Customer/internal communication log
- [ ] CAPA ticket(s) created and linked

