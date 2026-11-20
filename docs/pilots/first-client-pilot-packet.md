# First Client Pilot Packet

Use this packet to onboard the first design-partner client with explicit success criteria and operating cadence.

## 1) Pilot objective

- Validate that Sentinel can reduce abusive AI/API traffic exposure before upstream execution.
- Prove this without violating agreed latency and reliability budgets.
- Product posture options:
  - Monitor mode: advise and adapt.
  - Enforce mode: actively prevent and contain.

## 2) Scope

- Integration mode: proxy in front of selected high-risk endpoints.
- Rollout path: `observe -> challenge -> enforce (optional, gated)`.
- Initial duration: 4-6 weeks.
- Precision note: strict mode provides strong mitigation, not a mathematical 100% guarantee. Security remains defense-in-depth plus continuous tuning.

## 3) Architecture (short form)

- Sentinel receives request before upstream.
- Request is inspected and scored.
- Policy action is applied per tenant:
  - allow
  - challenge/surcharge
  - block (when enabled and gated)
- Decision telemetry is recorded via:
  - `/admin/metrics`
  - `/admin/slo`
  - `/admin/events`

## 4) Controls in pilot

- Tenant policy defaults with explicit mode.
- Scoped short-lived proxy tokens.
- Per-tenant thresholds and prompt-field extraction.
- Rollback switch to observe mode.

## Mode packaging

- Tier 1 - Insight (Monitor mode)
  - Sentinel-only visibility path: analyze + score + inform adaptive decisions.
  - Lower-friction rollout for teams prioritizing observability first.

- Tier 2 - Enforcement (Strict mode)
  - Sentinel + strict policy controls in the API path.
  - Automatically block/limit risky behavior based on configured controls.

## 5) Success criteria (locked)

These are pilot gate criteria and should be agreed in writing before kick-off.

- **Interception effectiveness:** >= 50% of labeled abusive traffic intercepted before upstream (or moved to challenge path).
- **Latency budget:** p95 <= 25 ms and p99 <= 60 ms added trust-layer latency for in-scope routes.
- **False-positive proxy:** observe-reputation decision rate <= 1.0% pending labeled holdout validation.
- **Reliability:** upstream error rate attributable to Sentinel <= 0.5%.
- **Rollback:** mode rollback to observe completed in < 5 minutes.

## 6) Reporting cadence

- Daily (async): metrics snapshot and incident notes.
- Weekly (live): KPI review (interception, latency, FP proxy, errors), policy tuning decisions.
- End-of-pilot: benchmark summary and recommendation (`expand`, `tune`, or `stop`).

## 7) Escalation path

- P1 (production impact): immediate rollback to observe mode, incident bridge within 15 minutes.
- P2 (quality degradation): freeze progression to next rollout stage, investigate in same business day.
- P3 (data/metric inconsistency): issue ticket, resolve in weekly tuning cycle.

## Rollback command (API-native)

```bash
curl -X POST "https://YOUR_DOMAIN/admin/proxy/CLIENT_ID/policy" \
  -H "x-api-key: ADMIN_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "policy": {
      "mode": "observe",
      "observeOnly": true,
      "blockOnInjection": false
    },
    "reason": "Emergency rollback to observe-only"
  }'
```

## 8) Evidence checklist

- `/admin/slo` snapshots at each rollout stage.
- `/admin/metrics?clientId=...` snapshots weekly.
- `/admin/events` samples with reason codes.
- Change log of policy adjustments and rollback drills.
- Optional load snapshot: run `scripts/pilot-latency-benchmark.sh` with `REQUESTS=1000`.

## 9) Commercial conversion criteria

- Design-partner moves to paid plan when:
  - success criteria are met for 2 consecutive weeks
  - security + platform owners approve escalation to broader route coverage
  - runbook and escalation ownership are accepted by both parties

## 10) Low-latency pilot defaults

- Policy template: `docs/pilots/low-latency-policy-template.json`
- Recommended starting point:
  - `mode=observe`
  - `observeOnly=true`
  - `inspectTimeoutMs=180`
  - minimal `promptFields` for target route
  - `bypassPaths` for non-risk endpoints
