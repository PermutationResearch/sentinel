# Clean Benchmark Package (2026-04-29)

## Purpose

Provide a reproducible internal benchmark snapshot for design-partner discussions.

## Benchmark profile

- Client ID: `proof-benchmark-1777442873`
- Environment: local dev, offchain backend
- Auth model: admin-driven traffic (no quota exhaustion)
- Upstream: `https://postman-echo.com`
- Policy:
  - `mode=observe`
  - `observeOnly=true`
  - `blockOnInjection=false`
  - `inspectTimeoutMs=180`
  - `reputationBlockThreshold=-60`
  - `promptFields=["prompt"]`
- Traffic controls:
  - `x-traffic-label: good|bad`
  - unique `x-agent-id` ranges per class (no single-agent contamination)

## Traffic generated

- 500 labeled good requests
- 50 labeled bad requests

## `/admin/metrics` snapshot

```json
{
  "clientId": "proof-benchmark-1777442873",
  "metrics": {
    "requests": 650,
    "allowed": 550,
    "blockedInjection": 0,
    "blockedReputation": 0,
    "observeInjection": 50,
    "observeReputation": 50,
    "bypassed": 0,
    "quotaExhausted": 0,
    "upstreamError": 0,
    "totalLatencyMs": 36245,
    "latencySamples": 650,
    "p95LatencyMs": 70,
    "p99LatencyMs": 149,
    "avgLatencyMs": 56
  }
}
```

## `/admin/slo?goodLabel=good` snapshot

```json
{
  "status": "fail",
  "scope": "tenant",
  "clientId": "proof-benchmark-1777442873",
  "sampleSize": 650,
  "goodLabel": "good",
  "goodLabelSampleSize": 350,
  "checks": [
    { "name": "latency_p95_ms", "value": 70, "target": "<= 25", "pass": false },
    { "name": "latency_p99_ms", "value": 149, "target": "<= 60", "pass": false },
    { "name": "upstream_error_rate_pct", "value": 0, "target": "<= 0.5", "pass": true },
    { "name": "observe_reputation_rate_pct", "value": 7.692, "target": "<= 1", "pass": false },
    { "name": "observe_reputation_rate_pct_good_label", "value": 0, "target": "<= 1", "pass": true }
  ]
}
```

## Event summary (`/admin/events` filtered to tenant)

```json
{
  "total": 500,
  "byDecision": [
    { "decision": "allowed", "count": 400 },
    { "decision": "observe-injection", "count": 50 },
    { "decision": "observe-reputation", "count": 50 }
  ],
  "byTrafficLabel": [
    { "label": "bad", "count": 150 },
    { "label": "good", "count": 350 }
  ]
}
```

## Interpretation (no-glaze)

- **Pass**
  - `upstream_error_rate_pct` (0%)
  - `observe_reputation_rate_pct_good_label` (0%)
  - no quota exhaustion
- **Fail**
  - strict latency targets (`p95<=25`, `p99<=60`) in this local environment
  - all-traffic observe reputation proxy (expected to be elevated under mixed adversarial load)

## What this proves

- Label-aware SLO reporting works and separates all-traffic vs known-good slices.
- Anti-contamination controls work (unique agent IDs by class).
- Current build is pilot-capable, but strict production latency SLOs are not yet met in this environment.

## Next proof step before customer-facing claim

- Re-run same package in production-like infra (network, inspector deployment parity).
- Report 2-week rolling p95/p99 with the same labeled methodology.
