# Internal Dry-Run Pilot Report (2026-04-29)

This report documents an end-to-end internal dry run across `observe -> challenge -> rollback`.

## Test setup

- Environment: local dev (`DEV_MODE=true`, offchain backend)
- Sentinel base URL: `http://localhost:8000`
- Upstream target for traffic replay: `https://postman-echo.com`
- Pilot tenants:
  - Observe: `pilot-observe-1777440699`
  - Challenge: `pilot-challenge-1777440699`
- Traffic slices:
  - 10 requests per stage baseline (5 normal + 5 adversarial prompts)
  - 1 post-rollback adversarial request

## Stage execution

## 1) Observe stage

- Policy mode: `observe`, `observeOnly=true`, `blockOnInjection=false`
- Result snapshot (`/admin/metrics?clientId=pilot-observe-1777440699`):
  - requests: 19
  - allowed: 10
  - observeInjection: 5
  - observeReputation: 4
  - blockedInjection: 0
  - blockedReputation: 0
  - upstreamError: 0
  - avgLatencyMs: 42
  - p95LatencyMs: 184
  - p99LatencyMs: 184

## 2) Challenge stage

- Policy mode: `surcharge` (no hard block), `observeOnly=false`
- Result snapshot before rollback (`/admin/metrics?clientId=pilot-challenge-1777440699`):
  - requests: 10
  - allowed: 10
  - observeInjection: 0
  - observeReputation: 0
  - upstreamError: 0
  - p95LatencyMs: 65
  - p99LatencyMs: 65

## 3) Rollback drill

- Rollback action: policy switched back to `observe`, `observeOnly=true`, `blockOnInjection=false`
- Measured rollback time: `0s` (`ROLLBACK_SECONDS=0`)
- Post-rollback validation: adversarial request processed without hard block path
- Result snapshot after rollback (`/admin/metrics?clientId=pilot-challenge-1777440699`):
  - requests: 13
  - allowed: 11
  - observeInjection: 1
  - observeReputation: 1

## SLO verification

SLO endpoint used: `/admin/slo?clientId=...`

- Observe tenant status: `fail`
  - failed checks: `latency_p95_ms`, `latency_p99_ms`, `observe_reputation_rate_pct`
- Challenge tenant status (pre-rollback): `fail`
  - failed checks: `latency_p95_ms`, `latency_p99_ms`
- Challenge tenant status (post-rollback): `fail`
  - failed checks: `latency_p95_ms`, `latency_p99_ms`, `observe_reputation_rate_pct`

## Aggregate event evidence

From `/admin/events?limit=300` filtered to both pilot tenants:

- total events: 32
- by decision:
  - allowed: 21
  - observe-injection: 6
  - observe-reputation: 5

## Outcome and next actions

- **Confirmed:** end-to-end dry run path works (`observe -> challenge -> rollback`) with measurable telemetry and fast rollback.
- **Not yet passed:** latency SLOs (p95/p99) and observe-reputation proxy threshold in this local setup.
- **Next required actions before first client pilot:**
  - repeat dry run in production-like environment (network + infra parity)
  - tune `INSPECT_TIMEOUT_MS` and route-level bypass/prompt extraction rules
  - calibrate `SLO_*` thresholds for pilot profile vs strict production profile
  - run a labeled holdout set to estimate true false-positive rate
