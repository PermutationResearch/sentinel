# SLO and Rollout Ladder Spec

## Objective

Define safe defaults so Sentinel can be adopted incrementally without violating API reliability.

## SLOs (Default Targets)

- **Added latency budget (trust layer only):**
  - p95 <= 25 ms
  - p99 <= 60 ms
- **False positive budget:**
  - <= 0.5% on validated known-good traffic
- **Availability budget for trust controls:**
  - policy engine available >= 99.9%
  - explicit fail behavior per route (`fail-open` or `fail-closed`)

These are default targets; enterprise tenants can override via policy.

## Rollout Ladder

### Stage 0: Observe

- Log decisions only.
- No traffic blocking.
- Required before any enforcement.

### Stage 1: Challenge

- Apply soft controls first:
  - surcharge mode
  - reduced response payload (when configured)
  - stricter token/scope checks
- Block only for explicit hard-fail policies.

### Stage 2: Enforce

- Full policy actions enabled:
  - allow
  - throttle/sandbox (if configured upstream)
  - block for injection/reputation thresholds

## Entry and Exit Gates

- **Observe -> Challenge:**
  - p95/p99 within budget for 3 consecutive days
  - false-positive estimate < 1.0%
- **Challenge -> Enforce:**
  - false-positive estimate <= 0.5%
  - rollback drill completed successfully in < 5 minutes

## Instant Rollback

- Per-tenant policy switch to observe mode.
- Global emergency toggle to disable enforcement.
- Runbook must include:
  - trigger conditions
  - owner on-call matrix
  - post-incident validation checklist

## Telemetry Requirements

- Expose in `/admin/metrics`:
  - global p95/p99 added latency
  - per-tenant average/p95/p99 latency
  - decision counters by outcome
  - threat tag counters by attack class
- Expose in `/admin/events`:
  - reason-coded decisions with tenant and latency context

