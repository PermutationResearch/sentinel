# Security Events V1

This schema is the normalized event contract for Splunk, Datadog, Elastic, Azure Monitor, S3 batch, gateway adapters, and partner apps.

## Event Shape

```json
{
  "event_id": "req_123:2026-06-18T12:00:00.000Z",
  "source": "sentinel-policy-gateway",
  "tenant_id": "acme-prod",
  "request_id": "req_123",
  "trace_id": "trace_456",
  "decision": "blocked-injection",
  "reason_codes": ["INJ_PROMPT_DIRECT", "ACTION_BOUNDARY_SECURE_MODE"],
  "policy_version": "pol_2026_06_18_1",
  "threat_tag": "prompt-injection",
  "agent_ref": "sha256:<redacted-hash>",
  "latency_ms": 12,
  "at": "2026-06-18T12:00:00.000Z",
  "details": {
    "route": "/admin/users/export",
    "mode": "block",
    "receiptId": "rcp_789",
    "identityConfidence": "medium",
    "identityConfidenceScore": 64,
    "identityConfidenceEvidence": ["tenant API key", "scoped proxy token"],
    "identityConfidenceNegativeSignals": ["seen across 3 tenants in 24 hours"],
    "networkTenantsSeen": 3,
    "estimatedCostSavedUsd": 0.42
  }
}
```

## Required Fields

| Field | Purpose |
| --- | --- |
| `event_id` | Stable idempotency key for SIEM ingestion. |
| `source` | Always `sentinel-policy-gateway` for runtime policy events. |
| `tenant_id` | Customer or proxy client boundary. |
| `request_id` | Correlates gateway response, receipt, and logs. |
| `trace_id` | Correlates multi-hop request flow. |
| `decision` | Runtime outcome. |
| `latency_ms` | End-to-end Sentinel request latency. |
| `at` | ISO-8601 event time. |

## Supported Decisions

- `allowed`
- `blocked-injection`
- `blocked-reputation`
- `blocked-output-scan`
- `observe-injection`
- `observe-reputation`
- `challenge`
- `probation-passthrough`
- `quota-exhausted`
- `upstream-error`
- `rewritten-prompt`
- `escalated`
- `bypassed`

## Identity Confidence

Identity confidence is an operational confidence score, not a claim of perfect person/device attribution.

| Level | Meaning |
| --- | --- |
| `high` | Signed/scoped identity is strong enough for sensitive route enforcement. |
| `medium` | Authenticated traffic, but privileged routes should prefer secure mode or scoped tokens. |
| `low` | Fallback or risky actor signals; sensitive routes should use block, challenge, or secure mode. |

Inputs include trusted declared identity, tenant API key, scoped proxy token, secure mode signature, fallback IP/user-agent fingerprint, recent block velocity, and cross-tenant contributor diversity.

## Privacy Rules

Events must not include:

- raw prompts;
- full model responses;
- bearer tokens;
- cookies;
- API keys;
- payment identifiers;
- personal data unless explicitly configured by the tenant.

Use `agent_ref` instead of raw actor identity. Use receipt IDs for evidence retrieval under authenticated workflows.

## Partner Mapping

| Sentinel field | Splunk | Datadog | Elastic |
| --- | --- | --- | --- |
| `at` | `time` | `timestamp` | `@timestamp` |
| `decision` | `decision` | `status`, tag | `decision` |
| `tenant_id` | `tenant_id` | `tenant:<id>` tag | `tenant_id` |
| `reason_codes` | multivalue field | log attribute | keyword array |
| `agent_ref` | `agent_ref` | log attribute | keyword |

## Alert Seeds

- Critical: `decision=blocked-injection` on `/admin/*`, `/export/*`, or `/tools/*`.
- High: `observe-*` on privileged route while route policy is not enforced.
- High: same `agent_ref` seen across 3 or more tenants in 24 hours.
- High: `details.identityConfidence=low` on `/admin/*`, `/export/*`, or `/tools/*`.
- Medium: p95 trust-decision latency above SLO for 15 minutes.
- Medium: false-positive rate above pilot threshold.
