# Posture Signals V1

This schema is for Prisma/Wiz/Lacework-style posture integrations and customer GRC exports.

## Resource Shape

```json
{
  "resource_type": "sentinel.ai_api",
  "resource_id": "proxy:acme-prod-openai",
  "tenant_id": "acme-prod",
  "name": "Acme Production OpenAI",
  "state": "partial",
  "observed_at": "2026-06-18T12:00:00.000Z",
  "controls": {
    "routePolicy": "partial",
    "shadowMode": "available",
    "secureMode": "required-for-sensitive-routes",
    "outputScanning": "strict-on-tools",
    "decisionReceipts": "active",
    "siemExport": "active",
    "auditChain": "intact",
    "falsePositiveReview": "active",
    "policySimulator": "available",
    "incidentReplay": "available"
  },
  "metrics": {
    "protectedRoutes": 8,
    "observeOnlyRoutes": 3,
    "unprotectedSensitiveRoutes": 1,
    "blockedThreats30d": 122,
    "falsePositiveRate": 0.012,
    "p95TrustDecisionLatencyMs": 11
  },
  "findings": [
    {
      "severity": "high",
      "title": "Sensitive export route is observe-only",
      "route": "/export/customers",
      "recommendation": "Require secure mode and block high-confidence exfiltration attempts."
    }
  ]
}
```

## State Definitions

| State | Meaning |
| --- | --- |
| `protected` | Sensitive routes enforce policy, SIEM export is active, receipts are active, and latency is within SLO. |
| `observed` | Traffic is mirrored or observed without production blocking. |
| `partial` | Some controls are active, but at least one sensitive route lacks required enforcement. |
| `unprotected` | No current Sentinel traffic or no route policy is configured. |
| `degraded` | Control is configured but unhealthy: audit chain broken, SIEM failing, receipts unavailable, or latency out of SLO. |

## Control Scoring

Recommended score weights:

- Route-level policy: 25
- Sensitive route secure mode: 20
- Receipts and audit chain: 15
- SIEM export: 15
- Output scanning: 10
- False-positive review: 5
- Policy simulator and incident replay: 5
- Latency SLO health: 5

## Posture Findings

Generate posture findings when:

- a sensitive route has no route policy;
- a sensitive route is observe-only after the pilot window;
- secure mode is missing for `/admin/*`, `/export/*`, or `/tools/*`;
- SIEM export is disabled for production clients;
- trust receipts are missing for block/challenge decisions;
- false-positive review is not enabled;
- p95 trust-decision latency exceeds the customer SLO.
