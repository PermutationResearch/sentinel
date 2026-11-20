# Protected API Contract

Sentinel is **the trust layer for AI APIs**. A Sentinel-protected API gives buyers a concrete runtime contract:

- Request inspection before upstream execution
- Caller reputation and network-assisted blocking
- Route-level policy for endpoint-specific enforcement
- Shadow mode for no-impact rollout measurement
- Output leakage scanning for sensitive model responses
- Signed decision receipts for blocks, observes, challenges, and replays
- Tamper-evident audit trail for policy and security events
- False-positive review loop with compliance notes
- Policy simulator for enforcement previews
- Incident replay against current policy
- Latency SLO reporting beside blocked-risk metrics

## Production-Safe Rollout

1. Run probe.
2. Register proxy.
3. Send smoke request.
4. View live decision.
5. Switch to observe or shadow mode.
6. Invite security/compliance.

Recommended first policy:

```json
{
  "routePolicies": [
    { "path": "/chat", "policy": { "mode": "observe" } },
    { "path": "/admin/*", "policy": { "mode": "block" } },
    { "path": "/export/*", "requireSecureMode": true },
    { "path": "/tools/*", "policy": { "mode": "block" }, "outputScan": "strict" }
  ]
}
```

## Buyer-Facing Metric

Report blocked risk with operational proof:

- Abusive requests intercepted before upstream
- False-positive rate
- p95 trust-decision latency
- Estimated calls/tokens saved
- Top abusive actors and routes
- Network context, for example: blocked because this actor was seen attacking 3 other tenants

## Trust Center

`GET /trust/:clientId/embed.json` should expose customer-safe proof:

- Controls active
- Threats blocked in last 30 days
- Audit chain intact
- Receipts available
- Last policy update
- p95 trust-decision latency
- False-positive rate

## Latency Debug Header

Proxy responses include `X-Sentinel-Latency-Breakdown`, comma-separated stage timings:

```text
routePolicyMs:1,requestPrepMs:0,inspectionMs:8,reputationMs:2,policyDecisionMs:1,upstreamMs:42
```

Use this during pilots to prove p95 overhead and separate Sentinel decision time from upstream API latency.
