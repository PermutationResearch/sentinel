# Splunk Dashboard Seed

Use the existing `sentinel:policy` sourcetype from `siemExport`.

## Panels

### Blocked Before Upstream

```spl
index=ai_security sourcetype=sentinel:policy decision=blocked-*
| timechart span=15m count by decision
```

### Abuse Economics

```spl
index=ai_security sourcetype=sentinel:policy
| eval saved=coalesce(details.estimatedCostSavedUsd, 0)
| stats count(eval(match(decision, "^blocked"))) as blocked_before_upstream,
        sum(saved) as estimated_cost_saved_usd,
        perc95(latency_ms) as p95_latency_ms
        by tenant_id
```

### Identity Confidence

```spl
index=ai_security sourcetype=sentinel:policy
| stats count by tenant_id details.identityConfidence details.route
| sort tenant_id details.route -count
```

### Network Reputation Context

```spl
index=ai_security sourcetype=sentinel:policy details.networkContributors24h>0
| table _time tenant_id request_id decision details.route details.networkContext details.networkContributors24h
```

### Sensitive Route Events

```spl
index=ai_security sourcetype=sentinel:policy (details.route="/admin/*" OR details.route="/export/*" OR details.route="/tools/*")
| table _time tenant_id request_id trace_id decision reason_codes details.identityConfidence details.receiptId
```
