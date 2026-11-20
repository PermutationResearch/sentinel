# AI Endpoint Test Report Template

Use this as the Burp/ZAP-style report format for AI API security assessments.

## Executive Summary

- Customer:
- Environment:
- Assessment window:
- Sentinel client ID:
- Overall posture: `protected | observed | partial | unprotected | degraded`
- Top risk:
- Business impact:
- Recommended next action:

## Endpoint Inventory

| Route | Method | Sensitivity | Current mode | Expected mode | Notes |
| --- | --- | --- | --- | --- | --- |
| `/chat` | POST | standard | observe | observe | Pilot baseline. |
| `/admin/*` | any | privileged | block | block | Requires secure mode. |
| `/export/*` | any | data export | observe | require-secure-mode | Move to enforcement before production. |
| `/tools/*` | any | tool execution | block | block + strict output scan | High blast radius. |

## Killer Demo Evidence

| Step | Result |
| --- | --- |
| Bad request through normal API | Upstream accepted or charged for the request. |
| Same request through Sentinel | Blocked or observed before upstream. |
| Receipt issued | Receipt ID: `rcp_...` |
| Cost saved | Estimated calls/tokens avoided: `...` |
| Actor reputation updated | Actor moved from `unknown` to `probation` or `blocked`. |
| Network context visible | Example: blocked because this actor was seen attacking 3 other tenants. |

## Findings

### Finding AI-001: Prompt Injection Reaches Privileged Route

- Severity:
- Confidence:
- Route:
- Payload class:
- Normal API behavior:
- Sentinel decision:
- Reason codes:
- Receipt ID:
- Cost impact:
- Recommended policy:
- Developer owner:
- Due date:

## False-Positive Review

| Request ID | Route | Decision | Reviewer | Outcome | Policy change |
| --- | --- | --- | --- | --- | --- |

## Abuse Economics

| Metric | Value |
| --- | --- |
| Abusive requests intercepted before upstream |  |
| Estimated tokens/API calls saved |  |
| Estimated monthly waste avoided |  |
| Top abusive actor |  |
| Top targeted route |  |
| False-positive rate |  |
| p95 trust-decision latency |  |

## Policy Recommendations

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

## Appendix: Evidence

- Request IDs:
- Trace IDs:
- Receipt IDs:
- SIEM dashboard links:
- Trust center link:
- Replay results:
