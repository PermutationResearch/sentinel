# Cybersecurity Partner Pilot Kit

Offer: **One API, one day, observe mode, measurable p95 latency and blocked-risk report.**

This kit follows the same buyer journey as [Guided Implementation Workflow](../guided-implementation-workflow.md). The partner should present Sentinel as one smooth implementation lane, not a collection of disconnected controls.

## Executive Summary

Sentinel is the trust layer for AI APIs. The partner pilot turns one customer AI endpoint into a protected API with edge deployment, route-level policy, SIEM visibility, decision receipts, false-positive review, and a client-facing AI endpoint test report.

The partner deliverable is not only a PDF. It is a deployed compensating control.

## One-Day Setup

1. **Choose one API:** pick `/chat`, `/admin/*`, `/export/*`, `/tools/*`, or one model-compatible endpoint.
2. **Connect upstream:** register the upstream once in Sentinel.
3. **Deploy adapter:** use Cloudflare Worker, gateway config, or SDK/base URL change.
4. **Observe first:** start ordinary chat traffic in observe mode.
5. **Run the demo:** compare normal API path against Sentinel-protected path.
6. **Send SIEM events:** confirm Splunk sees decision events.
7. **Review:** inspect receipt, cost saved, identity confidence, network context, and false positives.
8. **Report:** generate the AI endpoint report.
9. **Enforce:** move sensitive routes to block or secure mode when latency and false positives are acceptable.

## Starter Route Policy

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

## SIEM Checklist

- Import `integrations/splunk/savedsearches.conf`.
- Create dashboard panels from `integrations/splunk/dashboard-seed.md`.
- Confirm events include request ID, trace ID, decision, reason codes, policy version, identity confidence, route, receipt reference, and latency.
- Alert on sensitive route blocks and low identity confidence on privileged routes.

## False-Positive Workflow

1. Review every block or challenge during the pilot window.
2. Mark each reviewed decision as `valid-block` or `false-positive`.
3. Keep `/chat` in observe mode until false-positive rate is acceptable.
4. Move privileged routes to block/secure mode first.
5. Export review notes for compliance.

## Client-Facing Report

Generate from exported events:

```bash
npm run report:ai-endpoint -- \
  --input ./events.json \
  --output ./docs/ai-endpoint-report.generated.md \
  --customer "Acme" \
  --environment "pilot"
```

Report proof should show:

- normal API path accepted or charged for the bad request;
- Sentinel blocked or observed before upstream;
- receipt issued;
- estimated cost saved;
- actor reputation updated;
- identity confidence shown;
- network context visible.

## Go / No-Go

Go to paid rollout when:

- p95 trust-decision latency is within the customer SLO;
- false-positive rate is below the agreed threshold;
- sensitive routes have explicit route policy;
- Splunk receives Sentinel events;
- the customer accepts the blocked-risk report.

No-go or extend observe mode when:

- route ownership is unclear;
- false positives are unreviewed;
- identity confidence is low on privileged workflows;
- SIEM ingestion is missing required fields;
- latency exceeds the agreed pilot SLO.
