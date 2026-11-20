# Guided Implementation Workflow

Sentinel should feel like one guided deployment, not separate security products. The user should always know:

- where they are;
- what to do next;
- what proof they are collecting;
- when it is safe to enforce.

## The Smooth Path

### 1. Choose One API

Start with one production-like AI API. Do not ask the customer to model the whole company first.

Good first targets:

- `/chat`
- `/admin/*`
- `/export/*`
- `/tools/*`
- one OpenAI-compatible endpoint
- one Anthropic-compatible endpoint
- one internal agent/tool route

Output: one named `clientId` and one owner.

### 2. Connect Without Changing Payloads

Register the upstream API once, then route traffic through Sentinel.

The user should only have to provide:

- upstream base URL;
- upstream auth header;
- upstream API key;
- adapter type;
- starting mode: `observe`.

Output: one Sentinel proxy URL.

### 3. Deploy The Lightest Adapter

Choose the adapter based on where the customer already controls traffic.

| Existing control point | Use |
| --- | --- |
| Cloudflare | Cloudflare Worker |
| Fastly | Fastly Compute pattern |
| Kong | Kong plugin/config |
| NGINX | NGINX reverse proxy |
| Envoy | route-through-Sentinel first, `ext_proc` later |
| App code only | SDK/base URL change |

Output: traffic reaches Sentinel before the model vendor.

### 4. Observe First

Default to observe mode for ordinary chat traffic. Enforce only sensitive routes at first.

Starter policy:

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

Output: production-safe telemetry without surprising users.

### 5. Run The Killer Demo

The console and partner workflow should center on one loop:

1. Bad request through normal API.
2. Same request through Sentinel.
3. Sentinel blocks or observes.
4. Receipt is issued.
5. Estimated cost saved is shown.
6. Actor reputation updates.
7. Network context is visible.

Example buyer sentence:

> Blocked because this actor was seen attacking 3 other tenants.

Output: one memorable proof chain.

### 6. Send Events To The Existing Security Stack

Do not make the buyer learn a new security console first. Send evidence into what they already use.

First supported lane:

- Splunk saved searches;
- Splunk dashboard seed;
- Sentinel decision events;
- identity confidence;
- receipt ID;
- route policy;
- p95 trust-decision latency.

Output: security teams see Sentinel events in their normal workflow.

### 7. Review False Positives

Every block or observe event should have a review path.

Review outcomes:

- `valid-block`
- `false-positive`
- `pending`

Review evidence:

- request ID;
- route;
- reason codes;
- identity confidence;
- policy version;
- receipt ID;
- notes.

Output: false-positive rate and policy changes.

### 8. Generate The Client-Facing Report

The report should be the artifact that ties the whole deployment together.

It should show:

- endpoint inventory;
- route sensitivity;
- normal API result;
- Sentinel result;
- receipt evidence;
- cost saved;
- actor reputation update;
- identity confidence;
- network context;
- false-positive rate;
- p95 latency;
- recommended route policy.

Output: a security-company-ready AI endpoint report.

### 9. Enforce Route By Route

Move from observe to enforcement only when the proof says it is safe.

Go to enforcement when:

- p95 trust-decision latency is within SLO;
- false positives are reviewed;
- sensitive routes have explicit policy;
- SIEM events are flowing;
- the report is accepted by the customer.

Output: controlled production rollout.

### 10. Expand

After the first API proves value, expand by:

- more endpoints;
- more route policies;
- stricter output scanning;
- secure mode on privileged routes;
- policy simulator;
- incident replay;
- posture signals;
- network-assisted reputation.

Output: protected AI API program, not a one-off test.

## What The User Sees

The user should experience Sentinel as one guided checklist:

```text
Choose API
  -> Connect upstream
  -> Deploy adapter
  -> Observe traffic
  -> Run demo
  -> Send SIEM events
  -> Review false positives
  -> Generate report
  -> Enforce sensitive routes
  -> Expand
```

## What The Security Company Sells

> We can protect one AI API in one day, start in observe mode, prove blocked risk with p95 latency and false-positive review, stream the evidence into Splunk, and leave you with both a deployed control and a client-facing AI endpoint report.

