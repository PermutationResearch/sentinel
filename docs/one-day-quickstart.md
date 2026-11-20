# One-Day Guided Quickstart

Sentinel is the trust layer for AI APIs. This quickstart is the shortest smooth path from “we have an AI API” to “we have observable, reviewable protection.”

For the complete buyer journey, see [Guided Implementation Workflow](./guided-implementation-workflow.md).

## Outcome By End Of Day

- One upstream AI API is routed through Sentinel.
- Traffic starts in observe mode.
- Sensitive routes have explicit policy.
- Splunk/SIEM-ready decision events are available.
- A bad request demo shows normal API versus Sentinel-protected API.
- A report shows blocked risk, false positives, identity confidence, and p95 trust-decision latency.

## Prerequisites

- Node 20+
- Existing upstream API endpoint (OpenAI-compatible or standard JSON API)
- Local Sentinel environment running on `http://localhost:8000`

## Step 1: Start Sentinel

```bash
cp .env.example .env
npm start
```

## Step 2: Register One Owner And API Key

```bash
API_KEY=$(curl -s -X POST http://localhost:8000/auth/register \
  -H "Content-Type: application/json" \
  -d '{"email":"platform@example.com"}' | jq -r .apiKey)
echo "$API_KEY"
```

## Step 3: Register One Upstream API In Observe Mode

```bash
curl -s -X POST http://localhost:8000/proxy/register \
  -H "x-api-key: $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "clientId": "pilot-openai",
    "name": "Pilot OpenAI",
    "targetBaseUrl": "https://api.openai.com",
    "authHeader": "Authorization",
    "authValue": "Bearer sk-REPLACE",
    "promptFields": ["messages"],
    "policy": {
      "mode": "observe",
      "blockOnInjection": false,
      "reputationBlockThreshold": -40
    }
  }'
```

## Step 4: Issue A Short-Lived Scoped Token

```bash
curl -s -X POST http://localhost:8000/proxy/pilot-openai/tokens \
  -H "x-api-key: $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "environment": "pilot",
    "ttlSeconds": 86400,
    "scopes": ["proxy:forward","flags:read:public"],
    "label": "pilot-client"
  }'
```

## Step 5: Route Traffic Through Sentinel

- Replace upstream base URL:
  - from: `https://api.openai.com`
  - to: `http://localhost:8000/proxy/pilot-openai`

No payload shape changes required for pass-through flows.

## Step 6: Send Smoke Traffic

```bash
curl -s -X POST http://localhost:8000/proxy/pilot-openai/v1/chat/completions \
  -H "x-api-key: $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"model":"gpt-4o-mini","messages":[{"role":"user","content":"Hello"}]}'
```

## Step 7: Run The Demo Loop

Show the same bad request in two paths:

1. Normal API path: request passes or spends upstream money.
2. Sentinel path: request is blocked or observed before upstream.
3. Receipt is issued.
4. Cost saved is shown.
5. Actor reputation and identity confidence are updated.
6. Network context is visible.

## Step 8: Capture Proof Metrics

```bash
curl -s -H "x-api-key: $API_KEY" "http://localhost:8000/admin/metrics"
curl -s -H "x-api-key: $API_KEY" "http://localhost:8000/admin/events?limit=100"
```

Record:

- p95 trust-decision latency;
- allowed/observe/blocked decisions;
- reason codes and threat tags;
- abusive requests intercepted before upstream;
- estimated cost saved;
- identity confidence mix;
- false-positive rate on reviewed events.

## Step 9: Generate The Report

Export recent events, then generate the client-facing report:

```bash
npm run report:ai-endpoint -- \
  --input ./events.json \
  --output ./docs/ai-endpoint-report.generated.md \
  --customer "Pilot Customer" \
  --environment "pilot"
```

## Next-Day Path

- Review false positives.
- Keep `/chat` in observe mode until the review window is clean.
- Enforce `/admin/*`, `/export/*`, and `/tools/*` route by route.
- Invite security/compliance with the trust center, Splunk dashboard, receipts, and report.
