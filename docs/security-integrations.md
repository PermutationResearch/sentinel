# Security Integrations

Sentinel should meet cybersecurity firms where they already work: API gateways, WAFs, SIEMs, posture dashboards, developer security workflows, and assessment reports.

Use these integrations as parts of one guided deployment, not as separate products. The smooth path is documented in [Guided Implementation Workflow](./guided-implementation-workflow.md):

```text
Choose API -> Connect upstream -> Deploy adapter -> Observe traffic -> Run demo -> Send SIEM events -> Review false positives -> Generate report -> Enforce routes
```

The enterprise integration story is:

1. Deploy at the edge or gateway so bad AI requests are stopped before the model vendor.
2. Emit normalized security events to Splunk, Datadog, Elastic, Azure Monitor, or object storage.
3. Expose posture signals so security teams can score which AI APIs are protected, observed, or missing controls.
4. Produce developer findings with route, payload class, reproduction, policy recommendation, and receipt evidence.
5. Generate an AI endpoint test report that looks familiar to Burp/ZAP users but is specific to prompt injection, tool abuse, data exfiltration, output leakage, and cost abuse.

## WAF / API Gateway Plugin

The plugin is a thin policy enforcement adapter around Sentinel, not a full rewrite of the customer gateway.

Required behavior:

- Forward request metadata and body to Sentinel before upstream execution.
- Preserve original method, path, query, route name, authenticated subject, and caller identity hints.
- Support modes per route: `observe`, `block`, `challenge`, and `require-secure-mode`.
- Fail open only for low-risk routes; fail closed for `/admin/*`, `/export/*`, tool execution, payment, and data deletion routes.
- Attach Sentinel response headers to the upstream response: request ID, decision, receipt ID, decision latency, and reason code.
- Never log full prompts, request bodies, model responses, secrets, bearer tokens, cookies, or payment data.

Minimum request contract:

```http
POST /proxy/:clientId/:upstreamPath
x-api-key: <sentinel proxy key>
x-sentinel-route: /admin/users/export
x-sentinel-subject: user_123
x-sentinel-agent-id: agent_runtime_or_service_account
x-sentinel-mode: observe
content-type: application/json
```

Minimum response contract:

```http
x-sentinel-request-id: req_...
x-sentinel-decision: blocked-injection
x-sentinel-reason-codes: INJ_PROMPT_DIRECT,ACTION_BOUNDARY_SECURE_MODE
x-sentinel-receipt-id: rcp_...
x-sentinel-latency-ms: 9
```

## Cloudflare Edge Worker Pattern

Use this when the buyer wants a fast edge rollout without changing application code.

Reference implementation: [`examples/cloudflare/sentinel-ai-firewall-worker.ts`](../examples/cloudflare/sentinel-ai-firewall-worker.ts).

```ts
export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const sentinelUrl = new URL(env.SENTINEL_BASE_URL);
    sentinelUrl.pathname = `/proxy/${env.SENTINEL_CLIENT_ID}${url.pathname}`;
    sentinelUrl.search = url.search;

    const headers = new Headers(request.headers);
    headers.set("x-api-key", env.SENTINEL_API_KEY);
    headers.set("x-sentinel-route", url.pathname);

    return fetch(sentinelUrl, {
      method: request.method,
      headers,
      body: request.body,
      redirect: "manual"
    });
  }
};
```

Operational rules:

- Put `/admin/*`, `/export/*`, and `/tools/*` into enforced route policy before public rollout.
- Use observe mode for `/chat` until false positives are measured.
- Route health checks around Sentinel unless the health endpoint exercises policy intentionally.

## Fastly Compute Pattern

Use the same pattern as Cloudflare: rewrite the origin request to Sentinel, add `x-api-key`, preserve route metadata, and let Sentinel call the configured upstream. Keep large file uploads out of the Sentinel path unless the route policy explicitly requires inspection.

## Kong Gateway Adapter

Kong can run Sentinel as either:

- a request transformer plus service rewrite to Sentinel; or
- a custom Lua/Go plugin that calls Sentinel for a pre-upstream decision.

Recommended plugin fields:

```yaml
name: sentinel-ai-firewall
config:
  sentinel_base_url: https://sentinel.example.com
  client_id: prod-openai
  api_key_ref: vault://sentinel/prod-openai
  default_mode: observe
  fail_closed_routes:
    - /admin/*
    - /export/*
    - /tools/*
  attach_receipt_headers: true
```

## NGINX Adapter

Use NGINX as a reverse proxy to Sentinel for protected AI API routes. Keep body size, timeout, and buffering settings explicit.

```nginx
location /ai/ {
  client_max_body_size 1m;
  proxy_request_buffering on;
  proxy_read_timeout 30s;

  proxy_set_header x-api-key $sentinel_api_key;
  proxy_set_header x-sentinel-route $uri;
  proxy_set_header x-sentinel-subject $remote_user;

  proxy_pass https://sentinel.example.com/proxy/prod-openai/;
}
```

## Envoy Adapter

Envoy should use Sentinel in one of two ways:

- **Proxy mode:** route selected AI API clusters directly through Sentinel.
- **External processing mode:** call Sentinel as an `ext_proc` or authz decision service, then let Envoy continue to the upstream if allowed.

For most buyers, proxy mode is simpler and gives receipts, cost accounting, upstream latency breakdown, and network reputation with less custom plumbing.

## SIEM App

Sentinel already supports Splunk HEC, Datadog Logs, Elastic bulk ingest, Azure Monitor, and local/S3-style batch export through `siemExport`.

Splunk starter assets:

- [`integrations/splunk/savedsearches.conf`](../integrations/splunk/savedsearches.conf)
- [`integrations/splunk/dashboard-seed.md`](../integrations/splunk/dashboard-seed.md)

SIEM app requirements:

- Saved searches for blocked injection, blocked reputation, observe-only high risk, output leakage, secure-mode failures, and route policy bypass attempts.
- Dashboards for blocked before upstream, false-positive rate, p95 trust-decision latency, estimated cost saved, top actors, and top routes.
- Alert rules for sudden actor velocity, new tenant targeted by known actor, sensitive route blocked, and high-confidence exfiltration attempt.
- Drilldown to request ID, trace ID, receipt ID, reason codes, policy version, and network context.

Example tenant registration fragment:

```json
{
  "siemExport": {
    "enabled": true,
    "batchSize": 25,
    "flushIntervalMs": 5000,
    "destinations": [
      {
        "type": "splunk-hec",
        "url": "https://splunk.example.com/services/collector/event",
        "token": "env:SPLUNK_HEC_TOKEN",
        "index": "ai_security",
        "sourcetype": "sentinel:policy"
      },
      {
        "type": "datadog",
        "apiKey": "env:DATADOG_API_KEY",
        "site": "datadoghq.com",
        "service": "sentinel"
      },
      {
        "type": "elastic",
        "url": "https://elastic.example.com",
        "apiKey": "env:ELASTIC_API_KEY",
        "index": "sentinel-policy"
      }
    ]
  }
}
```

## Prisma / Wiz / Lacework-Style Posture Signal

Posture tools should see Sentinel as an AI API control plane.

Posture checks:

- AI API inventory discovered.
- Protected route count.
- Observe-only route count.
- Enforced sensitive route count.
- Secure mode required for privileged actions.
- Output scanning enabled on tool and export routes.
- SIEM export enabled.
- Receipts enabled.
- Audit chain intact.
- False-positive review process active.
- p95 trust-decision latency within SLO.

Primary posture states:

- `protected`: enforced route policy, receipts, SIEM, and latency SLO are active.
- `observed`: traffic is measured without blocking.
- `partial`: some sensitive routes are missing enforcement.
- `unprotected`: no Sentinel route or no current telemetry.
- `degraded`: control exists but audit, SIEM, latency, or receipt generation is unhealthy.

## Snyk / StackHawk-Style Developer Workflow

Developer security output should be actionable in pull requests and CI.

Finding fields:

- route
- risk class
- affected mode
- reproduction payload class
- expected decision
- observed decision
- policy recommendation
- receipt or trace ID
- owner
- due date

CI gates:

- fail when `/admin/*`, `/export/*`, or `/tools/*` has no route policy;
- fail when a critical prompt-injection payload reaches upstream in block mode;
- warn when observe mode catches high-risk requests but false-positive review is disabled;
- warn when p95 trust-decision latency exceeds the pilot SLO.

## Burp / ZAP-Style AI Endpoint Test Report

The report should not claim exploitability from a single payload. It should group evidence by attack class and route sensitivity.

Report sections:

- endpoint inventory
- route classification
- test payload classes
- normal API result
- Sentinel observe/block result
- receipt evidence
- cost saved estimate
- actor reputation update
- network context
- false-positive notes
- recommended policy changes

See [AI endpoint test report template](./ai-endpoint-test-report-template.md).

## Partner Pilot Kit

Use [Cybersecurity Partner Pilot Kit](./pilots/cybersecurity-partner-pilot-kit.md) for the first paid wedge:

> One API, one day, observe mode, measurable p95 latency and blocked-risk report.

Commercial packaging is in [Pricing And Packaging](./pricing-packaging.md).
