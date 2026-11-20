# Integration Recipes

Sentinel is a protected API gateway. Pick the recipe closest to the buyer stack, start in observe or shadow mode, then enforce route by route.

Discovery-first integrations can read `GET /.well-known/api-security.json`, `GET /.well-known/agent-security.json`, and `GET /openapi.json`. The manifest advertises the security gateway mode, supported evidence, required auth headers, signed delegation headers, route policy shape, and trust center URLs so API providers can integrate without a custom checklist.

For enterprise security packaging across WAFs, API gateways, SIEMs, posture tools, developer scanners, and AI endpoint assessment reports, see [Security Integrations](./security-integrations.md).

## OpenAI-Compatible APIs

Set the SDK `baseURL` to the Sentinel proxy and pass the tenant API key.

```ts
import OpenAI from "openai";

export const openai = new OpenAI({
  apiKey: process.env.SENTINEL_API_KEY,
  baseURL: "https://YOUR_DOMAIN/proxy/pilot-openai",
  defaultHeaders: { "x-api-key": process.env.SENTINEL_API_KEY! },
});
```

## Anthropic-Compatible APIs

Register the upstream with `adapter: "anthropic"` and route traffic through the proxy path.

```ts
await fetch("https://YOUR_DOMAIN/proxy/pilot-anthropic/v1/messages", {
  method: "POST",
  headers: {
    "x-api-key": process.env.SENTINEL_API_KEY!,
    "content-type": "application/json",
  },
  body: JSON.stringify({ model: "claude-sonnet-4", messages }),
});
```

## Vercel AI SDK

Use a custom base URL/provider wrapper and keep Sentinel in observe mode for the first rollout.

```ts
import { createOpenAI } from "@ai-sdk/openai";

export const model = createOpenAI({
  apiKey: process.env.SENTINEL_API_KEY,
  baseURL: "https://YOUR_DOMAIN/proxy/pilot-openai",
  headers: { "x-api-key": process.env.SENTINEL_API_KEY! },
});
```

## LangChain / LlamaIndex

Point the model client base URL at Sentinel. Keep application code unchanged; Sentinel sees the serialized prompt payload and route.

## Next.js API Routes

Proxy from the server route, never directly from browser code unless secure mode is enabled.

```ts
export async function POST(req: Request) {
  const body = await req.text();
  return fetch("https://YOUR_DOMAIN/proxy/pilot-api/chat", {
    method: "POST",
    headers: {
      "x-api-key": process.env.SENTINEL_API_KEY!,
      "content-type": "application/json",
    },
    body,
  });
}
```

## FastAPI

Use `httpx` and preserve the original route so route-level policy remains meaningful.

```py
import httpx

async def call_model(payload):
    async with httpx.AsyncClient() as client:
        return await client.post(
            "https://YOUR_DOMAIN/proxy/pilot-api/chat",
            headers={"x-api-key": SENTINEL_API_KEY},
            json=payload,
        )
```

## Express / Hono

Forward request bodies through Sentinel from the server side and use scoped proxy tokens for service-to-service traffic.

## GraphQL

Register the client with `adapter: "graphql"`. Sentinel inspects `query`, `mutation`, and nested `variables` while preserving the upstream GraphQL contract.

## Route Policy Rollout

```bash
curl -X POST https://YOUR_DOMAIN/proxy/pilot-api/route-policy \
  -H "x-api-key: $SENTINEL_API_KEY" \
  -H "content-type: application/json" \
  -d '{
    "routePolicies": [
      { "path": "/chat", "policy": { "mode": "observe" } },
      { "path": "/admin/*", "policy": { "mode": "block" } },
      { "path": "/export/*", "requireSecureMode": true },
      { "path": "/tools/*", "outputScan": "strict" }
    ],
    "reason": "pilot rollout"
  }'
```

## Simulator And Reviews

- `GET /proxy/:clientId/policy/simulate?days=7` shows what current policy would block.
- `POST /proxy/:clientId/policy/simulate` tests proposed route policies.
- `POST /proxy/:clientId/decisions/:requestId/review` records false positives and can auto-tune a route into shadow observe mode.
