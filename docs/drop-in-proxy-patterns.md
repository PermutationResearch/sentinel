# Drop-In Proxy Patterns

Use these minimal patterns to route traffic through Sentinel without application rewrites.

## Pattern 1: OpenAI Node SDK (base URL swap)

```ts
import OpenAI from "openai";

const client = new OpenAI({
  apiKey: process.env.SENTINEL_API_KEY, // Sentinel key
  baseURL: "https://YOUR_DOMAIN/proxy/pilot-openai",
  defaultHeaders: {
    "x-api-key": process.env.SENTINEL_API_KEY!,
  },
});
```

## Pattern 2: Fetch Wrapper (generic JSON APIs)

Register generic REST APIs with `adapter: "generic-json"` or omit `adapter`.
Use `adapter: "graphql"` for GraphQL-over-JSON APIs so Sentinel scans nested
`variables` as well as the top-level operation text.

```ts
export async function viaSentinel(path: string, init: RequestInit = {}) {
  const base = "https://YOUR_DOMAIN/proxy/pilot-api";
  return fetch(`${base}${path}`, {
    ...init,
    headers: {
      "x-api-key": process.env.SENTINEL_API_KEY!,
      "content-type": "application/json",
      ...(init.headers ?? {}),
    },
  });
}
```

## Pattern 3: Backend-to-Backend Scoped Proxy Token

Use when you do not want to expose primary API keys to downstream services.

```bash
curl -s -X POST https://YOUR_DOMAIN/proxy/pilot-openai/tokens \
  -H "x-api-key: sk_live_..." \
  -H "Content-Type: application/json" \
  -d '{"environment":"prod","ttlSeconds":3600,"scopes":["proxy:forward"],"label":"svc-A"}'
```

Forward calls with:

- `x-proxy-token: <issued token>`

## Pattern 4: Browser/Mobile Secure Mode

Enable secure mode during proxy registration, then require:

- `x-secure-user-id`
- `x-secure-user-hash` = `HMAC_SHA256(userId, secureMode.secret)`

Use this when you need client-side traffic to be bound to an authenticated user identity.

## Rollout Safety Defaults

- Start in `observe` mode for at least 72 hours.
- Enable challenge controls on high-risk endpoints first.
- Move to enforce only after latency and false-positive budgets are met.
