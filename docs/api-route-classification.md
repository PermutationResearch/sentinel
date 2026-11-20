# API route classification

This document satisfies security review that intentionally **public** routes are documented. New routes should default to **authenticated** unless there is a clear product reason to expose them.

## Public (no API key)

| Method | Path | Purpose |
|--------|------|---------|
| GET | `/` | Service metadata |
| GET | `/health` | Load balancer / probe |
| GET | `/pricing` | Plan listing |
| GET | `/robots.txt` | Crawler policy |
| GET | `/openapi.json` | OpenAPI discovery document for the public integration surface |
| GET | `/.well-known/api-security.json` | Agent/API security discovery manifest |
| GET | `/.well-known/agent-security.json` | Alias for agent security discovery manifest |
| GET | `/.well-known/sentinel-keys.json` | Trust receipt verification keys |
| POST | `/auth/register` | Account creation |
| POST | `/auth/privy` | Wallet linking (when `PRIVY_ENABLED`) |
| GET | `/auth/verify` | Email verification (token in query; prefer POST) |
| POST | `/auth/verify` | Email verification (token in JSON body) |
| POST | `/auth/resend-verify` | Resend verification email |
| POST | `/billing/webhook` | Stripe webhooks (signature-validated) |
| GET | `/billing/success`, `/billing/cancel` | Stripe redirect landing (text) |
| GET | `/integrations/erc8004/agents/:id/summary` | Optional public on-chain summary |
| GET | `/paid/ping` | x402 demo (when enabled) |
| GET | `/trust/:clientId/agent-security.json` | Public client-specific agent/API security manifest |
| GET | `/trust/:clientId/protected-api-contract.json` | Public protected API contract |
| GET | `/trust/:clientId`, `/trust/:clientId/embed.json` | Public trust center page and badge data |
| GET | `/dashboard` | Admin HTML (requires admin `x-api-key` header) |

## Authenticated

All other documented routes require `x-api-key`, `x-proxy-token`, or Privy Bearer token as described in the main README.

## Admin-only

Routes under `/admin/*` (except where noted) require the admin API key, IP allowlist when configured, and may be hidden when `ADMIN_HTTP_DISABLED=true`.
