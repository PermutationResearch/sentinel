# Agent API Security Manifest v1

Status: draft, implemented.

Sentinel exposes a small discovery contract for API providers, agent runtimes, crawlers, security teams, and integration directories. The goal is the same pattern as `.well-known` security metadata: a client should be able to find the gateway, understand what evidence exists, and route traffic without a sales-engineering handoff.

## Discovery

Global manifests:

- `GET /.well-known/api-security.json`
- `GET /.well-known/agent-security.json`

Per-client manifests:

- `GET /trust/:clientId/agent-security.json`

Related documents:

- `GET /openapi.json`
- `GET /.well-known/sentinel-keys.json`
- `GET /trust/:clientId/protected-api-contract.json`
- `GET /trust/:clientId`

## Required fields

| Field | Purpose |
| --- | --- |
| `version` | Manifest version. Current value: `2026-07-06`. |
| `kind` | Stable discriminator. Current value: `agent-api-security-manifest`. |
| `service` | Human-readable service name and base URL. |
| `discovery` | URLs for `.well-known`, OpenAPI, MCP, and trust receipt keys. |
| `securityGateway` | Gateway base URL, default enforcement mode, and supported controls. |
| `auth` | Primary API key header, proxy token header, and admin header. |
| `identity` | Supported identity confidence levels and signed delegation headers. |
| `routes` | Route patterns, methods, protection type, default mode, delegation requirement, and output scan level. |
| `evidence` | Receipt, policy, review, simulation, and checklist evidence support. |
| `integrations` | Reverse proxy, inspect, reputation, and trust center URLs. |

## Identity model

The manifest distinguishes identity levels instead of pretending an API key always equals a human:

- `tenant`
- `client`
- `principal`
- `agent`
- `delegation-tree`
- `behavior-cluster`

Privileged routes can require signed delegation headers:

- `x-secure-user-id`
- `x-secure-user-ts`
- `x-secure-user-hash`

This gives API providers a practical path for subagents: the gateway can treat the caller as a delegated tree of actors, then combine signatures, route policy, reputation, behavioral clustering, and receipt evidence.

## Modes

Routes use one of three default modes:

- `observe` records evidence without blocking.
- `challenge` asks for stronger proof, payment, review, or step-up verification.
- `block` denies requests that violate policy.

## OpenAPI extension

`GET /openapi.json` includes an `x-agent-api-security` extension with canonical links:

- `manifest`
- `agentManifest`
- `trustReceipts`
- `clientManifestTemplate`

Discovery clients should prefer these links over hard-coded paths.
