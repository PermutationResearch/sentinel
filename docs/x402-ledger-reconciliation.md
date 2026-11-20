# x402 ledger vs metering reconciliation

This API can record x402 settlement in more than one place depending on `X402_LEDGER_MODE` (see `.env.example`). **Settlement success** (facilitator / verifier OK) and **internal quota** (`consumeRequest`, credits, subscription reads) are related but not identical:

- **Credit mode** — Settlement may add USD credits (`addCredits`). Usage elsewhere still flows through normal billing rules.
- **Consume mode** — Settlement may call `consumeRequest` for a read-like operation. Proxy and non-proxy paths may meter differently.
- **None** — No automatic bridge; x402 is only a payment gate for the gated route.

## Why reconciliation matters

Responses can include both settlement metadata and a `ledgerError` (or similar) when the payment path succeeded but internal metering failed, or when idempotency skipped a duplicate. **Do not assume** “payment failed” ⇔ “no side effects” or the converse without checking both the settlement record and the user’s quota state.

## Operational guidance (short term)

1. Correlate **request id**, **x402 payment / idempotency key**, and **tenant / API key** in logs and support tickets.
2. On disputes, compare **facilitator receipt** (or chain event) with **`/billing/status`** (or internal user record) for the same window.
3. Prefer **strict JSON** for file and Redis caches in production (`FILE_STORE_LENIENT_JSON`, `REDIS_LENIENT_JSON` unset or `false`) so corruption surfaces as errors instead of silent empty state.

## Medium / long term

A scheduled **reconciliation job** should compare: settled payments (per idempotency key) ↔ credits consumed ↔ `consumeRequest` audit trail, and alert on drift. Until that exists, treat ledger and settlement as **eventually consistent** and document any manual adjustment procedure for support.

See also: [roadmap-erc8004-x402.md](./roadmap-erc8004-x402.md) (ledger bridge and QA exit criteria).
