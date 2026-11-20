# Roadmap: ERC-8004 & x402

Reference checklist for when we are ready to add **on-chain agent trust interoperability** (ERC-8004) and **HTTP-native crypto settlement** (x402). Nothing here is committed scope until prioritized; use this doc to avoid rework.

---

## A. Discovery & alignment (verify before building)

1. **ERC-8004 spec snapshot** — Pin the EIP revision + registry ABIs (Identity, Reputation, Validation); note chain IDs and deployments we will support first (e.g. Base vs Ethereum mainnet).
2. **Identity mapping** — Decide how our **`agentId` / `callerId` / declared `x-agent-id`** maps to an **ERC-8004 agent id** (deterministic hash, explicit registration step, or optional link table).
3. **Feedback schema parity** — Map our feedback fields (`value`, decimals, `tag1`/`tag2`, URIs, hashes) to **`giveFeedback` / events** so indexers and other contracts can consume them without bespoke adapters.
4. **Summary semantics** — Document whether **combined score** is EIP-style on-chain aggregation only, or **off-chain enriched** (decay, fast-lane, bandit). Specify what is authoritative on-chain vs off-chain.
5. **Validation registry** — Decide v1: **no validation calls**, **read-only surfacing**, or **invoke** validation hooks (TEE / zkML / stake); defer heavy scope if not needed for launch.
6. **x402 spec snapshot** — Pin transport version (e.g. v2: `PAYMENT-REQUIRED`, `PAYMENT-SIGNATURE`, `PAYMENT-RESPONSE`) and networks/assets (e.g. USDC on Base).
7. **Facilitator model** — Self-verify vs third-party facilitator; key custody, latency budget, and behavior when facilitator is down.
8. **Double-billing policy** — Matrix: **x402 only**, **API key / Stripe only**, or **both** (e.g. wallet pays compute, key identifies tenant). Document for support and billing.
9. **Pricing + reputation** — How **402 quotes** incorporate **tier / multiplier** (fixed per route vs dynamic per agent vs post-auth only).
10. **Compliance & receipts** — Link **settlement id / tx hash** to existing **`requestId` / receipts / audit** events so governance story stays coherent.

---

## B. ERC-8004 — build list

1. **Configuration** — Env for registry addresses, RPC URLs, chain id, read-only vs write mode, gas/signer policy.
2. **Contract client layer** — Typed read/write clients: summaries, feedback submission, optional event subscription for cache invalidation.
3. **Registration (optional v1)** — Flow to register or link agents; publish **`.well-known` / agent card** JSON if we join that ecosystem pattern.
4. **Write path** — On approved feedback, **mirror or replace** off-chain persistence with **on-chain `giveFeedback`**; idempotency keys; retry/backoff; gas estimation.
5. **Read path** — Hydrate scores from chain + apply our **overlays** (decay, penalties, bandit) with documented precedence.
6. **Trap / tag encoding** — Normalize **trap tags** to `tag1`/`tag2` conventions external indexers expect.
7. **Observability** — Metrics/logs for RPC failures, confirmation lag, failed writes; paging rules for “chain unhealthy.”
8. **Operations** — Runbook: key rotation, RPC provider limits, per-chain rollout, safe fallback when chain is unavailable.

---

## C. x402 — build list

1. **Middleware** — Unpaid request → **HTTP 402** + **`PAYMENT-REQUIRED`** per spec; paid retry → verify → proceed.
2. **Quote engine** — Route + optional agent tier → **payment requirements** (amount, asset, `payTo`, timeout, network).
3. **Verification** — Facilitator or local verifier; enforce amount, recipient, expiry, anti-replay.
4. **Idempotency store** — Payment payload hash / id ↔ request so we never double-fulfill or double-charge internal quota.
5. **Ledger bridge** — After settlement, align with **`consumeRequest`** (or single internal “metering” API) so proxy and non-proxy paths stay consistent.
6. **Optional ERC-8004 tie-in** — After successful settlement, **queue on-chain feedback** (payment-backed signal) if product wants it.
7. **Documentation** — Which routes are x402-gated vs key-gated; minimal client examples (curl / agent retry).

---

## D. Verification & QA (exit criteria)

1. **Integration tests** — Mock facilitator: **402 → valid payment → 200**; invalid amount / chain / replay → correct errors.
2. **Billing matrix** — Extend or duplicate patterns from `test/proxy-billing-matrix.test.ts`: tier × **payment rail** (key vs x402) with documented expected behavior.
3. **Resilience tests** — Chain or facilitator unavailable: behavior matches runbook (fail closed vs queued vs read-only).
4. **Security review** — Quote tampering, header injection, replay, abuse of 402 challenge endpoint (rate limits).
5. **Staging testnet** — Full flow on chosen testnet + test facilitator mode.
6. **Load** — Burst of 402 challenges and retries without facilitator or origin overload.

---

## E. Product & legal

1. **Terms** — Finality, disputes, refunds, “paid but upstream error” handling.
2. **Pricing clarity** — Human-readable explanation of quotes vs on-chain payload.
3. **Support** — Tooling to correlate **tx / settlement id** with **requestId** and tenant.

---

## Phased rollout (suggested)

| Phase | Outcome |
|-------|---------|
| **1** | ERC-8004 **read-only**: link/display on-chain reputation in API; document mapping; no writes. |
| **2** | x402 on **one** low-risk route + automated tests + facilitator in staging. |
| **3** | Selective **on-chain feedback writes** + reconciliation / alerting. |
| **4** | x402 on **proxy** with **dynamic quotes** + optional payment-backed reputation signals. |

---

## Related in-repo docs

- Key rotation and ops: [KEY-ROTATION.md](./KEY-ROTATION.md)
- Production checklist: see root `README.md`

---

*Last updated: aligned with internal discussion on ERC-8004 (trustless agents registries) and x402 (HTTP 402 payment flow). Update this file when specs or deployment targets change.*
