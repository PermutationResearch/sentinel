# Sentinel Trust Decision Receipts v1

Version: `v1`  
Status: Draft (implementation-ready)

## Purpose

Emit signed, verifiable receipts for trust decisions so customers can:

- prove what policy decision was applied,
- audit decision provenance,
- automate downstream governance and dispute handling.

This is protocol-style assurance without requiring crypto UX for end users.

## Receipt model

Each trust decision can produce:

1. **Decision payload** (canonical JSON)
2. **Detached signature** over payload hash
3. **Verification metadata** (key id, algorithm, issued-at)

## Canonical receipt payload

```json
{
  "version": "v1",
  "receipt_id": "tr_01J...",
  "decision_id": "dec_01J...",
  "issued_at": "2026-04-29T00:00:00.000Z",
  "tenant_id": "acme-prod",
  "request_id": "req_...",
  "trace_id": "trc_...",
  "agent_ref": "sha256:3f2a... (or tokenId)",
  "decision": "allow|observe|challenge|block",
  "reason_codes": ["INJ_PROMPT_DIRECT"],
  "policy_version": "policy-2026-04-29-1",
  "score_snapshot": {
    "combined_score": -62,
    "tier": "trap-flagged"
  },
  "latency_ms": 24,
  "trust_decision_latency_ms": 7
}
```

## Signing envelope

Recommended fields:

```json
{
  "alg": "EdDSA",
  "kid": "sentinel-prod-2026-q2",
  "payload_sha256": "hex...",
  "signature": "base64url..."
}
```

Alternative transport: JWS compact/JSON serialization.

## Verification contract

- Publish active public keys via:
  - `GET /.well-known/sentinel-keys.json` (JWKS-like)
- Each receipt includes `kid` so verifiers select the correct key.
- Verify:
  1. payload hash matches
  2. signature valid for key `kid`
  3. `issued_at` within accepted clock skew

## Privacy and minimization

- `agent_ref` should be pseudonymous/hash-based, not raw PII.
- Include only minimal score metadata needed for audit.
- Keep prompt content out of receipts by default.

## Suggested API surface

- `POST /admin/receipts/issue` (internal issue for decision event)
- `GET /admin/receipts/:receiptId` (authorized retrieval)
- `POST /admin/receipts/verify` (optional server-side verifier)
- `GET /.well-known/sentinel-keys.json` (public keys)

## Failure and dispute handling

- If receipt generation fails, decision processing must not fail-open silently:
  - log `receipt_generation_failed`
  - attach internal incident tag
- For disputes:
  - return receipt + verification instructions
  - compare `decision_id` against event log + policy version history

## Rollout plan

1. Generate unsigned payloads in logs first (shadow mode).
2. Enable signatures with rotating keys (single region).
3. Add retrieval + verify endpoints.
4. Include receipt references in partner exports and weekly reports.

