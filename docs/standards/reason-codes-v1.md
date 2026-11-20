# Sentinel Reason Codes v1

Version: `v1`  
Status: Draft (implementation-ready)

## Purpose

Define interoperable reason codes for trust decisions so external systems (gateways, SIEM, support tools, partner APIs) can reliably parse and automate handling.

## Design goals

- Stable machine-readable identifiers
- Clear human meaning
- Actionability (`recommended_action`, `retryable`)
- Backward compatibility (`version` + additive evolution)

## Envelope schema

```json
{
  "version": "v1",
  "decision": "allow|observe|challenge|block",
  "reason_codes": [
    {
      "code": "INJ_PROMPT_DIRECT",
      "category": "injection",
      "severity": "high",
      "recommended_action": "block",
      "retryable": false
    }
  ]
}
```

## Canonical fields

- `code` (string, required): globally stable code ID
- `category` (enum, required): `injection|reputation|token|rate|policy|upstream|system`
- `severity` (enum, required): `low|medium|high|critical`
- `recommended_action` (enum, required): `allow|observe|challenge|block|review`
- `retryable` (boolean, required): whether a client should retry unchanged
- `details` (object, optional): redacted machine context

## Initial code set

## Injection

- `INJ_PROMPT_DIRECT`
  - Direct prompt injection or jailbreak signature detected.
- `INJ_SESSION_ACCUM`
  - Split-attack pattern detected via session accumulation.
- `INJ_FINGERPRINT_MATCH`
  - Prompt fingerprint matched known attack template.

## Reputation

- `REP_BELOW_THRESHOLD`
  - Effective score below policy threshold.
- `REP_PROBATION_REQUIRED`
  - Agent in probation track, stricter controls applied.

## Token / auth

- `TOKEN_SCOPE_VIOLATION`
  - Request exceeds granted token scopes.
- `TOKEN_SECURE_MODE_FAILED`
  - Secure-mode identity hash validation failed.

## Rate / abuse

- `RATE_BURST_VIBE_SHIELD`
  - High-frequency client polling / burst abuse control triggered.

## Policy / routing

- `POLICY_PATH_BYPASS`
  - Request intentionally bypassed by tenant policy.
- `POLICY_OBSERVE_ONLY`
  - Enforcement disabled by observe-only mode.

## Upstream/system

- `UPSTREAM_UNREACHABLE`
  - Upstream transport failed.
- `QUOTA_EXHAUSTED`
  - Billing/quota prevented request continuation.

## Mapping guidance to current decisions

- `blocked-injection` -> one of:
  - `INJ_PROMPT_DIRECT`
  - `INJ_SESSION_ACCUM`
  - `INJ_FINGERPRINT_MATCH`
- `blocked-reputation` -> one of:
  - `REP_BELOW_THRESHOLD`
  - `TOKEN_SCOPE_VIOLATION`
  - `RATE_BURST_VIBE_SHIELD`
- `observe-injection` -> same injection code set, `decision=observe`
- `observe-reputation` -> `REP_BELOW_THRESHOLD`, `decision=observe`
- `bypassed` -> `POLICY_PATH_BYPASS`
- `upstream-error` -> `UPSTREAM_UNREACHABLE`
- `quota-exhausted` -> `QUOTA_EXHAUSTED`

## Evolution rules

- Never repurpose an existing `code`.
- Additive-only in v1 minors.
- Deprecate by documentation first; remove only in next major version.
- Keep `version` explicit in all serialized outputs.

