# Privacy threat model

Status: internal baseline awaiting independent review. This document is not a legal opinion or launch approval.

## Scope and invariants

The system converts sensitive evidence into narrowly scoped, signed claims for reputation, security, custody, and credit workflows. Raw identity documents, exact asset locations, stable cross-context identifiers, and unrestricted evidence must not be placed on-chain or supplied to an AI model. Real-capital funding remains disabled.

Trust boundaries are the subject portal, operator APIs, organization-scoped PostgreSQL transactions, the encrypted evidence vault and key provider, external verification/custody providers, federation, on-chain entitlement contracts, and AI/proxy consumers.

The system must preserve these invariants:

- every persisted record has an owner, purpose, classification, and retention basis;
- organization and subject access fails closed without transaction-local identity;
- evidence access requires an exact-resource, purpose-bound, unexpired grant;
- every allow and deny decision produces a signed append-only receipt;
- AI and federation consumers receive minimal claims, not evidence;
- subject identifiers are organization-, purpose-, and epoch-scoped;
- custody, legal, sanctions, title, security, exposure, and funding limits cannot be relaxed by learned policy;
- privacy assurance can clear only its own gate and can never authorize funding.

## Threat register

| ID | Threat | Control | Verification | Residual risk / response |
|---|---|---|---|---|
| P-01 | Tenant or subject boundary escape | Forced PostgreSQL RLS, transaction-local organization/principal/subject identity, non-bypass application role | `npm run verify:privacy-postgres`; penetration test | Database superuser misuse remains privileged; alert on direct production queries and require break-glass review. |
| P-02 | Evidence store or backup disclosure | Per-object DEKs, separate KEK provider, authenticated metadata, ciphertext-only PostgreSQL storage, key rewrap | Ciphertext inspection, tamper tests, backup restore drill | Compromise of application and key authority together can decrypt; separate operators and credentials. |
| P-03 | Insider curiosity or bulk browsing | Exact-resource grants, independent approval, expiry, signed allow/deny receipts, provider and organization roles | Sample denied reads and anomalous-volume alerts | Authorized misuse is possible until detected; use short grants and independent review. |
| P-04 | Cross-service correlation or surveillance graph | Rotating pairwise subject, contributor, actor, and entity references; consumer redaction; bounded federation retention | Correlation test across organizations, purposes, and epochs | Timing and rare-event correlation remains possible; aggregate or delay low-volume signals. |
| P-05 | Stable or sensitive data leaked on-chain | Only opaque entitlement/withdrawal rights and hashes; no raw PII, location, amount, case, or facility identifiers | Contract/event schema review and chain scan | Public transaction timing and wallet linkage remain visible; use privacy-preserving account design and legal disclosure. |
| P-06 | AI model extracts or memorizes evidence | AI receives signed minimal claims and categorical/banded outcomes only; evidence vault is not a model tool | Prompt/tool allowlist test and output leakage evaluation | Provider metadata may remain; use contractual no-training terms and approved deployment geography. |
| P-07 | Compromised verifier issues false claims | Active provider registry, KYB, scoped roles/jurisdictions, signatures, dual approval, online revocation | Invalid signature, suspended provider, replay, and revocation tests | A valid compromised key works until revoked; monitor issuance rate and rehearse emergency revocation. |
| P-08 | Receipt, request, or audit history is altered | Hash chains, append-only triggers, immutable scope fields, outbox-backed events | Mutation rejection and chain verification | A privileged infrastructure actor could replace an entire store; anchor periodic roots outside the primary account. |
| P-09 | Erasure is incomplete | Dataset inventory, schedule registry, exact legal holds, derived-data purge, federation withdrawal, crypto-shredding | Retention-and-deletion rehearsal with reconciliation | Immutable legal/audit records may remain; minimize their contents and explain the lawful limitation. |
| P-10 | Compelled disclosure, seizure, or geopolitical coercion | Data minimization, split keys and providers, jurisdiction map, legal review, signed disclosure receipt | Tabletop exercise by jurisdiction | Lawful compulsion cannot be technically eliminated; collect less, separate control, notify where permitted. |
| P-11 | Stolen account submits or withdraws subject requests | Verified subject binding, independent activation, HTTP-only session, RLS subject equality | Account takeover and cross-subject tests | Account recovery remains sensitive; require step-up verification for exports and material corrections. |
| P-12 | Privacy controls abused to evade AML, sanctions, fraud, or creditor rights | Deletion/restriction is reviewed; scoped legal holds; compliance claims remain revocable and auditable | Rights-request runbook exercises | Overbroad holds can become surveillance; require scope, reason, owner, expiry review, and subject explanation where allowed. |

## Required independent work

An independent assessor must validate this model against deployed infrastructure, cloud/key-provider configuration, contracts, provider integrations, token contracts, operator practices, and each launch jurisdiction. No unresolved critical or high finding may be accepted as launch evidence.
