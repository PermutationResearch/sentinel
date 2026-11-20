# Custody passport pilot API

This is a restricted, off-chain custody-first simulation surface. Requests use
authenticated organization memberships and explicit roles; caller-supplied
actor labels have no authority. It is not authorization to deploy capital or
release an asset. The development command path remains file-backed.

Real-capital funding is disabled. Funding requires both
`CUSTODY_PILOT_FUNDING_ENABLED=true` and `CUSTODY_SIMULATION_MODE=true`, and
accepts only `simulation:` settlement references. `CUSTODY_LIVE_MODE=true`
fails closed for every custody mutation until the PostgreSQL authority and
independent launch gates are complete.

## Authority and token boundary

The system resolves evidence in this order: executed agreements, official
title/lien registry, trustee/custodian register, signed provider attestations,
the passport, on-chain token state, then self-reported metadata.

`tokenId` represents a contractual withdrawal entitlement only. It cannot by
itself establish title, custody, insurance, compliance clearance, or funding
eligibility.

## Pilot flow

1. Bootstrap an organization membership and register an authorized provider
   with an Ed25519 public key and immutable legal-entity reference:
   `POST /custody/providers`.
2. Create the stable asset passport: `POST /custody/assets`.
3. Submit provider-signed attestations:
   `POST /custody/assets/:assetId/attestations`.
4. Append each permitted lifecycle transition:
   `POST /custody/assets/:assetId/transitions`.
5. Bind the legal agreement and custodian withdrawal record, then add the
   testnet entitlement/escrow reference:
   `POST /custody/assets/:assetId/entitlement` and
   `POST /custody/assets/:assetId/tokenization`.
6. Inspect `GET /custody/assets/:assetId/eligibility`. Only a `true` result can
   reach `POST /custody/assets/:assetId/fund`.

Every passport transition includes a hash of the prior transition. Attestations
are verified with the provider's registered Ed25519 public key, can expire, and
can only be invalidated by an append-only revocation record.

## Funding gate

Funding rejects unless all of these valid, unexpired, non-revoked attestations
are present: identity, title, provenance, stolen-property check, ownership
transfer, custody/condition, insurance, valuation, entitlement, and compliance.
The asset must also be pledged into a registered entitlement escrow and the
requested principal must be at or below the policy-derived net-liquidation
advance. The funding evidence hash binds the organization, jurisdiction,
trustee, custodian, legal agreement, withdrawal register, token/escrow state,
passport event hash, every signed attestation ID, committee proposal, and every
borrower/beneficial-owner/lender/SPV/provider compliance case. Successful
simulation funding posts a balanced debit/credit journal entry.

## Servicing and production-control additions

- Loan servicing supports accruals, fees, repayment allocation, default
  reclassification, expenses, write-offs and liquidation-recovery journals.
  Default requires matching evidence from independent servicer and trustee
  legal entities. Written-off facilities remain economically provisional until
  the recovery cutoff.
- KYC/KYB and AML cases require two different reviewers for clearance.
- The PostgreSQL schema includes organization authority, assets, attestations,
  entitlements, policies, proposals, committee approvals, full loan economics,
  schedules, journals, hash-linked events, terminal outcomes, a transactional
  outbox and a two-step launch-evidence registry.
- Credit term learning is shadow-only. Committee/manual decisions do not invent
  propensities and are excluded from OPE; model promotion fails until artifact,
  support, censoring, integrity, statistical and fairness gates pass.
- `contracts/` contains entitlement-token and escrow audit candidates with
  separate registrar/custodian and servicer/trustee actions.

## Still required before any live pilot

- Route every remaining simulation domain command through the PostgreSQL
  transaction authority. The current HTTP pilot remains file-backed and live
  mutations return `503`; schema presence alone is not production readiness.
- Configure named KYB-approved providers through `createSignedHttpAdapter`;
  generic adapter code cannot establish a provider's legal authority.
- Obtain lane-specific legal opinions and execute/countersign the entitlement
  mapping with each custodian.
- Compile, test, independently audit and rehearse the token/escrow candidates.
- Connect compliance cases to chosen vendors and regulatory reporting.
- Complete backups, access reviews, delivery rehearsals, penetration testing
  and independent application and operational audits.

See [Custody-First Credit Program](./custody-first-credit-program.md) for the
full external-assurance and production gates.
