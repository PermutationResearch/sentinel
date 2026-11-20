# Custody-First Credit Program

Status: Architecture and execution plan v1  
Initial scope assumption: German high-value art and Florida titled vehicles  
Product posture: B2B/pilot decision support before live lending

## 1. Mission and definition of done

Build a custody-first credit rail in which an authenticated asset is legally
transferred or otherwise placed under an enforceable bankruptcy-remote
structure, physically controlled before funding, represented by a transferable
redemption right, and serviced through an auditable ledger until release or
default liquidation.

The program is complete only when a pilot can demonstrate, with external legal
and security sign-off:

1. no capital can be released before every jurisdiction-specific collateral
   gate passes;
2. the asset, legal owner, custodian, insurance, appraisal, token and loan
   records reconcile to one immutable history;
3. a valid repayment releases the asset only to the authorized redemption-right
   holder;
4. a simulated default transfers control and produces physical-delivery or
   liquidation instructions without changing historical evidence;
5. every money movement balances in a double-entry ledger;
6. KYC/AML, sanctions, title, lien and stolen-property checks fail closed;
7. contract, application, operational and legal audits have no unresolved
   critical findings.

### Non-goals for the first pilot

- consumer lending;
- permissionless asset onboarding or anonymous borrowing;
- accepting arbitrary assets or jurisdictions;
- making the NFT itself the legal source of ownership;
- automatic liquidation without human and legal control gates;
- production capital deployment before legal opinions and external audits.

## 2. Grounding and assumptions

| Item | Status | Basis | Program impact |
|---|---|---|---|
| Security identity, evidence, reputation and decision receipts exist | Confirmed | Current Sentinel repository | Reuse trust primitives; do not create a second identity system |
| Generic credit events and advisory decisions exist | Confirmed | `src/credit-engine.ts` | Migrate to collateral-specific profiles; repayment reputation remains secondary |
| Physical control occurs before funding | Required | User-supplied operating model | Becomes a hard state-machine invariant |
| German art and Florida vehicles are the first lanes | Assumed | Conversation examples | All policies and adapters must be namespaced by asset class and jurisdiction |
| Legal records are authoritative; tokens carry contractual redemption control | Recommended | Substance-over-form and property-law constraints | Token ownership alone never proves physical ownership |
| Initial deployment uses an EVM L2/testnet | Assumed | Existing EVM/x402 code | Chain selection remains configurable; no mainnet until audit |
| Pilot is B2B or professionally managed | Assumed | Reduces early consumer-credit risk | Consumer launch requires a separate legal and compliance gate |
| External providers expose usable APIs or signed exports | Unknown | Vendor selection incomplete | Adapters support API, webhook and signed-document ingestion |

Legal design must be confirmed by qualified counsel. Relevant primary-source
anchors include [German Civil Code section 929](https://www.gesetze-im-internet.de/englisch_bgb/englisch_bgb.html#p4503)
on agreement and delivery,
[German Insolvency Code section 47](https://www.gesetze-im-internet.de/englisch_inso/englisch_inso.html#p0313)
on separation rights,
[MiCA recitals 10–11](https://eur-lex.europa.eu/eli/reg/2023/1114/oj/eng)
on substance-over-form NFT classification,
[Florida Statutes section 679.1091](http://www.leg.state.fl.us/statutes/index.cfm?App_mode=Display_Statute&URL=0600-0699/0679/Sections/0679.1091.html)
and [section 679.620](http://www.leg.state.fl.us/statutes/index.cfm?App_mode=Display_Statute&URL=0600-0699/0679/Sections/0679.620.html),
and [EU Directive 2018/843](https://eur-lex.europa.eu/eli/dir/2018/843/oj/eng)
for high-value art AML scope.

## 3. Architecture decision

Use an off-chain legal and operational system of record with on-chain control
and independently verifiable hashes.

```text
Identity/KYB ─┐
Asset intake ─┼─> Asset Passport ─> Attestation Graph ─> Eligibility Gate
Providers ────┘          │                   │                  │
                         │                   │                  v
                  Evidence vault      Valuation engine    Funding ledger
                         │                   │                  │
                         └──────────> Entitlement registry <───┘
                                             │
                                      Token contracts
                                             │
                              release / default / liquidation
```

### Authority hierarchy

When records conflict, the system resolves authority in this order:

1. governing law and executed legal agreements;
2. official title or lien registry;
3. trustee/custodian possession and withdrawal register;
4. signed provider attestations and insured/appraised values;
5. internal asset passport state;
6. on-chain token state;
7. self-reported metadata.

The token is a programmable key to a contractual withdrawal claim. It is not a
substitute for title, custody, insurance or the custodian's legally enforceable
obligation to honor the claim.

## 4. Core components

| Component | Responsibility | Persistence and controls |
|---|---|---|
| Asset Passport | Canonical asset identity, jurisdiction, ownership, custody and lifecycle state | PostgreSQL, immutable event log, encrypted evidence references |
| Attestation Registry | Signed claims from appraisers, trustees, custodians, insurers, title/lien and provenance providers | Versioned schemas, issuer roles, expiry, revocation and signature verification |
| Provider Registry | Verifier identity, licenses, authority, jurisdictions, SLAs and reputation | KYB-approved providers only; scoped signing keys |
| Integration Hub | SPV, trustee, vault, title, lien, provenance, stolen-property, insurance and appraisal adapters | Idempotency, webhook signatures, retries, reconciliation and dead-letter queue |
| Eligibility Engine | No-funding gate and jurisdiction/asset policy evaluation | Versioned policy, explainable reason codes and signed decision receipts |
| Valuation Engine | Market value, forced-sale value, haircuts, depreciation, concentration and LTV | Source consensus, stale-value rejection, manual override with dual approval |
| Entitlement Registry | Binding between asset, legal agreement, custodian withdrawal claim and token | Token never activates until legal mapping is countersigned |
| Token Contracts | Mint, escrow/stake, controlled transfer, freeze, default transfer, burn/redeem | EVM testnet first, role separation, pausing, replay protection and audit |
| Loan Ledger | Origination, funding, accrual, payment allocation, fees, default and recoveries | PostgreSQL double-entry ledger; idempotent external settlement references |
| Workflow Orchestrator | Human approvals, exceptions, physical delivery and liquidation tasks | Durable jobs, segregation of duties, escalation timers and evidence requirements |
| Compliance Engine | KYC/KYB, AML, sanctions, PEP, jurisdiction and transaction monitoring | Fail closed, case management, retention and auditable provider responses |
| Audit/Operations | Reconciliation, alerts, access review, incident and recovery controls | Append-only audit log, signed receipts, backups, restore drills and SIEM export |

## 5. Asset passport and chain-of-custody model

### Asset identity

Each asset receives a stable `assetId` independent of loan, owner and token.
Required fields vary by policy but include:

- asset class, description, manufacturer/artist, serial number or VIN;
- governing jurisdiction and physical location;
- high-resolution fingerprint, documents and evidence hashes;
- legal owner, previous owner and transfer instrument;
- custodian, vault location, intake receipt and condition report;
- title, lien, provenance and stolen-property check results;
- appraisal, forced-sale value, currency, date and appraiser;
- insurer, policy, coverage, exclusions and expiry;
- SPV, trustee, governing agreement and bankruptcy-remoteness opinion reference;
- chain, contract, token ID and entitlement agreement;
- active loan, pledge, release, default and liquidation references.

Raw personal information and sensitive vault locations do not go on-chain.

### Lifecycle state machine

```text
DRAFT
  -> IDENTITY_VERIFIED
  -> AUTHENTICATED
  -> TITLE_CLEARED
  -> SPV_OWNED
  -> CUSTODY_ACCEPTED
  -> INSURED
  -> APPRAISED
  -> ENTITLEMENT_BOUND
  -> TOKENIZED
  -> ELIGIBLE
  -> PLEDGED
  -> FUNDED
       -> REPAID -> RELEASE_APPROVED -> REDEEMED
       -> DEFAULTED -> RIGHT_TRANSFERRED -> DELIVERY_OR_LIQUIDATION -> CLOSED
```

Every transition requires a versioned policy, required attestations, actor,
timestamp and evidence. Transitions are append-only. Corrections use a new
superseding event; history is never rewritten.

### Hard invariants

- `FUNDED` is impossible unless custody, ownership, insurance, valuation,
  entitlement and compliance attestations are valid and unexpired.
- one asset cannot back more active principal than policy permits;
- one entitlement can map to only one active token and one custodian record;
- token transfer cannot change the legal asset owner; it changes the authorized
  withdrawal claimant under the governing agreement;
- physical release requires token control, custodian confirmation, loan state
  and dual approval to agree;
- valuation or insurance expiry freezes new funding and may trigger a margin or
  review workflow;
- no provider may attest and approve its own exception.

## 6. Attestation model

All external facts use a common envelope:

```json
{
  "attestationId": "att_...",
  "schema": "asset.custody.accepted.v1",
  "subject": { "type": "asset", "id": "asset_..." },
  "issuer": { "providerId": "provider_...", "keyId": "key_..." },
  "jurisdiction": "DE",
  "claims": {},
  "evidence": [{ "hash": "sha256:...", "uri": "vault://..." }],
  "issuedAt": "...",
  "expiresAt": "...",
  "supersedes": null,
  "signature": "..."
}
```

Minimum schemas:

- `asset.identity.authenticated.v1`
- `asset.title.cleared.v1`
- `asset.provenance.verified.v1`
- `asset.stolen-check.cleared.v1`
- `asset.ownership.transferred.v1`
- `asset.custody.accepted.v1`
- `asset.condition.recorded.v1`
- `asset.insurance.active.v1`
- `asset.valuation.completed.v1`
- `asset.entitlement.bound.v1`
- `asset.delivery.completed.v1`
- `asset.liquidation.completed.v1`

## 7. Valuation and credit policy

The engine must calculate lendable value from collateral, not borrower payment
volume.

```text
eligible value = min(current market value, provider consensus value)
forced-sale value = eligible value × liquidity haircut × condition factor
net liquidation value = forced-sale value - taxes - storage - delivery - sale costs
maximum principal = net liquidation value × jurisdiction/asset advance rate
```

Policy inputs include appraisal dispersion, appraisal age, asset volatility,
market depth, time-to-sale, condition, insurance exclusions, title confidence,
custodian risk, jurisdiction enforceability, borrower exposure and portfolio
concentration.

Initial policy must be conservative and configurable by lane. A single global
LTV is prohibited.

## 8. Loan and servicing ledger

Use double-entry accounting from the first funded pilot. Required accounts
include cash, principal receivable, accrued interest/fees, borrower payable,
custody expense, insurance expense, recoveries, realized loss and lender
participation liabilities.

Every command (`fund`, `repay`, `allocate`, `default`, `recover`, `refund`) uses
an idempotency key and posts a balanced journal transaction. The ledger stores
external bank, stablecoin or x402 settlement references but never treats a chain
event alone as proof that fiat settled.

Reconciliation runs daily and before asset release. Any imbalance freezes the
affected loan and asset.

## 9. Token and entitlement contracts

Contracts are implemented only after counsel approves the legal-to-token
mapping and custodian acknowledgment.

### Asset right token

- one token per active entitlement;
- mint only through an allowlisted entitlement registrar;
- metadata contains hashes and public references, never sensitive evidence;
- controlled transfer, freeze and burn/redeem functions;
- custodian acknowledgment recorded before activation;
- transfer hooks emit events consumed by the off-chain entitlement registry;
- emergency pause cannot silently reassign ownership.

### Lending escrow/staking contract

- escrow token while a loan is active;
- release to borrower/right-holder after verified repayment;
- transfer to lender or liquidation vehicle only after an authorized default
  instruction satisfying the legal workflow;
- prohibit double staking and replayed instructions;
- separate roles for registrar, servicer, default approver and pauser;
- multi-signature and time-delayed administrative changes.

Required verification: unit, invariant, fuzz and fork tests; static analysis;
independent audit; testnet operational rehearsal; documented upgrade and key
compromise procedures.

## 10. Integration boundaries

Every provider integration implements:

```text
submit(request, idempotencyKey)
getStatus(externalRef)
verifyWebhook(signature, payload)
normalizeResult(payload) -> attestation claims
reconcile(since)
```

Adapters are isolated by provider and jurisdiction. A provider outage never
defaults to approval. Manual evidence ingestion requires two authorized
reviewers and preserves the original signed document.

Provider onboarding requires KYB, license/authority review, signing-key
registration, test fixtures, SLA, data-processing terms, incident contact and
revocation procedure.

## 11. Compliance and jurisdiction controls

Compliance is a precondition, not a later middleware layer.

Required controls include:

- borrower, beneficial-owner, SPV, lender and provider KYC/KYB;
- sanctions, PEP and adverse-media checks with ongoing rescreening;
- source-of-funds and source-of-asset review;
- art-market AML and suspicious-activity case management;
- stolen-asset, title, lien and export/cultural-property restrictions;
- consumer/commercial classification and lending-license routing;
- privacy minimization, retention, access/export/deletion policy;
- jurisdiction policy that can disable an asset class or workflow immediately.

No software control substitutes for local legal opinions covering ownership,
true sale/security recharacterization, trustee duties, bankruptcy separation,
token enforceability, lending, custody, consumer protection, tax and default
remedies.

## 12. Execution roadmap

| Phase | Deliverable | Acceptance gate | Primary owner |
|---|---|---|---|
| 0. Legal and operating design | Lane-specific legal maps, parties, agreements, regulator/licensing matrix and control owners | German and Florida counsel approve the proposed ownership, custody, entitlement and default flows for a non-capital sandbox | Legal/product |
| 1. Asset trust foundation | PostgreSQL asset passport, provider registry, attestation envelopes, evidence references and lifecycle engine | Invalid or expired evidence prevents eligibility; transition and authorization tests pass | Backend/security |
| 2. Verification integrations | Mocked then live adapters for identity, title/lien, provenance/stolen checks, custody, trustee, appraisal and insurance | Signed webhook, replay, outage, mismatch and reconciliation tests pass for each provider | Integrations/operations |
| 3. Valuation and eligibility | Lane-specific net-liquidation-value, haircut, LTV and concentration policies | Historical/pilot fixtures reproduce committee-approved decisions and reason codes | Risk/data |
| 4. Ledger and servicing | Double-entry origination, funding, repayment, default and recovery ledger | Every scenario balances; replay and settlement reconciliation tests pass | Fintech backend/finance |
| 5. Entitlement and tokenization | Legal entitlement registry, testnet asset-right token and escrow contract | Legal document, custodian record, passport and chain state reconcile end to end | Legal/blockchain |
| 6. Default and delivery | Controlled default approval, right transfer, custodian delivery and liquidation workflow | Tabletop and physical dry run complete with evidence, notices and exception handling | Operations/legal |
| 7. Production controls | KYC/AML cases, RBAC, dual control, key management, monitoring, backups and audit exports | Restore drill, access review, incident exercise and reconciliation SLOs pass | Compliance/SRE/security |
| 8. External assurance and pilot | Smart-contract, application, operational and legal audits; capped capital pilot | No open critical/high findings; investment/risk committee signs launch gate | Independent auditors/board |

## 13. Verification plan

| Check | Method | Pass criterion |
|---|---|---|
| State-machine safety | Model and property tests | No path reaches `FUNDED` with a missing, rejected, revoked or expired hard-gate attestation |
| Chain of custody | End-to-end reconciliation | Physical intake ID, custodian register, asset passport and evidence hash agree |
| No double pledge | Database constraint plus contract invariant tests | One active entitlement/pledge per permitted collateral unit |
| Ledger integrity | Scenario and property tests | Debits equal credits for every command and retry |
| Token/legal binding | Counsel opinion plus custodian countersignature test | Custodian demonstrably honors a transferred test entitlement |
| Default operation | Tabletop and physical dry run | Authorized lender/liquidator receives control and delivery instructions with complete audit evidence |
| Compliance | Provider sandbox and case review | Sanctions/mismatch/outage cases fail closed and enter review queues |
| Resilience | Backup restore and provider outage drills | Recovery objectives and reconciliation complete without silent state loss |
| Security | Threat model, penetration test and contract audit | No unresolved critical/high findings |
| Pilot economics | Cohort reporting | Net recovery, time-to-liquidate, appraisal error and custody costs remain inside committee-approved limits |

## 14. Principal risks

| Risk | Control | Fallback |
|---|---|---|
| SPV transfer recharacterized as secured financing | Lane-specific legal opinion, documents and operational substance | Use conventional perfected security interest and compliant enforcement workflow |
| NFT holder cannot compel physical release | Custodian acknowledgment and entitlement registry are prerequisites to activation | Freeze token workflow and use signed assignment/manual delivery |
| Counterfeit, stolen or encumbered asset | Independent authentication, provenance, registry/lien checks and dual review | Reject or quarantine asset |
| Appraisal inflation or illiquidity | Multiple sources, forced-sale haircuts, concentration caps and stale-value freeze | Reduce advance rate or require cash margin |
| Custodian/trustee failure | Segregation, insurance, reconciliation, audit rights and replacement plan | Transfer to backup custodian under pre-agreed procedure |
| Token/key or contract compromise | Multisig, role separation, pause, monitoring and audited recovery path | Freeze on-chain transfers; legal registry remains authoritative |
| Regulatory classification changes | Versioned jurisdiction policy and counsel review | Disable lane and service existing positions manually |
| Privacy or vault-location disclosure | Off-chain encrypted evidence and minimal public metadata | Revoke access, rotate references and follow incident plan |

## 15. Immediate Phase 1 queue

1. Approve or revise the initial lane assumption: German art and Florida titled
   vehicles, B2B/pilot only.
2. Produce two legal-operating sequence diagrams naming the owner, possessor,
   withdrawal claimant and secured party at every step.
3. Implement PostgreSQL schemas for assets, passport events, providers,
   attestations, evidence, policies and entitlement bindings.
4. Implement the asset lifecycle engine and hard invariants without external
   integrations.
5. Add typed attestation schemas, issuer-role authorization, signature checks,
   expiry, revocation and supersession.
6. Expose admin/pilot APIs for asset creation, evidence submission, attestation
   verification, eligibility and history.
7. Add model, authorization, idempotency, concurrency and failure-path tests.
8. Build mocked custodian, title/provenance, appraisal and insurance adapters so
   the full pre-funding workflow can run without real assets or capital.

## 16. Plan control

- Goal lock: build custody-first credit infrastructure without representing the
  current security or credit MVP as a functioning lender.
- Scope changes require an explicit new asset class, jurisdiction and
  consumer/commercial decision.
- No smart contract is productionized before the legal entitlement mapping is
  approved.
- No real capital or physical release occurs before Phase 8 launch approval.
- New evidence may reorder the roadmap only when it changes legal authority,
  safety, regulatory obligations or a phase acceptance gate.
