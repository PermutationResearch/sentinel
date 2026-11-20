# Data protection impact assessment baseline

Status: engineering baseline awaiting jurisdiction-specific privacy counsel, controller approval, and independent review. It is not a completed statutory DPIA.

## Processing

The product provides security and reputation signals, privacy-preserving verification claims, asset custody evidence, credit decision support, and simulated lending operations. Data subjects may include borrowers, beneficial owners, lenders, providers, custodians, appraisers, insurers, agents' operators, and people associated with security events.

The system processes account identifiers, pseudonymous reputation and threat observations, verification outcomes, encrypted supporting evidence, custody/title/valuation attestations, credit proposals and decisions, servicing outcomes, access receipts, and rights/dispute records. It should not expose raw evidence to federation participants, public chains, general AI context, or ordinary lender users.

## Necessity and proportionality

- Use a signed categorical claim when an evidence document is not strictly necessary.
- Scope every claim to an audience and purpose; rotate the subject reference.
- Keep security reputation separate from creditworthiness. A security block may prevent an unsafe transaction but must not silently become a consumer credit score.
- Use deterministic policy and human committee authority for live decisions. Shadow learning may compare only committee-approved candidates and has no funding authority.
- Show subjects claims, disclosures, explanations, disputes, and correction/restriction/deletion paths through a verified account.
- Retain only according to a named schedule or exact legal hold; rehearse deletion and backup expiry.

## Decisions counsel and the controller must complete

| Decision | Required evidence before approval |
|---|---|
| Controller/processor roles | Contract and data-flow-specific allocation for platform, lender, SPV, trustee, provider, model vendor, cloud, and key service. |
| Lawful basis by purpose and subject | Written analysis; consent cannot be bundled into mandatory credit or compliance processing. |
| Credit and automated-decision duties | Jurisdiction-specific notice, factor/reason, human review, adverse action, fairness, and contestability process. |
| Special-category, biometric, criminal, sanctions, and stolen-property data | Necessity, authority, access restrictions, retention, and provider conditions. |
| International transfers and government access | Data residency map, transfer mechanism, supplementary measures, and compelled-disclosure procedure. |
| Retention | Approved schedule for each dataset and jurisdiction, including legal holds, backups, analytics, logs, model features, and provider copies. |
| Children/vulnerable persons | Product prohibition or additional safeguards and age/authority verification. |
| On-chain processing | Exact event schema, public observability analysis, wallet linkage, correction/erasure limitations, and notice. |

## Risk treatment and subject rights

The primary high risks are cross-context correlation, sensitive evidence disclosure, unlawful or opaque credit decisions, incomplete erasure, insider/provider misuse, public-chain permanence, and compelled government access. The engineering controls are documented in the threat model. Residual risk must be recorded with owner, jurisdiction, mitigation deadline, review date, and acceptance authority.

Access, correction, restriction, deletion, consent withdrawal, automated-decision explanation, and credit dispute requests use an independently approved account-to-subject binding. Requests and status changes are immutable; response evidence is encrypted. Deletion is not automatic when law, fraud prevention, active contracts, or legal claims require retention, but any limitation must be specific and explained where permitted.

## Sign-off gate

Approval requires the controller/DPO or equivalent, product owner, security, credit/compliance owner, jurisdiction counsel, and an independent privacy assessor. The accepted artifact must be hashed, signed by an active provider, have zero unresolved critical/high findings, and be independently accepted in the launch-evidence registry. Approval does not enable real-capital funding.
