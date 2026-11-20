# Privacy operations runbook

## Daily

- Triage rights requests by due date and jurisdiction without exporting raw evidence into tickets or chat.
- Review expired/revoked evidence grants, denied-access spikes, bulk reads, cross-tenant denials, provider revocations, and outbox failures.
- Confirm federation withdrawal jobs and evidence-destruction jobs have reconciled.

## Rights and disputes

1. Confirm the active independently approved subject binding; never bind from a self-supplied raw identifier alone.
2. Classify the request and jurisdiction. Store supporting material only in the encrypted evidence vault.
3. Search by current and permitted prior pairwise epochs inside the authorized organization; do not create a global identity graph.
4. Apply a narrowly scoped processing restriction while disputed data is investigated when required.
5. For explanations, provide policy version, material factors/reason codes, evidence categories, human review path, and correction path—not model secrets or another person's data.
6. For terminal outcomes, attach encrypted response evidence and record the immutable transition. A different operator reviews denial or partial fulfillment.

## Key and evidence operations

- Rewrap one object DEK at a time using an exact-resource grant and signed receipt.
- On subject-approved destruction, verify legal holds, destroy the DEK, delete ciphertext and derived copies, then reconcile. Never claim erasure from a database flag alone.
- Emergency key revocation requires security and privacy leads; preserve metadata needed for investigation without copying plaintext.

## Provider and disclosure operations

- Suspend a provider on key compromise, unauthorized issuance, loss of license/insurance, or material jurisdiction change.
- Revoke affected claims and grants, enumerate impacted subjects via scoped references, and issue disclosure/incident receipts.
- Compelled disclosure goes to counsel. Produce only exact records covered by valid authority, record scope and recipient, and notify subjects where permitted.

## Segregation of duties

The binding issuer cannot approve the binding. The grant requester cannot approve the grant. The evidence submitter cannot provide final launch acceptance. Privacy operators cannot change retention policy alone. Database or key break-glass access requires two people and post-event review.
