# Shadow credit optimization

The shadow optimizer learns only inside the custody-credit policy envelope. It
cannot approve, decline, price, settle or fund a loan.

## Control order

1. The asset passport, signed valuation and active jurisdiction policy define
   the maximum principal, duration, LTV and APR range.
2. `POST /custody/governance/proposals/:proposalId/shadow-recommendations`
   captures a hash-chained borrower/asset context snapshot.
3. The promoted shadow model generates policy-safe candidate offers and records
   a reproducible recommendation, confidence, explanations and a probability
   for every candidate.
4. The committee or rules engine records its actual decision separately. Its
   behavior probability is retained for offline evaluation.
5. A funded loan is linked to the actual decision, never to model authority.
6. Repayment, default and recovery servicing produce provisional or terminal
   economic outcomes. Only terminal outcomes update learning state.

## Hard prohibitions

- Shadow recommendations carry `fundingAuthority: none`.
- The funding endpoint rejects `shadowRecommendationId` and
  `banditRecommendationId` fields.
- Candidate generation cannot exceed active principal, duration, LTV or APR
  boundaries.
- Fairness cohorts are one-way audit hashes. They are stored for monitoring but
  never included in decision features.
- Mandatory custody, title, compliance, sanctions, legal and agent-security
  evidence is outside the optimizer.

## Model governance

Models enter the registry as drafts. The creator cannot approve the model. A
third, distinct authority must promote an approved model. Promotion retires the
previous custom model; the built-in baseline remains the fail-safe until a
custom model is promoted. Registry promotion means active **inside shadow mode
only**; it never grants controlled-trial or funding authority.

## Evaluation

The dashboard reports actual mean reward, a self-normalized
inverse-propensity estimate of the shadow policy, recommendation/actual
agreement, effective sample size and support coverage. Promotion evidence is
not considered adequate until at least 200 comparable terminal outcomes and an
effective sample size of 100 exist. These thresholds do not replace independent
model-risk, legal or fairness review. `readyForControlledTrial` in evaluation
output means ready to consider a separately authorized controlled trial, not
permission to change funding behavior.

The fairness monitor suppresses cohorts smaller than five observations and
flags reportable approval-rate ratios below 0.8. This is an operational alert,
not a legal conclusion.
