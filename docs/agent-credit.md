# Agent credit decision support

Sentinel's agent-credit layer turns verified financial behavior into an
explainable profile and an advisory underwriting decision. It deliberately does
not reuse the API-security reputation score as a credit score.

## Trust boundary

- A tenant may submit events only for its own resolved agent identity.
- Tenant-submitted events are `pending` and never affect a financial score.
- Only an authenticated admin/verifier may mark an event `verified`.
- Verified events require an `evidenceHash` or `validatorRef`.
- A verifier finalizes a submitted claim through
  `POST /credit/events/:eventId/verification`; final states cannot be rewritten.
- Credit profiles and event histories are private to their subject; admin access
  is available for an authorized verifier or underwriting service.
- Every event is idempotent per reporter. Reusing a key with different data
  returns `409`.

## Event model

The v1 model accepts:

- `facility-opened`
- `repayment-on-time`
- `repayment-late`
- `delinquency`
- `default`
- `payment-settled`
- `chargeback`
- `collateral-verified`

Facility lifecycle events require `facilityId`. Financial scoring uses a
two-year window with recency weighting. Positive repayment and settlement
signals are capped so event spam cannot increase a score indefinitely. Defaults,
delinquencies, late payments, and chargebacks reduce it. Collateral does not
increase behavioral creditworthiness; it only changes supported exposure.

## Profile contract

`GET /agents/:agentId/credit/profile` returns:

- `financialScore`: `0..100`, or `null` without verified score-bearing history;
- `confidence`: evidence depth and observed-volume confidence from `0..0.95`;
- `riskTier`: `unrated`, `low`, `moderate`, `elevated`, or `high`;
- score reason codes and auditable event metrics;
- recent-default and recent-delinquency flags;
- verified collateral value.

Pending claims are counted for transparency but excluded from every score and
decision calculation.

## Decision contract

`POST /credit/decisions` accepts requested principal, duration, and optional
collateral value. The response includes:

- `approve`, `review`, or `decline`;
- policy version, financial score, confidence, and reason codes;
- maximum supported principal and duration;
- required verified collateral ratio and a relative pricing multiplier.

The policy declines recent defaults, sends insufficient or low-confidence
history to review, caps v1 principal at $25,000, and limits the product to a
maximum 90-day duration. Submitted collateral is recognized only up to the
amount already present in a verified collateral event.

## Non-goals

This layer does not originate or fund loans, quote an APR, custody or liquidate
collateral, establish liens, perform KYC/AML, assess affordability, service a
loan, or make a legally binding credit offer. Those remain integrations and
regulated operating responsibilities outside Sentinel.

The phased architecture for adding those capabilities is maintained in
[Custody-First Credit Program](./custody-first-credit-program.md).
