# Custody-first credit workspace

The workspace joins collateral, credit, servicing, compliance, governance and
Sentinel's agent-security layer into one operating view.

## Surfaces

- `GET /console/credit` renders the operational control room in development or
  for an authenticated dashboard session.
- `GET /custody/workspace` returns the admin-only workspace snapshot for other
  lender, trustee or reporting frontends.
- `GET /custody/policies` lists active and retired jurisdiction/asset-class
  policy versions; `POST /custody/policies` activates a dual-approved version.
- `GET /custody/workspace/reports/:kind` downloads `portfolio`, `assets`,
  `loans`, `audit`, `lender`, `counsel` or `auditor` CSV output.

The workspace contains the portfolio exposure ledger, collateral register,
funding rail, operating queue, provider authority, compliance cases, committee
decisions, servicing ledger, default/delivery sequence and immutable audit
events.

## Agent-security funding control

An autonomous-agent borrower must provide a stable `borrowerAgentId`. Proposal
creation reads Sentinel security reputation, recent injection/output/reputation
blocks and resolved false-positive reviews. A hard security block cannot enter
credit committee.

Every proposal requires approvals from five different people acting as credit,
risk, compliance, security and operations officers. The proposal creator cannot
approve their own request. Funding re-runs the agent-security assessment and
fails if the current posture is blocked, even when an older committee proposal
was approved.

Security reputation does not replace collateral or legal evidence. It is one
independent gate alongside title, custody, appraisal, compliance, entitlement
escrow and committee authorization.

The workspace also exposes a shadow learning ledger. It compares policy-safe
model recommendations with actual committee choices and terminal loan
economics. See [Shadow credit optimization](./credit-shadow-optimization.md).

## Funding rail

The visual and API control order is:

1. legal title and SPV evidence;
2. physical custody and condition;
3. signed valuation;
4. KYC/AML and asset compliance;
5. legally bound withdrawal entitlement in escrow;
6. agent-security posture, when the borrower is an agent;
7. segregated credit-committee authorization.

Any blocked segment prevents funding. Token state alone can never clear legal,
custody, compliance or security evidence.

## Underwriting policy control

Each asset-class and jurisdiction lane sets its advance rate, liquidation
liquidity factor, maximum duration and maximum principal. Activating a policy
requires two distinct approver references and retires the previous custom lane
version. The active policy drives net-liquidation valuation and LTV.

Proposal creation rejects terms outside the current policy before committee.
Funding checks the policy again, so an older approved proposal cannot fund
after a stricter policy takes effect. Committee approval cannot expand a policy
limit.
