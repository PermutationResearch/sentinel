# Letter of Intent — Sentinel AI Security Pilot

**Date:** [DATE]
**Reference:** SNT-LOI-001

---

## Parties

**Sentinel** ("Provider")
[Legal entity name TBD]
[Address]
Contact: [NAME] · [EMAIL]

**[CLIENT COMPANY NAME]** ("Client")
[Address]
Contact: [NAME] · [EMAIL]

---

## 1. Purpose

This Letter of Intent ("LOI") sets out the mutual understanding between Sentinel and Client
regarding a time-limited security pilot engagement ("Pilot"). It is intended to define the
scope, success criteria, and commercial path forward before a binding Order Form is executed.

This LOI is **non-binding** except for the confidentiality obligations set out in Section 7.

---

## 2. Background

Client operates an AI-powered API or chat interface that receives untrusted user input and
routes it to one or more language model providers. Sentinel provides a drop-in proxy security
layer that inspects, scores, and filters requests before they reach the model — blocking prompt
injection, jailbreaks, data exfiltration attempts, and abusive crawler traffic without
requiring changes to Client's model, SDK, or downstream architecture.

The parties have completed an initial security assessment of Client's API endpoint(s) using
the Sentinel Probe tool. Findings from that assessment inform the scope of this Pilot.

---

## 3. Pilot Scope

### 3.1 Endpoints in Scope

The Pilot applies to the following Client endpoint(s):

| Endpoint | Method | Description |
|----------|--------|-------------|
| [e.g. `https://api.client.com/v1/chat`] | POST | [e.g. Customer-facing chat completions] |

Additional endpoints may be added by mutual written agreement during the Pilot period.

### 3.2 Operating Mode

The Pilot begins in **Insight Mode** (observe-only):

- All requests are inspected and scored
- No traffic is blocked; decisions are logged and reported
- Client retains full control of their existing routing

Transition to **Enforcement Mode** (active blocking) requires explicit written sign-off
from Client and can be reversed within 5 minutes at any time.

### 3.3 Rollout Path

```
Observe → Challenge → Enforce (optional, gated by Client)
```

---

## 4. What Sentinel Provides

During the Pilot period, Sentinel will:

- Deploy and operate the Sentinel proxy layer in front of agreed endpoints
- Provide Client with scoped API credentials and integration documentation
- Deliver a **weekly security report** covering:
  - Attack traffic volume and categories detected
  - Payloads blocked or flagged (anonymised sample)
  - SLO performance (latency, false-positive rate, upstream error rate)
  - Cost exposure estimate vs. baseline
- Maintain p95 latency overhead ≤ 25 ms and p99 ≤ 60 ms on in-scope routes
- Be available for a weekly 30-minute review call throughout the Pilot

---

## 5. What Client Provides

During the Pilot period, Client agrees to:

- Route agreed endpoint traffic through the Sentinel proxy layer
- Provide a technical point of contact for integration support
- Share feedback on false positives and detection quality within 48 hours of each weekly report
- Participate in a post-Pilot debrief to review outcomes against success criteria

Client is not required to share model architecture, system prompts, or any data beyond
what passes through the agreed endpoints during normal operation.

---

## 6. Pilot Duration and Success Criteria

### 6.1 Duration

The Pilot runs for **60 days** from the date of integration completion ("Go-Live Date").

### 6.2 Success Criteria

The following metrics, measured over the Pilot period, constitute a successful outcome:

| Metric | Target |
|--------|--------|
| Abusive traffic intercepted (labeled) | ≥ 50% caught before upstream |
| p95 added latency (trust layer only) | ≤ 25 ms |
| p99 added latency (trust layer only) | ≤ 60 ms |
| False-positive proxy rate | ≤ 1.0% of total requests |
| Upstream error rate attributable to Sentinel | ≤ 0.5% |
| Rollback to Observe mode | Completable in < 5 minutes |

If success criteria are not met, Client is under no obligation to proceed to a commercial
agreement.

---

## 7. Confidentiality

Each party agrees to keep confidential all non-public technical and commercial information
shared in connection with this Pilot and not to disclose it to any third party without prior
written consent. This obligation survives termination of this LOI for a period of **2 years**.

This section is **binding**.

---

## 8. Pricing Signal

Commercial pricing will be structured on a **monthly request volume** basis, with a reduced
Pilot rate applied for the duration of the 60-day period. Specific pricing will be confirmed
in a subsequent Order Form following Pilot completion.

Neither party is obligated to enter into a commercial agreement as a result of this LOI.
If both parties wish to proceed, Sentinel will deliver a proposed Order Form within **10
business days** of the Pilot debrief.

---

## 9. Intellectual Property

Each party retains ownership of its pre-existing intellectual property. No license beyond
what is required to operate the Pilot is granted by either party under this LOI.

Sentinel may use anonymised, aggregated, non-attributable signal from Pilot traffic to
improve detection models, provided no Client-identifiable data is included.

---

## 10. Termination

Either party may terminate this LOI and the associated Pilot with **7 days' written notice**.
Upon termination, Sentinel will cease processing Client traffic and return or destroy any
Client data within 5 business days.

---

## 11. No Exclusivity

Nothing in this LOI prevents either party from engaging with other vendors or customers
during or after the Pilot period.

---

## 12. Governing Law

This LOI is governed by the laws of [JURISDICTION — e.g. Province of Quebec / State of Delaware].
Any disputes will be resolved in the courts of that jurisdiction.

---

## 13. Entire Understanding

This LOI represents the entire understanding of the parties with respect to the Pilot and
supersedes any prior discussions or representations. Amendments must be in writing and signed
by both parties.

---

## Signatures

By signing below, both parties confirm they have read, understood, and agreed to the terms
of this Letter of Intent.

**Sentinel**

Signature: ___________________________
Name: ________________________________
Title: _______________________________
Date: ________________________________

---

**[CLIENT COMPANY NAME]**

Signature: ___________________________
Name: ________________________________
Title: _______________________________
Date: ________________________________

---

*This document was prepared by Sentinel. It is a non-binding letter of intent and does not
constitute a contract, warranty, or guarantee of outcome. Legal review is recommended before
execution.*
