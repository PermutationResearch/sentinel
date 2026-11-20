# Model and Dependency Register (ISO 42001)

Maintain a current inventory of AI models, detectors, and critical third-party dependencies used in trust decisions.

## Register

| Component | Type | Purpose | Owner | Version/Ref | Failure mode | Fallback strategy | Last review |
|---|---|---|---|---|---|---|---|
| DeBERTa-based detector | Internal/packaged model | Prompt injection detection | Security Eng | fill-me | Missed detection or latency spike | Policy downgrade + alternate detector + observe fallback | YYYY-MM-DD |
| Llama Prompt Guard | External model dependency | Secondary prompt risk signal | Security Eng | fill-me | API/model unavailable, drift | Timeout + degrade path + policy controls | YYYY-MM-DD |
| Reputation scorer | Internal service | Combined/direct/network score decisions | Platform | fill-me | Misclassification or stale state | Observe mode + threshold fallback | YYYY-MM-DD |
| Stripe billing | Third-party SaaS | Billing and payment workflows | Finance Eng | fill-me | Checkout/webhook failure | Retry queue + alerting + manual reconciliation | YYYY-MM-DD |
| Redis cache | Infra dependency | Decision and telemetry performance path | SRE | fill-me | Cache outage/eviction pressure | Safe fallback + degraded mode alerting | YYYY-MM-DD |

## Review rules

- Review monthly and at each major release.
- Any new component must be added before production activation.
- Document model/provider changes in change-control records.

## Supplier risk checkpoints

- Security and compliance posture reviewed.
- Data handling and retention terms reviewed.
- SLA and outage communication channels confirmed.
- Exit/fallback path documented and tested.

