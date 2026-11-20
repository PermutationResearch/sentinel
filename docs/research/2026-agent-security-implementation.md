# 2026 Agent Security Implementation Notes

## Papers Reviewed

- ClawGuard: Unified Framework for Preemptive Detection and Mitigation of Jailbreak Attacks in LLMs.
- ARGUS: Context-Based Detection and Provenance-Aware Mitigation of Jailbreak Attacks in LLM Agents.
- Agent Audit: An Adaptive and Dynamic Safety Analysis System for LLM Agents.
- AI Agents Under Threat: A Survey of Key Security Challenges and Future Pathways.

## Implemented Now

Sentinel now attaches non-content influence provenance to proxy decisions and signed trust receipts.

The implemented pattern is:

- hash untrusted input references instead of storing prompts, API keys, or raw messages
- bind each decision to route, method, actor reference, input channels, route policy, policy version, enforcement mode, shadow mode, secure-mode requirement, and output-scan mode
- include that provenance in signed receipts so audits can verify why a request was blocked, observed, challenged, or allowed

This follows the research direction of provenance-aware mitigation and adaptive agent auditing while preserving Sentinel's zero-retention posture.

## Implemented Next

Sentinel now includes ClawGuard-style action-boundary enforcement for privileged tool/API calls:

- classify routes that perform side effects, export data, invoke tools, or trigger admin actions
- require strict output scanning on high-risk action classes by default
- block privileged action routes when prompt-influenced traffic is not protected by secure mode
- downgrade to observe/would-block behavior when the tenant is in observe or shadow mode
- include the route class and action boundary verdict in provenance-aware receipts

The current automatic privileged classes are:

- `admin`
- `internal`
- `export`
- `tool`
- `webhook`
- `billing`
- `auth`
