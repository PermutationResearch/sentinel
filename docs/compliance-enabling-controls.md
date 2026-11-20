# Compliance-Enabling Controls Map

Sentinel provides controls that support compliance programs. It does not, by itself, guarantee compliance.

## Positioning Rule

- Use: "compliance-enabling controls"
- Avoid: "compliant by default" or "guaranteed compliance"

## Control Mapping (Supportive)

## SOC 2 (Security / Availability / Confidentiality)

- **Access control support:** scoped short-lived proxy tokens reduce long-lived credential exposure.
- **Monitoring support:** structured decision events and tenant-level metrics support audit trails.
- **Change/risk control support:** rollout ladder (observe/challenge/enforce) with rollback paths.

## ISO 27001 (Selected Annex A Themes)

- **A.5/A.8 governance and asset handling:** per-tenant policy boundaries and configuration controls.
- **A.8.16 monitoring activities:** continuous event logging, threat-tag counters, latency SLO telemetry.
- **A.8.23 web filtering / protective controls:** pre-upstream risk enforcement before target API execution.

## GDPR-Supporting Posture (Controller/Processor dependent)

- **Data minimization support:** optional prompt field scoping and pseudonymization paths.
- **Purpose limitation support:** policy-defined scanning and decision logging boundaries.
- **Security of processing support:** token scoping, request-level controls, event traceability.

## Evidence Artifacts to Maintain

- Policy version history (tenant and global defaults)
- Decision-event samples with reason codes
- SLO reports (p95/p99 latency, false positives)
- Incident and rollback runbooks
- Data flow diagram showing where PII can be sanitized/pseudonymized

## External Messaging Checklist

- Attach measured ranges to efficacy claims.
- Label hypotheses explicitly.
- State deployment mode clearly (off-chain by default, optional chain-backed mode).
- Avoid legal guarantees; reference customer-specific compliance programs.
