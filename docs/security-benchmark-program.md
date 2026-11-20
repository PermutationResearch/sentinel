# Security Benchmark Program

This repo uses the `Sentinel Prompt Injection Resilience Benchmark` (`SPIR`) as a recurring security validation loop, not a one-time proof artifact.

## Goals

- Track attack detection across direct, indirect, multilingual, and obfuscated prompt injection cases.
- Track false positives on endpoint-specific clean traffic.
- Measure degraded-path behavior when the inspector is slow, flaky, or unavailable.
- Measure latency under repeated mixed traffic.
- Keep a dated JSON artifact for every benchmark run.

## Core Commands

- `node --import tsx scripts/run-security-benchmark.ts --mode=stub-suite --cycles=1 --concurrency=4`
- `npm run benchmark:security`
- `npm run benchmark:security:live`
- `npm run benchmark:security:load`

## Suggested Cadence

- On every detector or proxy-policy change:
  - Run `npm run benchmark:security`
- Before a release candidate:
  - Run `npm run benchmark:security`
  - Run `npm run benchmark:security:live`
  - Run `npm run benchmark:security:load`
- Weekly:
  - Review the most recent `data/benchmark-security-*.json` artifacts
  - Add new attack cases from production review, red-team work, and public OWASP-style examples

## Corpus Maintenance Rules

- Add new direct jailbreak strings when a new bypass pattern is found.
- Add remote/indirect cases whenever external content, README text, HTML comments, or tool-thought style payloads are involved.
- Add multilingual and obfuscated variants for every important new bypass.
- Add a matching clean-traffic case when a false positive is discovered.

## Review Checklist

- Detection rate should trend upward, not downward.
- False positives on clean traffic should remain near zero.
- Degraded-path metrics should increase when the inspector is intentionally slowed or disabled.
- P95 and P99 latency should be compared across `stub-fast`, `stub-slow`, `stub-flaky`, `unavailable`, and live runs.
- Any missed attack should be turned into a permanent fixture before closing the incident.
