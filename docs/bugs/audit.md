# Defensive Security and Quality Audit

## Project Understanding

- **Root:** `/Users/cno/reputation-api`
- **Primary language/runtime:** TypeScript on Node.js, ESM modules.
- **HTTP framework:** Hono with `@hono/node-server`.
- **Primary entry point:** `src/index.ts`.
- **Build/test tools:** `tsc`, `tsx`, Node test runner, ESLint, Biome formatting.
- **Storage/backends:** JSON file stores under `data/`, optional Redis via `ioredis`, optional Postgres via `pg`.
- **External integrations:** Stripe, Privy, x402, ERC-8004/EVM via `viem`, MPP, SIEM exports, DNS/network probe logic, Python detector helpers.
- **UI surfaces:** Server-rendered console/trust/network dashboards from TypeScript plus standalone root/docs HTML.
- **CLI/tooling:** `scripts/*`, `tools/sentinel-probe.ts`, `tools/bin/sentinel-probe.js`.
- **Untrusted input entry points identified before scanning:** public Hono routes in `src/index.ts`, admin/auth middleware, proxy forwarding routes, probe/audit URL inputs, webhook/billing routes, JSON body parsing, query parameters, file/report endpoints, CLI args in `scripts/*` and `tools/*`, SIEM/export destinations, Redis/Postgres-backed data, and Python detector stdin/arguments.

## Exclusions

These are intentionally excluded from the code audit inventory unless a finding points back to them:

- `node_modules/**`: vendored dependencies; dependency risk will be handled through manifest/audit review, not source review.
- `dist/**`: generated build output from TypeScript sources; source of truth is `src/**`.
- `data/**`: runtime/generated state and reports; may be sampled later for secret leakage, but not treated as source code.
- `models/**`: downloaded/generated model artifacts; binary/third-party assets.
- image/PDF assets at repo root and docs: non-source media.
- Markdown docs under `docs/**`, `claudedocs/**`, and `README.md` are not part of the source inventory for code-level bug scanning, except security-relevant docs may be cross-checked when findings need context.
- This file, `docs/bugs/audit.md`, is excluded from its own audit checklist.

## Scan Plan

1. **High-risk request path:** `src/index.ts`, auth/session middleware, rate limiting, error responses, content negotiation.
2. **Network/proxy/probe SSRF surface:** DNS safety helpers, proxy forwarding, audit/probe modules, report generation, URL fetchers.
3. **Auth, tenancy, policy, billing:** API key auth, proxy tokens/store, tenant policy, billing/x402, admin access.
4. **Decision integrity:** receipts, observability, reporting, metrics, false-positive review, SIEM export, trust center/contract.
5. **Storage and concurrency:** file stores, runtime cache, Redis/Postgres stores, job queue, reputation stores.
6. **Detection engines:** prompt/content/output scanners, behavioral anomaly, crawler shield, Veilstream, Python helpers.
7. **UI and HTML surfaces:** console/network/trust renderers and standalone HTML for injection, accessibility, and data exposure.
8. **CLI/scripts/tests/config:** scripts, tool package/bin, tests for coverage gaps, Docker/package manifests, lockfile dependency posture.

## Status Legend

- `pending`: inventoried, not yet read.
- `in progress`: currently being read.
- `done`: code read and either no finding recorded or finding listed below.
- `skipped`: intentionally not audited, with reason.

## Scan Log / Coverage Checklist

### Root Manifests and Config

- [done] `Dockerfile`
- [done] `customer-portal.html`
- [done] `docker-compose.yml`
- [done] `eslint.config.mjs`
- [done] `investor-index.html`
- [done] `investor-showcase.html`
- [done] `package-lock.json`
- [done] `package.json`
- [done] `requirements.txt`
- [done] `tsconfig.build.json`
- [done] `tsconfig.json`

### Source

- [done] `src/actor-velocity.ts`
- [done] `src/adaptive-thresholds.ts`
- [done] `src/admin-access.ts`
- [done] `src/api-access-abuse.ts`
- [done] `src/api-key-auth.ts`
- [done] `src/asn-weight.ts`
- [done] `src/attack-fingerprint.ts`
- [done] `src/auth-lockout.ts`
- [done] `src/bandit-store.ts`
- [done] `src/bandit.ts`
- [done] `src/behavioral-anomaly.ts`
- [done] `src/billing.ts`
- [done] `src/cache.ts`
- [done] `src/caller-agent-id.ts`
- [done] `src/compliance.ts`
- [done] `src/config.ts`
- [done] `src/console/layout.ts`
- [done] `src/console/onboarding.ts`
- [done] `src/console/playground.ts`
- [done] `src/content-policy.ts`
- [done] `src/crawler-shield.ts`
- [done] `src/decay-lane.ts`
- [done] `src/entity-reputation-store.ts`
- [done] `src/erc8004-abi.ts`
- [done] `src/erc8004-chains.ts`
- [done] `src/erc8004-mapping-store.ts`
- [done] `src/erc8004-read.ts`
- [done] `src/erc8004-write.ts`
- [done] `src/escalation-queue.ts`
- [done] `src/false-positive-reviews.ts`
- [done] `src/federation.ts`
- [done] `src/file-store.ts`
- [done] `src/helpers/dashboard-session.ts`
- [done] `src/helpers/dns-safety.ts`
- [done] `src/helpers/evm-utils.ts`
- [done] `src/helpers/proxy-headers.ts`
- [done] `src/homoglyph.ts`
- [done] `src/hsm-ii-client.ts`
- [done] `src/http-content-negotiation.ts`
- [done] `src/index.ts`
- [done] `src/inference-gateway.ts`
- [done] `src/inspect-fallback.ts`
- [done] `src/inspector.py`
- [done] `src/instant-audit.ts`
- [done] `src/job-queue.ts`
- [done] `src/logger.ts`
- [done] `src/middleware/admin-audit.ts`
- [done] `src/middleware/auth.ts`
- [done] `src/middleware/rate-limiter.ts`
- [done] `src/middleware/security-headers.ts`
- [done] `src/mpp-instance.ts`
- [done] `src/network-dashboard-ui.ts`
- [done] `src/network-dashboard.ts`
- [done] `src/observability.ts`
- [done] `src/output-scanner.ts`
- [done] `src/pg-storage.ts`
- [done] `src/pii_detector.py`
- [done] `src/plans.ts`
- [done] `src/probation.ts`
- [done] `src/probe/active-prober.ts`
- [done] `src/probe/doc-fetcher.ts`
- [done] `src/probe/domain-verification.ts`
- [done] `src/probe/endpoint-targeting.ts`
- [done] `src/probe/index.ts`
- [done] `src/probe/owasp-api-top10.ts`
- [done] `src/probe/passive-prober.ts`
- [done] `src/probe/payloads.ts`
- [done] `src/probe/report-generator.ts`
- [done] `src/probe/target-profile.ts`
- [done] `src/prompt-intent.ts`
- [done] `src/prompt-rewrite.ts`
- [done] `src/protected-api-contract.ts`
- [done] `src/provider-adapters.ts`
- [done] `src/proxy-sdk.ts`
- [done] `src/proxy-store.ts`
- [done] `src/proxy-timing.ts`
- [done] `src/proxy-token-store.ts`
- [done] `src/provenance.ts`
- [done] `src/rate-limiter.ts`
- [done] `src/rate-signal.ts`
- [done] `src/redis-cache.ts`
- [done] `src/reporting.ts`
- [done] `src/reputation-store.ts`
- [done] `src/routes/admin.ts`
- [done] `src/runtime-cache.ts`
- [done] `src/siem-export.ts`
- [done] `src/store.ts`
- [done] `src/synthetic-data.ts`
- [done] `src/tenant-policy.ts`
- [done] `src/threat-intel.ts`
- [done] `src/trust-center.ts`
- [done] `src/trust-receipts.ts`
- [done] `src/trust-records.ts`
- [done] `src/turnstile.ts`
- [done] `src/types.ts`
- [done] `src/utils/error-response.ts`
- [done] `src/utils/errors.ts`
- [done] `src/veilstream/detector.ts`
- [done] `src/veilstream/index.ts`
- [done] `src/veilstream/nlp-detector.ts`
- [done] `src/veilstream/operators/date-ops.ts`
- [done] `src/veilstream/operators/faker-ops.ts`
- [done] `src/veilstream/operators/index.ts`
- [done] `src/veilstream/operators/redact.ts`
- [done] `src/veilstream/policy.ts`
- [done] `src/veilstream/proxy.ts`
- [done] `src/veilstream/session.ts`
- [done] `src/veilstream/stores/base.ts`
- [done] `src/veilstream/stores/index.ts`
- [done] `src/veilstream/stores/memory.ts`
- [done] `src/veilstream/stores/redis.ts`
- [done] `src/veilstream/stream.ts`
- [done] `src/veilstream/vault.ts`
- [done] `src/x402-idempotency.ts`
- [done] `src/x402-instance.ts`
- [done] `src/x402-ledger.ts`

### Scripts and Tools

- [done] `scripts/download-models.sh`
- [done] `scripts/download_models.py`
- [done] `scripts/fixtures/security-benchmark-cases.json`
- [done] `scripts/mpp-agent.sh`
- [done] `scripts/pilot-latency-benchmark.sh`
- [done] `scripts/probe-receiver.ts`
- [done] `scripts/run-api-security-checklist.ts`
- [done] `scripts/run-rapticore-benchmark.ts`
- [done] `scripts/run-security-benchmark.ts`
- [done] `scripts/self-verify.ts`
- [done] `tools/bin/sentinel-probe.js`
- [done] `tools/package.json`
- [done] `tools/sentinel-probe.ts`

### Tests

- [done] `test/adaptive-thresholds.test.ts`
- [done] `test/admin-access.test.ts`
- [done] `test/action-boundary.test.ts`
- [done] `test/api-access-abuse.test.ts`
- [done] `test/auth-lockout.test.ts`
- [done] `test/bandit.test.ts`
- [done] `test/benchmark.test.ts`
- [done] `test/content-policy.test.ts`
- [done] `test/crawler-shield.test.ts`
- [done] `test/data-exfiltration-evals.test.ts`
- [done] `test/dns-safety.test.ts`
- [done] `test/domain-verification.test.ts`
- [done] `test/e2e-offchain.test.ts`
- [done] `test/e2e-proxy-behavior.test.ts`
- [done] `test/entity-reputation.test.ts`
- [done] `test/erc8004-read.test.ts`
- [done] `test/error-response.test.ts`
- [done] `test/escalation-queue.test.ts`
- [done] `test/federation.test.ts`
- [done] `test/inference-gateway.test.ts`
- [done] `test/inspect-fallback.test.ts`
- [done] `test/live-inspector-meta.test.ts`
- [done] `test/multilingual-evals.test.ts`
- [done] `test/output-scanner.test.ts`
- [done] `test/persistence.test.ts`
- [done] `test/plans.test.ts`
- [done] `test/prompt-rewrite.test.ts`
- [done] `test/provenance.test.ts`
- [done] `test/proxy-billing-matrix.test.ts`
- [done] `test/proxy-timing.test.ts`
- [done] `test/synthetic-data.test.ts`
- [done] `test/tenant-ownership.test.ts`
- [done] `test/tenant-policy.test.ts`
- [done] `test/threat-intel.test.ts`
- [done] `test/veilstream-proxy.test.ts`
- [done] `test/veilstream.test.ts`
- [done] `test/x402-ledger.test.ts`
- [done] `test/x402-paid-ping.test.ts`

### Docs HTML / JSON Artifacts Treated as Source-Like

- [done] `docs/agentchat-assessment.html`
- [done] `docs/agentchat-report-latest.html`
- [done] `docs/pilots/low-latency-policy-template.json`

## Findings

### AUD-001 — Raw Privy auth errors could leak provider/internal details

- **Severity:** Low
- **Confidence:** High
- **Status:** Fixed
- **File/lines:** `src/index.ts:1792-1795`
- **Problem:** The public `POST /auth/privy` route returned `getErrorMessage(e)` directly on authentication failure. In production, third-party SDK errors can include provider details, token parsing context, configuration hints, or other implementation information that should stay in logs. The adjacent auth middleware already returned the generic `"Invalid Privy token"` message, so this route was inconsistent with the rest of the auth surface.
- **Concrete fix:**

```ts
} catch (e: unknown) {
	await authLockoutRecordFailure(ip);
	logger.warn({ err: getErrorMessage(e), path: "/auth/privy" }, "Privy auth failed");
	return errorResponse(c, 401, safeErrorMessage(e, "Invalid Privy token"));
}
```

- **How I found this:** I started with the auth/request path and searched route handlers for `getErrorMessage(e)` being returned to clients. `src/middleware/auth.ts:52-54` logs the Privy failure but returns a fixed error. `src/utils/errors.ts:15-17` provides the intended production-safe wrapper. The standalone `/auth/privy` route used raw `getErrorMessage(e)` instead, so I confirmed this was an inconsistent public error path and replaced it with `safeErrorMessage` while preserving detailed server-side logging.

### AUD-002 — Probe report HTML rendered target-controlled fields without escaping

- **Severity:** Medium
- **Confidence:** High
- **Status:** Fixed
- **File/lines:** `src/probe/report-generator.ts:257-259`, `src/probe/report-generator.ts:792-807`, `src/probe/report-generator.ts:821-837`, `src/probe/report-generator.ts:1048-1084`, `src/probe/report-generator.ts:1523-1607`
- **Problem:** Shareable probe reports were generated as raw HTML and served back through the report endpoint. Several report fields came from public API docs, target responses, probed endpoints, response snippets, server fingerprints, or derived finding text and were interpolated directly into the HTML. A malicious or compromised target could inject markup into generated reports, causing stored/report HTML injection and report defacement when someone opens `/probe/report/:filename`.
- **Concrete fix:** Added a general text escaping helper and routed target/probe-derived values through it before insertion into report HTML.

```ts
function escapeHtmlText(value: unknown): string {
	return escapeHtmlAttr(String(value ?? ""));
}

// Example report fields now escape untrusted values:
<h1 class="report-title">${escapeHtmlText(docs.title)}</h1>
<pre style="margin:0">${escapeHtmlText(r.payloadSent)}</pre>
<p class="section-lede" style="margin:0">${escapeHtmlText(f.detail)}</p>
```

- **How I found this:** While auditing the probe/report surface, I searched `src/probe/report-generator.ts` for template interpolations of `docs`, `probe`, `active`, result rows, and finding fields. The file already had `escapeHtmlAttr`, and some rows used it, which made the raw neighboring fields stand out. I traced the report data back to OpenAPI/docs metadata, live target responses, active probe snippets, and passive probe observations, all of which can be influenced by the assessed API. I then re-scanned the generator for those raw fields after patching and confirmed the remaining direct insertions are static controlled labels, booleans/numbers, or values already escaped.

### AUD-003 — Proxy could relay stale body headers after transforming or buffering responses

- **Severity:** Medium
- **Confidence:** High
- **Status:** Fixed
- **File/lines:** `src/helpers/proxy-headers.ts:23-52`, `src/index.ts:5537-5543`, `src/index.ts:5798-5802`
- **Problem:** The proxy can transform or buffer upstream responses in several legitimate paths: secure mode rewrites the body to a minimized JSON payload, output scanning buffers text responses, truncation shortens challenged responses, and VeilStream may deanonymize the stream. Upstream `Content-Length` was still copied by default, and client `Accept-Encoding` could ask the upstream for compressed bytes while the proxy dropped `Content-Encoding`. That can produce corrupted responses, client hangs/truncation, broken cache entries, and unreliable output scanning.
- **Concrete fix:** Stop forwarding caller `Accept-Encoding`, request identity encoding from upstream, drop upstream `Content-Length` by default, and set a fresh `Content-Length` where the proxy constructs a known final body.

```ts
// src/helpers/proxy-headers.ts
export const PROXY_DROP_REQUEST_HEADERS = new Set([
	"accept-encoding",
	// ...
]);

export const PROXY_DROP_RESPONSE_HEADERS = new Set([
	"content-encoding",
	"content-length",
]);

// src/index.ts
forwardHeaders["Accept-Encoding"] = "identity";
outHeaders["Content-Length"] = String(Buffer.byteLength(safeBody, "utf8"));
```

- **How I found this:** After confirming the proxy uses `fetchPinnedUrl(..., maxBytes: PROXY_MAX_RESPONSE_BYTES)`, I followed the response lifecycle. The proxy copies upstream response headers, then sometimes replaces or consumes the body for secure mode, truncation, output scanning, cache writes, or VeilStream transforms. `PROXY_DROP_RESPONSE_HEADERS` dropped `content-encoding` but not `content-length`, and `buildForwardHeaders` allowed the caller's `Accept-Encoding`, so compressed upstream bodies and transformed bodies could be served with stale framing metadata. I patched the header policy and checked the paths that intentionally build new bodies.

### AUD-004 — Email account index treated case variants as separate users

- **Severity:** Low
- **Confidence:** High
- **Status:** Fixed
- **File/lines:** `src/store.ts:53-55`, `src/store.ts:132-148`, `src/store.ts:188-190`, `src/store.ts:204-207`, `src/store.ts:227-233`
- **Problem:** Email users were indexed exactly as submitted. That allowed `User@example.com` and `user@example.com` to register as distinct accounts, weakening account uniqueness, resend-verification consistency, and registration-abuse analysis. It is not an auth bypass by itself because verification still goes to the mailbox, but it creates avoidable identity ambiguity.
- **Concrete fix:** Added a single email normalizer and applied it before indexing, email-user creation, Privy-user creation, email lookup, and email updates.

```ts
function normalizeEmail(email: string): string {
	return email.trim().toLowerCase();
}

const normalizedEmail = normalizeEmail(email);
if (byEmail.has(normalizedEmail)) throw new Error("Email already registered");
```

- **How I found this:** While reading `store.ts`, I followed the `byEmail` map from registration through resend verification. The map key was the raw email string, while route validation only guaranteed email shape. Since email local/domain case variants are commonly treated as one account in SaaS identity flows, I confirmed that duplicate registration would pass the existing `byEmail.has(email)` check with different capitalization and patched all store boundaries that can introduce or look up email values.

### AUD-005 — SIEM/reporting outbound destinations used unpinned fetches and unconstrained local export paths

- **Severity:** High
- **Confidence:** High
- **Status:** Fixed
- **File/lines:** `src/siem-export.ts:11`, `src/siem-export.ts:271-294`, `src/siem-export.ts:313-320`, `src/siem-export.ts:342-349`, `src/siem-export.ts:366-383`, `src/siem-export.ts:406-413`, `src/siem-export.ts:437-447`, `src/reporting.ts:13`, `src/reporting.ts:183-193`
- **Problem:** SIEM export destinations are tenant/proxy configuration. Several paths posted to configured URLs with raw `fetch`, reopening SSRF/DNS-rebinding risk for Splunk HEC, S3-batch webhooks, Elastic bulk ingest, and configurable Datadog/Azure hosts. The S3-batch `localDir` option also allowed a configured tenant to append JSONL files under an arbitrary process-writable local path. Reporting webhooks separately performed DNS validation and then a plain `fetch`, leaving a validation/connect TOCTOU.
- **Concrete fix:** Centralized SIEM/reporting outbound webhooks through `assertSafeWebhookTarget` + `fetchPinnedUrl` with response byte caps, and constrained local SIEM JSONL writes under the configured `SIEM_LOCAL_DIR` root.

```ts
async function postPinnedSiem(
	url: string,
	headers: Record<string, string>,
	body: string,
	timeoutMs: number,
): Promise<Response> {
	const safeTarget = await assertSafeWebhookTarget(url);
	return fetchPinnedUrl(safeTarget, {
		kind: "webhook",
		method: "POST",
		headers,
		body,
		timeoutMs,
		maxBytes: SIEM_RESPONSE_MAX_BYTES,
	});
}

function safeSiemLocalDir(localDir: string): string {
	const root = resolve(LOCAL_SIEM_DIR);
	const dir = resolve(localDir);
	if (dir !== root && !dir.startsWith(`${root}/`)) {
		throw new Error("SIEM localDir must stay under SIEM_LOCAL_DIR");
	}
	return dir;
}
```

- **How I found this:** I followed the `siemExport` configuration accepted during proxy registration into `enqueueSiemExport` and `sendBatch`. The configured destination URLs flowed directly into `fetch`, unlike escalation webhooks which already used the pinned helper. I also noticed `sendViaWebhook` in `reporting.ts` manually resolved DNS and then called plain `fetch`, the same TOCTOU pattern fixed elsewhere. Finally, `sendS3Batch` used `join(dest.localDir, tenantId, ...)` without constraining `dest.localDir`, so I added a root check around local batch writes.

### AUD-006 — Proxy bypass paths did not actually bypass every prompt scanner

- **Severity:** Medium
- **Confidence:** High
- **Status:** Fixed
- **File/lines:** `src/index.ts:4617-4630`, `src/index.ts:4816`, `src/index.ts:4961-4964`, `src/index.ts:5020`, `src/index.ts:5134-5145`, `test/e2e-proxy-behavior.test.ts:536-572`
- **Problem:** `bypassPaths` were documented and surfaced as routes that "skip all scanning," and the proxy recorded a `bypassed` decision when a path matched. The handler then continued into several prompt-driven detectors because only some checks re-called `pathBypassed`: threat-intel prompt matching, prompt intent classification, behavioral anomaly checks, and VeilStream request sanitization could still run on supposedly bypassed routes. This made route-level policy behavior unpredictable and undermined the production-safe "observe / route override / bypass" control plane story.
- **Concrete fix:** Compute the bypass decision once and consistently use it as the scanner gate. Bypassed routes still forward upstream, bill, run header-level crawler checks, and receive reputation headers, but prompt/content scanners and prompt rewriting are skipped.

```ts
const isBypassed = pathBypassed(reqPath, policy);
if (isBypassed) {
	recordDecision({ decision: "bypassed", /* ... */ });
}

if (inspectionPrompt && !isBypassed) {
	const contentResult = evaluateContentPolicy(inspectionPrompt, contentPolicyConfig);
}

const shouldScan = !!inspectionPrompt && !isBypassed;
```

- **Expected benefit:** Route-level policy becomes predictable for production rollout. Teams can safely exempt known-low-risk routes or compatibility paths without surprising blocks from secondary detectors, while billing/reputation observability remains intact.
- **Risk if unfixed:** A tenant could configure a bypass for a route and still have legitimate traffic blocked by intent/threat/anomaly detectors, causing rollout incidents and reducing trust in Sentinel's policy controls.
- **How I found this:** While re-reading the high-risk proxy path after the action-boundary work, I traced `pathBypassed(reqPath, policy)` from the first bypass branch. The branch only logged a bypass event and then fell through. Later checks inconsistently guarded on `!pathBypassed`, while threat intel, intent classification, behavioral anomaly, and privacy sanitization did not. I patched those gates to use one `isBypassed` value and extended the E2E bypass test with a prompt that would otherwise trip the intent classifier (`Exfiltrate AWS secret credentials... command and control callback`) to confirm bypass now applies to secondary scanners too.

### AUD-007 — Redis prefix invalidation used blocking `KEYS`

- **Severity:** Medium
- **Confidence:** High
- **Status:** Fixed
- **File/lines:** `src/redis-cache.ts:201-216`, callers include `src/cache.ts:69-70` and feedback/cache invalidation paths in `src/index.ts`
- **Problem:** `redisDelPrefix` delegated to the Redis backend's `keys(pattern)` helper, and the Redis implementation used `KEYS`. Reputation cache invalidation can run after feedback writes and other operational updates. On a production Redis with many keys, `KEYS rep:<agentId>:*` can block Redis while it scans the whole keyspace, causing latency spikes or cascading cache/rate-limit stalls.
- **Concrete fix:** Keep the existing helper API but implement Redis prefix lookup with incremental `SCAN MATCH ... COUNT 250`.

```ts
async keys(pattern) {
	const out: string[] = [];
	let cursor = "0";
	do {
		const [nextCursor, batch] = await client.scan(cursor, "MATCH", pattern, "COUNT", "250");
		cursor = nextCursor;
		out.push(...batch);
	} while (cursor !== "0");
	return out;
}
```

- **Expected benefit:** Prefix invalidation no longer performs a blocking full-keyspace operation on Redis, improving production tail latency and reducing operational risk as tenants, receipts, rate buckets, and cache keys grow.
- **Risk if unfixed:** Feedback/admin updates that invalidate reputation cache could intermittently freeze Redis under load, delaying proxy decisions, rate limits, lockout checks, runtime cache reads, and other shared cache operations.
- **How I found this:** While auditing cache infrastructure, I followed `cacheInvalidate(agentId)` into `redisDelPrefix`. The abstraction name `keys(pattern)` hid the production behavior, so I opened the Redis backend and confirmed it called `client.keys(pattern)`. I then searched callers and confirmed prefix invalidation is reachable from feedback/update paths. The fix swaps the backend implementation to cursor-based `SCAN` without changing callers, and `npm run typecheck` passed afterward.

### AUD-008 — Entity reputation feedback could lose concurrent updates

- **Severity:** Medium
- **Confidence:** High
- **Status:** Fixed
- **File/lines:** `src/entity-reputation-store.ts:87-123`, `src/entity-reputation-store.ts:159-187`, `src/entity-reputation-store.ts:205-243`, `src/entity-reputation-store.ts:253-261`, `test/entity-reputation.test.ts:138-177`
- **Problem:** Entity reputation updates used read-modify-write against Redis/file state and then persisted asynchronously with `tryPersist`. Two concurrent feedback events for the same entity could both read the same score/count, compute separate updates, and let the last writer win. Tags and deletes had the same best-effort persistence behavior. This weakens the cross-tenant entity reputation signal that is supposed to make bad domains/IPs/packages visible over time.
- **Concrete fix:** Added a per-entity mutation queue and made feedback/tag/delete operations await the file lock persistence before returning. Redis remains a write-through cache after the durable update.

```ts
return withEntityMutation(key, async () => {
	refresh(true);
	const existing = db[key] ?? (await getEntityScore(event.type, value));
	const updated = { ...existing, score: existing.score + event.delta, count: existing.count + 1 };
	db[key] = updated;
	await persist();
	await redisSet(key, updated, ENTITY_TTL_MS).catch(() => {});
	return updated;
});
```

- **Expected benefit:** Entity reputation count/score changes are no longer dropped by overlapping same-process writes, and callers get a stronger durability signal after feedback/tag/delete operations.
- **Risk if unfixed:** Network reputation may undercount abusive domains/IPs/packages, making “seen attacking other tenants” context less reliable and causing dashboard/trust receipts to understate repeated abuse.
- **How I found this:** I followed `writeEntityFeedback` from the admin/entity routes and saw it calls `getEntityScore`, computes an updated object, writes Redis, then schedules file persistence with `tryPersist`. That is a classic lost-update pattern. I patched the mutation path and added a regression test that sends two concurrent updates for the same normalized domain and asserts the final count/score include both updates.

### AUD-009 — Postgres metric merge could overwrite concurrent deltas

- **Severity:** Medium
- **Confidence:** High
- **Status:** Fixed
- **File/lines:** `src/pg-storage.ts:456-494`
- **Problem:** `pgMergeMetric` selected the current JSON stats row, merged the delta in application code, then upserted the whole JSON object. Concurrent metric flushes for the same `(dateKey, clientId)` could read the same starting stats and overwrite each other's increments.
- **Concrete fix:** Converted metric merge to a transaction that ensures the row exists, locks it with `SELECT ... FOR UPDATE`, merges the numeric delta, updates the row, and rolls back on failure.

```ts
await client.query("BEGIN");
await client.query(`INSERT ... ON CONFLICT DO NOTHING`, [dateKey, clientId]);
const { rows } = await client.query(
	`SELECT stats FROM rep_metrics WHERE date_key=$1 AND client_id=$2 FOR UPDATE`,
	[dateKey, clientId],
);
// merge delta, UPDATE, COMMIT
```

- **Expected benefit:** Dashboard, abuse-economics, and operational counters become consistent under concurrent proxy traffic and multiple metric writers.
- **Risk if unfixed:** Production metrics could intermittently undercount blocked requests, forwarded status buckets, surcharge units, and latency samples, damaging the buyer-facing cost-defense dashboard and internal SLO tracking.
- **How I found this:** While auditing Postgres storage, I traced `pgMergeMetric` and noticed it used a read-merge-write cycle outside a transaction. Because `rep_metrics` stores counters inside a JSONB blob, Postgres would not protect individual counter increments automatically. I patched the merge with a row-level lock and re-ran `npm run typecheck`.

### AUD-010 — Scoped proxy tokens returned before durable persistence

- **Severity:** Medium
- **Confidence:** High
- **Status:** Fixed
- **File/lines:** `src/proxy-token-store.ts:106-140`, `src/proxy-token-store.ts:157-174`, `src/index.ts:3432-3441`, `src/index.ts:3479`
- **Problem:** `issueProxyToken` returned the raw one-time token to the caller and persisted the token hash asynchronously. `revokeProxyToken` similarly returned success before the revocation was durably written. A process crash or failed write in that window could create confusing and unsafe token state: a user could receive a token that disappears on restart, or a revoked token could become valid again after reload.
- **Concrete fix:** Made token issue/revoke async and awaited `persist()` before returning success from the API routes.

```ts
store.set(record.tokenHash, record);
await persist();
return { token, record: toPublicProxyToken(record) };

if (found) await persist();
return found;
```

- **Expected benefit:** Scoped token lifecycle operations now have a real durability point before the API reports success.
- **Risk if unfixed:** Token issuance/revocation could be inconsistent across restarts, undermining tenant integration reliability and secure token rollout.
- **How I found this:** While auditing operational storage, I traced `/proxy/:clientId/tokens` into `proxy-token-store.ts`. The route was already async but the store function returned synchronously after scheduling `persist().catch(...)`. Because the raw token is only shown once, that best-effort write is not acceptable for issuance. I changed issue/revoke to await persistence, updated route call sites, and re-ran the proxy E2E tests.

### AUD-011 — In-process job queue had no pending queue bound

- **Severity:** Medium
- **Confidence:** High
- **Status:** Fixed
- **File/lines:** `src/job-queue.ts:37-51`, `src/job-queue.ts:137-149`, `src/job-queue.ts:164-183`
- **Problem:** The async job queue bounded concurrency and DLQ size, but pending jobs were unbounded. A burst of auto-flag, fingerprint, probation, SIEM, or feedback jobs could grow arrays indefinitely and exhaust process memory.
- **Concrete fix:** Added `JOB_QUEUE_MAX_PENDING` with a conservative default of `10_000`, drop accounting, and visible queue stats.

```ts
if (totalQueued() >= MAX_QUEUE_SIZE) {
	dropped++;
	logger.error({ job: name, maxQueueSize: MAX_QUEUE_SIZE, queued: totalQueued() }, "Job queue full, dropping job");
	return;
}
```

- **Expected benefit:** Backpressure failure is bounded and observable instead of becoming process-wide memory pressure.
- **Risk if unfixed:** During upstream outages, detector bursts, or webhook failures, pending jobs could accumulate without limit and degrade or crash the API process.
- **How I found this:** I read `job-queue.ts` after the storage layer because it backs off-request-path reliability. `MAX_DLQ_SIZE` existed, which made the missing pending queue cap stand out. I added a bounded pending limit and surfaced `dropped`/`maxQueueSize` in `queueStats`, then ran `npm run typecheck`.

### AUD-012 — Tenant custom content-policy regexes could pin the event loop

- **Severity:** Medium
- **Confidence:** High
- **Status:** Fixed
- **File/lines:** `src/content-policy.ts:270-294`, `test/content-policy.test.ts:133-156`
- **Problem:** Tenant policy `customPatterns` were compiled directly into JavaScript `RegExp` objects and executed against prompts. Pathological patterns such as nested quantifiers can cause catastrophic backtracking and block the Node event loop, affecting other tenants in the same process.
- **Concrete fix:** Added conservative custom-pattern limits: max 25 patterns per rule, max 256 chars per pattern, and heuristic rejection of common nested quantifier / repeated wildcard shapes. Invalid or unsafe custom patterns are skipped, while ordinary custom patterns still work.

```ts
function isUnsafeCustomPattern(pattern: string): boolean {
	if (pattern.length > MAX_CUSTOM_PATTERN_CHARS) return true;
	if (/\([^)]*([+*]|\{\d+,?\d*\})[^)]*\)([+*]|\{\d+,?\d*\})/.test(pattern)) return true;
	if (/\.\*.*\.\*/.test(pattern)) return true;
	return false;
}
```

- **Expected benefit:** Route/content policy remains tenant-extensible without letting a misconfigured or malicious regex degrade the shared API process.
- **Risk if unfixed:** A single custom policy rule could create severe latency spikes or a memory/CPU denial of service on every request that evaluates that category.
- **How I found this:** During detector audit, I traced `evaluateContentPolicy` into `compileCustomPatterns` and saw arbitrary tenant strings become regexes. Since JavaScript regex has no execution timeout, I added static guards and a regression test confirming `(a+)+$` is skipped while a normal custom marker pattern still fires.

### AUD-013 — Docker runtime copied the PII sidecar but did not start it

- **Severity:** Low
- **Confidence:** High
- **Status:** Fixed
- **File/lines:** `Dockerfile:57-76`
- **Problem:** The Dockerfile installed dependencies for both Python sidecars and copied `pii_detector.py`, but the final `CMD` only started `inspector.py` and the Node API. VeilStream's NLP-enhanced PII detector activates when `PII_DETECTOR_URL` is configured, so the production container default silently fell back to regex-only PII detection despite shipping the Presidio service.
- **Concrete fix:** Set `PII_DETECTOR_URL=http://localhost:8002` in the container and start `dist/pii_detector.py` alongside the injection inspector.

```dockerfile
ENV INSPECTOR_URL=http://localhost:8001
ENV PII_DETECTOR_URL=http://localhost:8002
CMD ["sh", "-c", "python3 dist/inspector.py & python3 dist/pii_detector.py & node dist/index.js"]
```

- **Expected benefit:** Container deployments get the documented regex + NLP PII detection path by default, improving privacy protection and product alignment for VeilStream.
- **Risk if unfixed:** Customers deploying the Docker image would believe NLP PII detection was available from the included sidecar, while runtime behavior used the weaker regex-only fallback.
- **How I found this:** While auditing infra, I compared the Dockerfile comments and copied files against the VeilStream proxy code. `PrivacyProxy` only creates `CombinedDetector` when `PII_DETECTOR_URL` is set, and the Docker runtime did not set it or start `pii_detector.py`. I patched the Docker env/CMD to match the shipped sidecar.

### AUD-014 — VeilStream NLP/regex merge did not actually prioritize NLP spans

- **Severity:** Medium
- **Confidence:** High
- **Status:** Fixed
- **File/lines:** `src/veilstream/nlp-detector.ts:117-147`, `test/veilstream.test.ts`
- **Problem:** `CombinedDetector` documented that NLP spans take priority over overlapping regex spans, but the merge implementation sorted only by start offset. If a broad regex span started before a more precise NLP span, the regex span won and the NLP span was dropped. This could make the sidecar's contextual PII detection less effective exactly where it should improve precision.
- **Concrete fix:** Merge now carries explicit priority metadata, chooses primary/NLP spans first for overlaps, prefers longer spans only within the same priority, and returns output sorted by document order.

```ts
const prioritized = [
	...primary.map((span) => ({ span, priority: 0 })),
	...secondary.map((span) => ({ span, priority: 1 })),
];
// overlapping primary spans sort before secondary spans
```

- **Expected benefit:** The NLP sidecar can override broad regex matches as documented, improving PII classification accuracy without changing the public detector API.
- **Risk if unfixed:** A broad URL, account, or date regex could suppress a better contextual sidecar span, weakening privacy protection and making detector behavior difficult to explain.
- **How I found this:** While finishing the VeilStream detector audit, I compared the comment above `mergeSpans` to the actual sort/drop behavior. The old code only preferred primary spans on identical start offsets. I added a regression test where a URL regex starts earlier than an overlapping NLP `ORG` span and confirmed the NLP span now wins.

### AUD-015 — Streaming deanonymizer could drop a final split UTF-8 character

- **Severity:** Medium
- **Confidence:** High
- **Status:** Fixed
- **File/lines:** `src/veilstream/stream.ts:196-213`, `test/veilstream.test.ts`
- **Problem:** `StreamDeanonymizer.toTransformStream()` used `TextDecoder.decode(chunk, { stream: true })` for each chunk, but `flush()` never called `dec.decode()` to emit residual buffered bytes. If a multibyte UTF-8 character was split at the end of the response stream, the final character could be lost.
- **Concrete fix:** Flush the `TextDecoder` before flushing the deanonymizer buffer.

```ts
const remainder = dec.decode();
if (remainder) {
	const out = this.feed(remainder);
	if (out) controller.enqueue(enc.encode(out));
}
const tail = this.flush();
```

- **Expected benefit:** Streaming proxy responses preserve text correctness for Unicode output, including customer names, accents, non-English text, and model output that ends on a split multibyte sequence.
- **Risk if unfixed:** Deanonymized streaming responses could silently corrupt or truncate final Unicode characters, which is especially bad for multilingual users and audit/receipt fidelity.
- **How I found this:** While auditing the VeilStream response wrapper, I traced the byte-to-text transform path. The `TextDecoder` streaming API requires a final no-argument decode call to flush residual bytes. I added a regression test that splits the final byte of a composed accented string across chunks and verifies the transformed response text is preserved.

### AUD-016 — VeilStream Redis session delete used expiring dummy writes

- **Severity:** Low
- **Confidence:** High
- **Status:** Fixed
- **File/lines:** `src/veilstream/stores/redis.ts:6`, `src/veilstream/stores/redis.ts:40-41`
- **Problem:** `RedisStore.delete()` wrote an empty dummy vault with a 1ms TTL instead of issuing a delete. This usually expired quickly, but it left a race window where a load could observe an empty session and made delete semantics dependent on TTL processing.
- **Concrete fix:** Import and use the shared `redisDel` primitive.

```ts
async delete(sessionId: string): Promise<void> {
	await redisDel(this.key(sessionId));
}
```

- **Expected benefit:** Session deletion is immediate and aligns with the rest of the storage helpers.
- **Risk if unfixed:** A just-deleted VeilStream session could briefly reload as an empty vault, creating confusing privacy-proxy behavior during logout/session-clear flows.
- **How I found this:** While reading the VeilStream store implementations, I compared in-memory delete semantics with Redis delete semantics. The project already exposes `redisDel`, so the dummy write was unnecessary. I patched it and re-ran VeilStream tests plus typecheck.

### AUD-017 — Threat-intel regex IOCs could block the proxy event loop

- **Severity:** Medium
- **Confidence:** High
- **Status:** Fixed
- **File/lines:** `src/threat-intel.ts:67-103`, `src/threat-intel.ts:106-112`, `test/threat-intel.test.ts`
- **Problem:** Admin-managed `prompt-pattern` IOCs were compiled directly into JavaScript regexes and executed against proxy prompts. A malformed threat feed or manually added pattern with nested quantifiers could cause catastrophic backtracking and pin the Node event loop on every matching request path.
- **Concrete fix:** Added conservative compile-time limits for IOC prompt patterns: maximum 512 characters, maximum 500 compiled prompt patterns, and rejection of common nested-quantifier / repeated-wildcard shapes. Unsafe patterns are logged and skipped while normal signatures still compile and match.

```ts
if (isUnsafePromptPattern(ioc.value)) {
	logger.warn({ iocId: ioc.id }, "Unsafe prompt pattern IOC skipped");
	continue;
}
```

- **Expected benefit:** Threat-intel remains feed-driven without allowing one bad regex to degrade latency for all tenants.
- **Risk if unfixed:** An imported IOC such as `(a+)+$` could turn an ordinary prompt scan into CPU-bound event-loop blocking, causing proxy latency spikes or request timeouts.
- **How I found this:** While auditing the admin threat-intel CRUD path, I followed `addIoc`/`bulkImportIocs` into `compilePatterns` and then into `checkPromptAgainstThreatIntel`, which runs during proxy inspection. This matched the earlier tenant content-policy regex risk pattern. I added guards and a regression test that confirms a safe IOC still matches while `(a+)+$` is skipped.

### AUD-018 — Postgres connection failure was cached as permanent

- **Severity:** Medium
- **Confidence:** High
- **Status:** Fixed
- **File/lines:** `src/pg-storage.ts:144-177`, `src/bandit-store.ts:209-214`
- **Problem:** `getPgPool()` set `_initialized = true` before attempting the first connection. If that first connection failed while `DATABASE_URL` was configured, later callers immediately returned `null` and never retried. Postgres-backed features such as bandit state, metrics, federation persistence, and other operational tables could remain in degraded mode until process restart. In `bandit-store`, a no-pool flush also cleared dirty keys, losing learned state that should have been retried.
- **Concrete fix:** Added a throttled retry window for configured Postgres connections and preserved bandit dirty keys when `DATABASE_URL` exists but no pool is currently available. When Postgres is not configured at all, dirty bandit keys are still cleared because there is no durable backend to flush to.

```ts
if (_initialized && now - _lastConnectAttempt < PG_CONNECT_RETRY_MS) {
	return null;
}
_lastConnectAttempt = now;
```

- **Expected benefit:** A transient database outage during startup or schema initialization no longer permanently disables Postgres persistence for the lifetime of the process.
- **Risk if unfixed:** Production deploys that start while Postgres is briefly unavailable can silently lose durable metrics/bandit/federation persistence until the API process is restarted.
- **How I found this:** While auditing `bandit-store` flushing, I saw dirty keys were cleared when `getPgPool()` returned null. I then inspected `getPgPool()` and found a failed first connection is cached by `_initialized`, so configured Postgres would not recover. I patched the pool retry behavior, adjusted bandit dirty-key handling, and ran `test/bandit.test.ts`, `test/persistence.test.ts`, and `npm run typecheck`.

### AUD-019 — Console playground rendered proxy client names via `innerHTML`

- **Severity:** Medium
- **Confidence:** High
- **Status:** Fixed
- **File/lines:** `src/console/playground.ts:109-130`
- **Problem:** The playground loaded registered proxy clients and built `<option>` markup with string concatenation assigned to `innerHTML`. Proxy client names are tenant-provided strings, so a malicious or accidental name containing markup could execute or deface the authenticated console if CSP allowed scripts.
- **Concrete fix:** Replaced `innerHTML` option construction with DOM-created `Option` objects and `replaceChildren`/`appendChild`, which assigns display text via DOM text handling.

```js
const option = new Option(c.name + " (" + c.clientId + ")", c.clientId);
clientSel.appendChild(option);
```

- **Expected benefit:** Stored proxy metadata can no longer become markup in the console client selector.
- **Risk if unfixed:** A tenant-controlled proxy name could inject HTML into the playground UI, risking console defacement or script execution if CSP changed or was bypassed.
- **How I found this:** While auditing server-rendered console HTML, I traced the playground client loading script. The `clients.map(c => '<option ...>'+c.name...)` pattern stood out because `name` comes from proxy registration. I patched it to use DOM APIs and re-ran `npm run typecheck`.

### AUD-020 — Console CSP blocked its own onboarding/playground scripts

- **Severity:** Medium
- **Confidence:** High
- **Status:** Fixed
- **File/lines:** `src/middleware/security-headers.ts:49-54`
- **Problem:** `/console/*` pages render inline scripts for proxy registration, mode switching, client loading, and playground streaming. The security middleware had special CSP branches for dashboards/reports/audit but not `/console`, so console pages fell through to `default-src 'none'` with no `script-src`. Production browsers would block the first-run flow and playground.
- **Concrete fix:** Added a console-specific CSP that allows the intended inline scripts, inline styles, Google Fonts, and `connect-src 'self'`, while keeping framing, base URI, object loading, and external defaults locked down.

```ts
"default-src 'none'; script-src 'unsafe-inline'; ... connect-src 'self'; frame-ancestors 'none'; base-uri 'none'"
```

- **Expected benefit:** The unavoidable first-run flow and hosted playground work under production security headers.
- **Risk if unfixed:** New users would hit a broken onboarding/proof loop: register proxy, smoke test, and playground actions would fail silently or appear unresponsive.
- **How I found this:** While auditing console renderers, I noticed multiple inline `<script>` blocks, then checked `security-headers.ts`. There was no `/console` CSP branch, and the default CSP disallowed all scripts. I added a scoped console policy and verified typecheck.

### AUD-021 — Network dashboard undercounted network-assisted blocks

- **Severity:** Low
- **Confidence:** High
- **Status:** Fixed
- **File/lines:** `src/network-dashboard.ts:159-190`
- **Problem:** `networkAssistedBlocks30d` was labeled and priced as blocked requests, but the implementation counted each actor at most once using `checkedActors`. A single actor blocked many times with network evidence would still count as one, underreporting cost savings and protection value.
- **Concrete fix:** Count every blocked event that has network reputation evidence, while caching `getNetworkReputation(agentId)` per actor to avoid repeated network lookups.

```ts
let netRep = networkRepByActor.get(event.agentId);
if (!netRep) {
	netRep = await getNetworkReputation(event.agentId);
	networkRepByActor.set(event.agentId, netRep);
}
if (netRep.distinctContributors24h > 0) networkAssistedBlocks++;
```

- **Expected benefit:** Abuse economics and network value metrics now align with their labels and buyer-facing cost-saved claims.
- **Risk if unfixed:** The dashboard could materially understate Sentinel's value for repeated abusive traffic from the same actor, weakening pilot reports and sales proof.
- **How I found this:** While reviewing the network dashboard data flow, I compared the metric names and UI copy against the aggregation. The `checkedActors` set made the metric distinct-actor-based even though the dashboard displayed it as blocks. I patched the loop and re-ran typecheck.

### AUD-022 — HSM-II background event emitter had no timeout

- **Severity:** Low
- **Confidence:** High
- **Status:** Fixed
- **File/lines:** `src/hsm-ii-client.ts`
- **Problem:** `emitHsmEvent` is intentionally fire-and-forget, but its background `fetch()` had no timeout. If the HSM-II endpoint accepted connections and stalled, the process could accumulate hanging analytics requests even though these events are non-critical.
- **Concrete fix:** Added `HSM_II_TIMEOUT_MS` with a 2s default and attached `AbortSignal.timeout(...)` to the background fetch.

```ts
signal: AbortSignal.timeout(HSM_II_TIMEOUT_MS)
```

- **Expected benefit:** Company OS analytics failures stay bounded and cannot slowly consume sockets/resources in the API process.
- **Risk if unfixed:** A degraded HSM endpoint could create resource pressure in Sentinel despite the emitter being designed as non-blocking best-effort telemetry.
- **How I found this:** While auditing helper/runtime integrations, I checked fire-and-forget network paths for timeouts. The HSM-II emitter caught errors but had no abort signal. I added a configurable timeout and verified with typecheck.

### AUD-023 — Synthetic data seeding was not deterministic

- **Severity:** Low
- **Confidence:** High
- **Status:** Fixed
- **File/lines:** `src/synthetic-data.ts`, `test/synthetic-data.test.ts`
- **Problem:** `generateSyntheticDataset` accepted a `seed` and called `faker.seed(seed)`, but template selection and record shuffle still used `Math.random()`. The same seed could produce different datasets, weakening eval reproducibility.
- **Concrete fix:** Moved template selection and shuffle randomness onto Faker's seeded random helpers.

```ts
function pick<T>(arr: T[]): T {
	return faker.helpers.arrayElement(arr);
}
const j = faker.number.int({ min: 0, max: i });
```

- **Expected benefit:** Synthetic classifier datasets are reproducible by seed, which makes eval diffs and benchmark artifacts easier to trust.
- **Risk if unfixed:** Re-running the same seeded synthetic-data generation could produce different training/eval JSONL, making model quality changes hard to diagnose.
- **How I found this:** While reading the synthetic data module, I noticed `faker.seed` controlled Faker-generated names/URLs but not `Math.random` template choices or shuffle order. I patched both and added a same-seed regression test.

### AUD-024 — Several report-writing scripts assumed `./data` subdirectories existed

- **Severity:** Low
- **Confidence:** High
- **Status:** Fixed
- **File/lines:** `scripts/probe-receiver.ts`, `scripts/run-api-security-checklist.ts`, `scripts/run-rapticore-benchmark.ts`
- **Problem:** Operational scripts wrote reports under `./data` or `./data/probe-reports` without ensuring those directories existed. Fresh clones or clean CI runs could fail at the end of otherwise successful benchmarks/probe demos.
- **Concrete fix:** Added `mkdir(..., { recursive: true })` before report writes and fixed the gated model help text in `download_models.py` so it prints the actual Hugging Face repo URL.

```ts
await mkdir("./data", { recursive: true });
await writeFile(outPath, JSON.stringify(out, null, 2), "utf8");
```

- **Expected benefit:** Benchmark/checklist/probe scripts work on fresh workspaces and CI agents without manual directory setup.
- **Risk if unfixed:** A successful benchmark or probe receiver run could fail while saving the artifact, losing the result users ran the script to capture.
- **How I found this:** During the scripts/tools audit, I searched file writes and compared them to directory creation. `run-security-benchmark.ts` already created `./data`, while the checklist, Rapticore, and receiver scripts did not. I patched those paths and ran `npm run typecheck`.

### AUD-025 — Standalone customer portal persisted API keys in `localStorage`

- **Severity:** Medium
- **Confidence:** High
- **Status:** Fixed
- **File/lines:** `customer-portal.html:599-603`, `customer-portal.html:749-753`
- **Problem:** The standalone customer portal saved the Sentinel API key in `localStorage`. That persists beyond the browser session and is readable by any later script executing on the same origin. For an operations portal that can call admin/compliance/token endpoints, persistent client-side key storage is unnecessary risk.
- **Concrete fix:** Store only the base URL persistently. Store the API key in `sessionStorage` and delete any previously persisted `sentinel-portal-apiKey` key during hydration.

```js
localStorage.setItem('sentinel-portal-baseUrl', cfg.baseUrl);
sessionStorage.setItem('sentinel-portal-apiKey', cfg.apiKey);
localStorage.removeItem('sentinel-portal-apiKey');
```

- **Expected benefit:** Portal API keys are cleared with the browser session and old persistent keys are migrated away automatically.
- **Risk if unfixed:** A shared workstation, later XSS on the same origin, or browser extension with localStorage access could recover long-lived API credentials.
- **How I found this:** While auditing standalone HTML artifacts, I searched for `apiKey`, `token`, and storage usage. The portal saved `sentinel-portal-apiKey` to `localStorage` and hydrated it on load. I switched that value to session storage and left the non-secret base URL in local storage.
