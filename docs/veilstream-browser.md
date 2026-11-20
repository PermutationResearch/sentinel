# VeilStream Browser

`@sentinel/veilstream-browser` is the browser-side privacy layer for Sentinel:
PII is detected and removed locally before any request is sent to Sentinel,
the model provider, logs, queues, or analytics.

## What It Guarantees By Default

- Runs regex PII detection in a Web Worker when available.
- Redacts common PII categories before send: email, URL, phone, credit card,
  SSN, account number, date, IP address, and simple person-name patterns.
- Produces a visible receipt that says `PII removed before send`.
- Does not include raw PII in receipts.
- Does not call remote NLP/model services by default.
- Supports an optional local-only vault for reversible pseudonyms.
- Supports an optional local heuristic detector for broader contextual recall.
- Supports an advanced local ONNX/WASM NLP detector through `detector`.

## User Flow

1. User types into the product UI.
2. The browser SDK sanitizes the text locally.
3. The UI shows the privacy receipt.
4. Only sanitized text is sent to Sentinel.
5. Sentinel still applies route policy, behavior firewall checks, receipts,
   reputation, and abuse economics after the browser privacy boundary.

## Minimal Integration

```ts
import {
	createVeilStreamBrowser,
	renderPrivacyReceipt,
} from "@sentinel/veilstream-browser";

const veil = await createVeilStreamBrowser({ mode: "redact" });

async function sendPrompt(rawPrompt: string) {
	const sanitized = await veil.sanitize(rawPrompt);

	receiptEl.textContent = renderPrivacyReceipt(sanitized.receipt);

	return fetch("/sentinel/proxy", {
		method: "POST",
		headers: { "content-type": "application/json" },
		body: JSON.stringify({ prompt: sanitized.text }),
	});
}
```

## Protected Send

For real customer integrations, use protected send instead of manually calling
`sanitize(...)` and then `fetch(...)`:

```ts
const veil = await createVeilStreamBrowser({ detectorPreset: "local-heuristic" });

const { response, receipt } = await veil.fetch("/sentinel/proxy", {
	method: "POST",
	json: {
		prompt: "Patient Nina Patel lives at 123 Main Street.",
	},
	onReceipt(receipt) {
		receiptEl.textContent = renderPrivacyReceipt(receipt);
	},
});
```

This makes privacy the default network path:

- JSON, text, URL-encoded, and string `FormData` values are sanitized locally.
- Unsupported binary/stream bodies fail closed by default.
- Safe privacy headers are added to the outbound request.
- The returned receipt can be shown in the UI.
- Raw PII is not included in receipts or headers.

## Receipt

```json
{
	"privacyMode": "browser-local",
	"detector": "regex",
	"mode": "redact",
	"worker": true,
	"piiRemoved": true,
	"categories": ["PERSON", "EMAIL"],
	"spansCount": 2,
	"sentRawTextToServer": false,
	"vault": "none",
	"createdAt": "2026-06-29T20:00:00.000Z"
}
```

## Local Vault

`mode: "pseudonymize"` keeps stable local placeholders like `[EMAIL_1]` and
`[PERSON_1]`.

```ts
const veil = await createVeilStreamBrowser({
	mode: "pseudonymize",
	localVault: "sessionStorage",
});
```

The vault remains local to the browser. It is useful for UI continuity, but it
should not be described as cryptographic anonymization.

`sessionStorage` vault mode runs inline because browser session storage is not
available inside Dedicated Workers. The default memory vault runs in the worker.

## Detector Options

Regex stays the default because it is small, predictable, and easy to audit.
When a product needs broader local recall without loading a model, enable the
deterministic local heuristic detector:

```ts
const veil = await createVeilStreamBrowser({
	mode: "redact",
	detectorPreset: "local-heuristic",
});
```

This is heuristic logic, not ML. It combines regex matches with browser-local
context rules for spans such as `Patient Nina Patel`. The deprecated
`detectorPreset: "local-ml"` alias still works, but receipts now report
`local-heuristic/...`.

## Advanced Local Model (Developer Preview)

> **Status: developer preview — not the supported PII path.** The current
> public model does not yet pass the exact-span accuracy gates required for
> production claims (see
> [VeilStream Market-Readiness Gates](./veilstream-market-readiness.md)).
> The supported detection paths are the regex detector (browser and server)
> and the server-side Presidio/spaCy NLP sidecar (`src/pii_detector.py` via
> `PII_DETECTOR_URL`). Use `advanced-local` only for evaluation, and do not
> rely on it for PERSON/LOCATION/ORG coverage in production.

The advanced local model is the ONNX/WASM NLP detector loaded through
`loadWasmNlpPiiDetector(...)` and passed as `detector`. That path can improve
names, locations, organizations, and multilingual cases without weakening the
core promise that raw PII never leaves the browser.

The model manifest supports per-label confidence thresholds:

```json
{
  "thresholds": {
    "PERSON": 0.82,
    "LOCATION": 0.9,
    "ORG": 0.92
  },
  "labelNormalization": "piibench-style-canonical-v1",
  "syntheticDiversity": "gliner2-style-synthetic-pii-v1"
}
```

The default ONNX/WASM adapter applies those thresholds locally before emitting
spans. It also returns optional confidence values for operational explainability.

## Route-Aware Privacy Policy

Protected send can enforce stronger controls on sensitive routes:

```ts
await veil.fetch("/export/reports", {
	method: "POST",
	json: { prompt },
	routePolicies: [
		{
			id: "export-privacy",
			match: "/export/*",
			mode: "pseudonymize",
			requiredDetector: "advanced-local",
		},
	],
});
```

Route policy can force `redact` or `pseudonymize`, require `regex`,
`local-heuristic`, or `advanced-local`, and fail closed for unsupported bodies.
Receipts include the matched route policy without including raw PII.
