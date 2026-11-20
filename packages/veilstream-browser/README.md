# @sentinel/veilstream-browser

Browser-local PII removal for Sentinel-protected AI requests.

Release: `0.1.0-developer-preview`

This is a developer preview. It is suitable for pilots, design partners, and
integration testing. It should not be marketed as guaranteed PII removal or as a
production-certified privacy control for regulated workloads without customer
evals and false-positive review.

VeilStream Browser runs the default regex detector inside a Web Worker when the
browser supports workers. Raw PII is removed before application code sends a
request to Sentinel or to an upstream AI API.

```ts
import {
	createVeilStreamBrowser,
	renderPrivacyReceipt,
} from "@sentinel/veilstream-browser";

const veil = await createVeilStreamBrowser({
	mode: "redact",
	worker: true,
});

const result = await veil.sanitize(
	"My name is Marie Tremblay and my email is marie@example.com.",
);

await fetch("/sentinel/proxy", {
	method: "POST",
	headers: { "content-type": "application/json" },
	body: JSON.stringify({ prompt: result.text }),
});

document.querySelector("#privacy-receipt")!.textContent =
	renderPrivacyReceipt(result.receipt);
```

For production integrations, prefer protected send so raw text cannot bypass the
local sanitizer:

```ts
const { response, receipt } = await veil.fetch("/sentinel/proxy", {
	method: "POST",
	json: {
		prompt: "Patient Nina Patel lives at 123 Main Street.",
	},
	onReceipt(receipt) {
		document.querySelector("#privacy-receipt")!.textContent =
			renderPrivacyReceipt(receipt);
	},
});
```

`veil.fetch(...)` sanitizes supported bodies locally, sends only the sanitized
request, adds privacy headers, and fails closed for binary/stream bodies unless
`allowUnsupportedBody` is explicitly set.

Receipt example:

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

## Reversible local pseudonyms

Use `mode: "pseudonymize"` when the UI needs stable placeholders for the same
value. The vault is local-only and never syncs raw PII to Sentinel.

```ts
const veil = await createVeilStreamBrowser({
	mode: "pseudonymize",
	localVault: "sessionStorage",
});
```

`sessionStorage` mode runs inline because browser session storage is not
available inside Dedicated Workers. The default memory vault runs in the worker.

## Local detector options

Regex is the default. For broader browser-local recall without shipping a model,
use the deterministic local heuristic detector:

```ts
const veil = await createVeilStreamBrowser({
	mode: "redact",
	detectorPreset: "local-heuristic",
});
```

`detectorPreset: "local-ml"` remains as a deprecated compatibility alias for
`"local-heuristic"`, but the SDK receipt reports `local-heuristic/...`.

For the advanced local model, plug in the compact ONNX/WASM token-classification
detector as the semantic lane. The advanced helper automatically combines it
with the deterministic structured PII lane, so the ML model handles messy spans
such as names, locations, and organizations while regex recognizers continue to
handle email, phone, URL, SSN, credit card, account number, date, address, and
IP-style data.

```ts
import { loadAdvancedLocalPiiDetector } from "@sentinel/veilstream-browser";

const detector = await loadAdvancedLocalPiiDetector({
	manifestUrl: "/models/veilstream/veilstream-ner-int8.manifest.json",
});

const veil = await createVeilStreamBrowser({
	worker: false,
	detector,
});
```

Model manifests can declare per-label thresholds such as `PERSON: 0.82`,
`LOCATION: 0.90`, and `ORG: 0.92`. The default ONNX/WASM adapter applies those
thresholds locally before returning spans.

The raw `loadWasmNlpPiiDetector(...)` export remains available when callers
really want only semantic token-classification spans. For protected send and
route-policy enforcement, prefer `loadAdvancedLocalPiiDetector(...)` so
structured PII never depends on the ML model.

## Route-aware protected send

Protected send can enforce stricter privacy controls on sensitive routes:

```ts
const { receipt } = await veil.fetch("/export/reports", {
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

If the route requires `advanced-local` and the active detector is only regex or
local heuristic, `veil.fetch(...)` refuses to send.

Custom detectors run inline today because detector objects cannot be cloned into
the default module worker.

The model build pipeline lives in the repo root. It trains a compact token
classifier, exports it to ONNX, quantizes it, calibrates thresholds on validation
data, then gates the candidate on external exact-span evaluation:

```bash
python3 -m pip install -r requirements-veilstream-model.txt
python3 scripts/veilstream/train_ner.py \
  --model-id sentence-transformers/all-MiniLM-L6-v2 \
  --label-profile rampart_like \
  --train-jsonl data/veilstream/distillation/rampart-like/ner-train.jsonl \
  --eval-jsonl data/veilstream/distillation/rampart-like/ner-validation.jsonl
npm run veilstream:model:export
npm run veilstream:model:quantize
npm run veilstream:model:package
npm run veilstream:model:eval
```

The `rampart_like` profile trains 35 BIO labels across 17 private-term entity
types. The browser product still combines that compact ML backend with the
deterministic structured PII lane through `loadAdvancedLocalPiiDetector(...)`.

## Model Card And Eval Report

- [MODEL_CARD.md](./MODEL_CARD.md)
- [EVAL_REPORT.md](./EVAL_REPORT.md)

Current release status: **pilot-ready, not market-ready**.

The generated-corpus ONNX exact-span eval passes local gates for `PERSON`,
`LOCATION`, and `ORG`, and the quantized model is under 16 MiB. External
PIIBench-style benchmark coverage now exists, but the current model fails the
external exact-span gates. Real pilot false-positive reviewer verdicts are also
still required before stronger market-ready claims.

## Known Limitations

- This SDK cannot protect data sent through another raw network path. Use
  `veil.fetch(...)` protected send for production-style integrations.
- Regex/local-heuristic detection is not ML.
- The advanced ONNX/WASM detector is optional and currently covers `PERSON`,
  `LOCATION`, and `ORG`, not every PII category.
- Local pseudonyms are not cryptographic anonymization.
- Browser and model performance must be validated on the target devices and
  routes before enforcement.
- Receipts intentionally avoid raw PII and should be treated as operational
  evidence, not as a legal certification.
