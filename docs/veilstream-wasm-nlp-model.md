# VeilStream 14MB WASM/NLP Model Plan

The larger model should be an optional browser-local NER detector for
`@sentinel/veilstream-browser`. Regex remains the default; the 14MB-ish model is
for customers who need better recall on names, locations, organizations, and
multilingual PII without sending raw text to Sentinel.

## Target Shape

- Artifact: quantized NER model around 10-16MB.
- Runtime: WASM-backed browser inference.
- Labels: `PERSON`, `LOCATION`, `ORG` first; regex still handles email, phone,
  SSN, card, IP, URL, dates, and account numbers.
- Label normalization: PIIBench-style canonical labels; aliases like `PER`,
  `PERSON_NAME`, `LOC`, `GPE`, and `ORGANIZATION` normalize before training/eval.
- Synthetic diversity: GLiNER2-style synthetic PII variation across locale,
  route, domain, phrasing, density, hard negatives, and entity distribution.
- Confidence thresholds: per-label thresholds are packaged into the manifest and
  applied by the ONNX/WASM adapter before spans are returned.
- Loading: static model files fetched from the customer origin or Sentinel CDN.
- Privacy boundary: only model assets are fetched; raw text is never sent over
  the network for detection.
- Execution: preferably inside the existing VeilStream Web Worker.

## SDK Contract Added

The browser SDK now exposes:

```ts
import {
	createVeilStreamBrowser,
	loadWasmNlpPiiDetector,
} from "@sentinel/veilstream-browser";

const detector = await loadWasmNlpPiiDetector({
	manifestUrl: "/models/veilstream/veilstream-ner-int8.0.3.0.manifest.json",
});

const veil = await createVeilStreamBrowser({
	mode: "redact",
	worker: false,
	detector,
});
```

Use `worker: false` for custom detector instances today. For full worker loading,
host the detector as the default worker runtime adapter and pass the detector
through the package worker once the runtime bundle is selected.

## Manifest

Example: `packages/veilstream-browser/model-artifacts/veilstream-ner-int8.manifest.example.json`.

The SDK enforces a 16MB default model budget through
`validateWasmNlpManifest(...)`. This keeps the “14MB-ish” promise honest and
prevents accidental 80MB browser payloads.

## Model Build Recipe

Install the model-build dependencies in a training/export environment:

```bash
python3 -m pip install -r requirements-veilstream-model.txt
```

Use a clean model-build environment with `numpy<2.0`; the API runtime should not
carry these training/export dependencies.

Then run the pipeline:

```bash
npm run veilstream:model:train -- \
  --train-jsonl data/veilstream/generated/ner-train.generated.jsonl \
  --eval-jsonl data/veilstream/generated/ner-eval.generated.jsonl \
  --output-dir models/veilstream-browser/ner-finetuned
```

Generate a larger synthetic corpus first:

```bash
npm run veilstream:corpus:generate -- \
  --train-count 1200 \
  --dev-count 300 \
  --ner-eval-count 300 \
  --browser-eval-count 600 \
  --output-dir data/veilstream/generated
```

Then train/export/package:

```bash
npm run veilstream:model:train -- \
  --model-id prajjwal1/bert-mini \
  --train-jsonl data/veilstream/generated/ner-train.generated.jsonl \
  --eval-jsonl data/veilstream/generated/ner-dev.generated.jsonl \
  --output-dir models/veilstream-browser/ner-finetuned

npm run veilstream:model:export -- \
  --model-dir models/veilstream-browser/ner-finetuned \
  --output-dir models/veilstream-browser/onnx

npm run veilstream:model:quantize -- \
  --input models/veilstream-browser/onnx/model.fp32.onnx \
  --output models/veilstream-browser/onnx/model.int8.onnx

npm run veilstream:model:package -- \
  --onnx models/veilstream-browser/onnx/model.int8.onnx \
  --tokenizer-dir models/veilstream-browser/onnx \
  --ort-js node_modules/onnxruntime-web/dist/ort.wasm.min.mjs \
  --ort-wasm node_modules/onnxruntime-web/dist/ort-wasm-simd-threaded.wasm \
  --threshold PERSON=0.82 \
  --threshold LOCATION=0.90 \
  --threshold ORG=0.92 \
  --output-dir models/veilstream-browser/public \
  --url-prefix /models/veilstream

npm run veilstream:model:eval -- \
  --onnx models/veilstream-browser/onnx/model.int8.onnx \
  --tokenizer-dir models/veilstream-browser/onnx \
  --eval-jsonl data/veilstream/generated/ner-eval.generated.jsonl \
  --manifest models/veilstream-browser/public/veilstream-ner-int8.0.2.0.manifest.json \
  --report models/veilstream-browser/eval-report.json \
  --min-exact-span-recall 0.95 \
  --min-exact-span-f1 0.90
```

Current generated-corpus artifact: `veilstream-ner-int8.0.3.0.manifest.json`.
It packages an 11,298,751 byte int8 ONNX model and passes generated held-out
exact-span gates for `PERSON`, `LOCATION`, and `ORG`. Production quality still
requires third-party PIIBench-style evaluation and real pilot false-positive
review coverage before using the strongest market claim.

1. Start with a compact token classification model.
   - Default build target: `prajjwal1/bert-mini`.
   - Why: small enough to quantize near the browser budget while still using a
     standard WordPiece/token-classification stack.
   - Upgrade path: MiniLM/DistilBERT-class NER model if eval quality requires a
     larger artifact.
   - Export format: ONNX.
   - Quantization: dynamic int8 first, static int8 if eval quality holds.
2. Train/fine-tune on PII/NER data.
   - Public NER data for names/org/location normalized into canonical labels.
   - Synthetic citizen-service prompts with route/domain/locale diversity.
   - Hard negatives: company names, product names, route names, dates, headings.
3. Export.
   - ONNX model.
   - Tokenizer/vocab JSON.
   - Runtime adapter JS.
   - WASM runtime file if needed.
   - Manifest with exact byte size and SHA-256.
4. Evaluate.
   - Exact character-span recall for `PERSON` above 0.95 on internal eval prompts.
   - Exact character-span F1 above the release gate.
   - False-positive rate low enough for support/admin workflows.
   - p95 detection latency under 50ms for 2KB input on modern laptops.
   - Cold load under 1s on broadband after compression/cache.
5. Ship as optional asset.
   - Cache with immutable filenames.
   - Serve with COOP/COEP if the runtime needs WASM threads.
   - Provide a no-model fallback to regex/local-heuristic.

## Hosting

The API service now serves immutable model assets from:

```text
/models/veilstream/:filename
```

By default it reads from:

```text
models/veilstream-browser/public
```

Override with:

```bash
VEILSTREAM_MODEL_ASSET_DIR=/absolute/path/to/model-assets
```

The route only serves flat allowlisted filenames and sets:

```text
Cache-Control: public, max-age=31536000, immutable
X-Content-Type-Options: nosniff
Cross-Origin-Resource-Policy: same-origin
```

The package script emits hash-named assets so immutable caching is safe.

The current `onnxruntime-web` package ships a SIMD threaded WASM runtime. If a
browser/runtime requires `SharedArrayBuffer`, serve the application document
with COOP/COEP headers as well. The model asset route already sends
`Cross-Origin-Resource-Policy: same-origin`.

## Eval Gates

Do not ship the larger model as the default until it clears:

- `PERSON` exact span recall >= 0.95 on internal prompts.
- `LOCATION` exact span recall >= 0.90.
- `ORG` exact span recall >= 0.90.
- Overall exact span F1 >= 0.90.
- False-positive entity count low enough for support/admin workflows.
- p95 local detection latency <= 50ms for typical 2KB inputs.
- Cold load <= 1s on broadband after compression/cache.
- Quantized model file <= 16MB, target around 14.7MB.

## Next Engineering Step

Build the runtime adapter that implements:

```ts
export async function createDetector(manifest) {
	return {
		name: "onnx-wasm",
		async detect(text, manifest) {
			// tokenize -> run WASM/ONNX -> decode token spans -> return spans
		},
		destroy() {}
	};
}
```

Next: run the packaged `0.3.0` model against an external PIIBench-style corpus,
then collect pilot false-positive reviews before promoting the claim from
pilot-ready to market-ready.
