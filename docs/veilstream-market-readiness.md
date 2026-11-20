# VeilStream Market-Readiness Gates

VeilStream is market-ready for the strong claim “raw citizen PII is redacted in
the browser before any server sees it” only when every gate below passes.

## 1. Retrain And Package ONNX

Run model work in a clean Python environment, not the API runtime:

```bash
python3 -m venv .venv-veilstream
.venv-veilstream/bin/python -m pip install -r requirements-veilstream-model.txt
source .venv-veilstream/bin/activate
```

```bash
npm run veilstream:corpus:generate -- \
  --train-count 1200 \
  --dev-count 300 \
  --ner-eval-count 300 \
  --browser-eval-count 600 \
  --output-dir data/veilstream/generated

npm run veilstream:model:train -- \
  --model-id prajjwal1/bert-mini \
  --train-jsonl data/veilstream/generated/ner-train.generated.jsonl \
  --eval-jsonl data/veilstream/generated/ner-dev.generated.jsonl \
  --output-dir models/veilstream-browser/ner-finetuned-generated

npm run veilstream:model:export -- \
  --model-dir models/veilstream-browser/ner-finetuned-generated \
  --output-dir models/veilstream-browser/onnx

npm run veilstream:model:quantize -- \
  --input models/veilstream-browser/onnx/model.fp32.onnx \
  --output models/veilstream-browser/onnx/model.int8.onnx

Only package after external held-out exact-span gates pass:

npm run veilstream:model:package -- \
  --onnx models/veilstream-browser/onnx/model.int8.onnx \
  --tokenizer-dir models/veilstream-browser/onnx \
  --output-dir models/veilstream-browser/public \
  --version 0.3.0
```

## 2. Exact-Span ONNX Eval

```bash
npm run veilstream:model:eval -- \
  --onnx models/veilstream-browser/onnx-diverse-20260630/model.int8.onnx \
  --tokenizer-dir models/veilstream-browser/onnx-diverse-20260630 \
  --eval-jsonl data/veilstream/generated/ner-eval.generated.jsonl \
  --manifest models/veilstream-browser/public/veilstream-ner-int8.0.3.0.manifest.json \
  --report data/veilstream/generated/onnx-eval-report.json \
  --min-exact-span-recall 0.95 \
  --min-exact-span-f1 0.90
```

## 3. External PIIBench-Style Benchmark

Normalize the external benchmark into the same exact-span format:

```bash
npm run veilstream:external:normalize -- \
  --input path/to/external-pii-benchmark.jsonl \
  --output data/veilstream/external/piibench-normalized.jsonl \
  --report data/veilstream/external/piibench-normalized-report.json \
  --source piibench
```

Then run the ONNX exact-span evaluator against the normalized file.
See [VeilStream External Benchmark And Pilot Review](./veilstream-external-benchmark-and-pilot-review.md)
for the full operating workflow and local fixture smoke tests.

```bash
npm run veilstream:model:calibrate -- \
  --onnx models/veilstream-browser/onnx/model.int8.onnx \
  --tokenizer-dir models/veilstream-browser/onnx \
  --eval-jsonl data/veilstream/external/piibench-validation-normalized.jsonl \
  --thresholds-output models/veilstream-browser/onnx/thresholds.validation.json \
  --report models/veilstream-browser/onnx/threshold-calibration-report.json

npm run veilstream:model:eval -- \
  --onnx models/veilstream-browser/onnx/model.int8.onnx \
  --tokenizer-dir models/veilstream-browser/onnx \
  --eval-jsonl data/veilstream/external/piibench-normalized.jsonl \
  --thresholds-json models/veilstream-browser/onnx/thresholds.validation.json \
  --report data/veilstream/external/piibench-onnx-eval-report.json
```

## 4. Browser Privacy And Performance

```bash
npm run veilstream:privacy-eval -- \
  --file data/veilstream/generated/browser-privacy-eval.generated.jsonl \
  --preset local-heuristic \
  --report data/veilstream/generated/browser-privacy-eval-report.json

npm run veilstream:browser-perf -- \
  --file data/veilstream/generated/browser-privacy-eval.generated.jsonl \
  --preset local-heuristic \
  --iterations 1 \
  --warmup 20 \
  --report data/veilstream/generated/browser-performance-report.json
```

The regex/local-heuristic lane is a fallback. The market-ready detector is the
advanced local ONNX/WASM model, evaluated by exact spans and per-label metrics.
The browser privacy report separates `structuredRecall` for regex-handled PII
from fallback semantic recall; PERSON, LOCATION, and ORG are gated by ONNX.

## 5. Pilot False-Positive Review

Export privacy-safe Sentinel/SIEM decision events, build a pending review queue,
review the risky decisions, then summarize:

```bash
npm run veilstream:pilot:queue -- \
  --input path/to/sentinel-security-events.jsonl \
  --output data/false-positive-reviews.json
```

```bash
npm run veilstream:reviews -- \
  --file data/false-positive-reviews.json \
  --output data/veilstream/generated/false-positive-review-report.json \
  --minReviewed 20 \
  --maxFalsePositiveRate 0.05
```

## 6. Final Gate

```bash
npm run veilstream:market-readiness -- \
  --onnxEval data/veilstream/generated/onnx-eval-report.json \
  --browserPerf data/veilstream/generated/browser-performance-report.json \
  --browserPrivacy data/veilstream/generated/browser-privacy-eval-report.json \
  --falsePositiveReview data/veilstream/generated/false-positive-review-report.json \
  --externalBenchmark data/veilstream/external/piibench-normalized-report.json \
  --externalOnnxEval data/veilstream/external/piibench-onnx-eval-report.json \
  --output data/veilstream/generated/market-readiness-report.json \
  --failOnNotReady true
```

Current status: pilot-ready, not market-ready. The generated-corpus ONNX gates,
model size, browser latency, structured PII recall, false-positive case-rate,
external benchmark coverage, and local dry-run review mechanics pass.

The remaining blocker is external model quality: the public developer-preview
model scores exact-span F1 0.1036 and exact-span recall 0.1451 on the first
1,000 rows from the public `Pritesh-2711/pii-bench` Hugging Face `test` split.
A larger class-balanced retraining attempt on 10,000 PIIBench rows plus 1,200
generated government/service rows plus deterministic punctuation/generic-span
filtering improves the 2,000-row held-out result to F1 0.3062 and recall 0.5055,
but still fails the required 0.85 F1 and 0.90 recall gate. Real design-partner
pilot reviewer verdicts are also still required before treating the review gate
as customer evidence.

Before another retraining run, use the exact-span error analyzer to turn failed
predictions into a clean-label curation queue:

```bash
npm run veilstream:model:errors -- \
  --onnx models/veilstream-browser/onnx-piibench-mixed-10000/model.int8.onnx \
  --tokenizer-dir models/veilstream-browser/onnx-piibench-mixed-10000 \
  --eval-jsonl data/veilstream/external/piibench-clean-test-2000-normalized.jsonl \
  --thresholds-json models/veilstream-browser/onnx-piibench-mixed-10000/thresholds.validation.json \
  --report data/veilstream/external/piibench-mixed-10000-error-analysis.json \
  --review-queue data/veilstream/external/piibench-mixed-10000-review-queue.jsonl
```

The output should drive the next data/model cycle: hard negatives for generic
false positives, exact-span examples for boundary failures, teacher-label review
for missed entities and wrong labels, and ORG-heavy examples until per-label
recall clears the release gate.
