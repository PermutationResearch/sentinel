# VeilStream External Benchmark And Pilot Review

This is the evidence path for moving VeilStream from generated-corpus
pilot-ready to market-ready.

## External Benchmark Lane

Use external data to test the advanced local ONNX/WASM detector for semantic
NER labels:

- `PERSON`
- `LOCATION`
- `ORG`

Keep structured PII such as email, phone, account number, card, URL, IP, GOV ID,
and address in the regex/local-heuristic browser lane.

Useful sources:

- PIIBench-style benchmark data for PII detection and leakage evaluation.
- MultiNERD-style multilingual `PER`, `LOC`, `ORG` data.
- Design-partner private synthetic sets built from their real workflows without
  including real citizen data.

Normalize an external benchmark:

```bash
npm run veilstream:external:normalize -- \
  --input path/to/external-pii-benchmark.jsonl \
  --output data/veilstream/external/piibench-normalized.jsonl \
  --report data/veilstream/external/piibench-normalized-report.json \
  --source piibench
```

Run exact-span ONNX eval:

```bash
npm run veilstream:model:eval -- \
  --onnx models/veilstream-browser/onnx-diverse-20260630/model.int8.onnx \
  --tokenizer-dir models/veilstream-browser/onnx-diverse-20260630 \
  --eval-jsonl data/veilstream/external/piibench-normalized.jsonl \
  --manifest models/veilstream-browser/public/veilstream-ner-int8.0.3.0.manifest.json \
  --report data/veilstream/external/piibench-onnx-eval-report.json \
  --min-exact-span-recall 0.90 \
  --min-exact-span-f1 0.85
```

Then run the final readiness gate:

```bash
npm run veilstream:market-readiness -- \
  --onnxEval data/veilstream/generated/onnx-eval-report.json \
  --browserPerf data/veilstream/generated/browser-performance-report.json \
  --browserPrivacy data/veilstream/generated/browser-privacy-eval-report.json \
  --falsePositiveReview data/veilstream/generated/false-positive-review-report.json \
  --externalBenchmark data/veilstream/external/piibench-normalized-report.json \
  --externalOnnxEval data/veilstream/external/piibench-onnx-eval-report.json \
  --output data/veilstream/generated/market-readiness-report.json
```

## Pilot Traffic Review Lane

The pilot review lane must not store raw prompts, raw responses, API keys,
cookies, bearer tokens, or personal data. Review evidence should be based on:

- request ID
- tenant/client ID
- route
- decision
- reason codes
- policy version
- receipt ID
- identity confidence
- actor reference hash
- network tenant count
- estimated cost saved
- latency
- reviewer notes

Build a pending review queue from SIEM/security events:

```bash
npm run veilstream:pilot:queue -- \
  --input path/to/sentinel-security-events.jsonl \
  --output data/false-positive-reviews.json
```

The queue builder imports block/challenge/observe risk events by default and
skips ordinary `allowed` events. It refuses raw request/response payload fields
unless you explicitly pass `--allowRawPayload true` for a local-only conversion.

Reviewers edit `data/false-positive-reviews.json` or use the admin API/UI to set:

- `valid-block`
- `false-positive`
- `pending`

Summarize the review set:

```bash
npm run veilstream:reviews -- \
  --file data/false-positive-reviews.json \
  --output data/veilstream/generated/false-positive-review-report.json \
  --minReviewed 20 \
  --maxFalsePositiveRate 0.05
```

The market-readiness gate requires `reviewCoverage >= 0.8` and reviewed
false-positive rate `<= 0.05`.

## Pilot Operating Rule

Start in observe mode. Move a route to block mode only after:

- route policy is explicit;
- external or private benchmark data passes;
- at least 20 risky decisions have been reviewed;
- review coverage is at least 80%;
- false-positive rate is under 5%;
- p95 latency is within the pilot SLO;
- security events are visible in the customer SIEM.

## Local Fixture Smoke Tests

External normalization:

```bash
npm run veilstream:external:normalize -- \
  --input test/fixtures/veilstream-external-pii-sample.jsonl \
  --output /private/tmp/veilstream-external-normalized.jsonl \
  --report /private/tmp/veilstream-external-normalized-report.json \
  --source fixture
```

Pilot queue:

```bash
npm run veilstream:pilot:queue -- \
  --input test/fixtures/veilstream-pilot-events.sample.jsonl \
  --output /private/tmp/veilstream-false-positive-reviews.json
```
