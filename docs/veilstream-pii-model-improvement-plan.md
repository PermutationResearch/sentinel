# VeilStream PII Model Improvement Plan

VeilStream should only be described as market-ready for browser-local semantic
PII redaction after the advanced local ONNX/WASM model passes external
exact-span gates and real pilot false-positive review. The current public model
and the larger PIIBench mixed retraining attempt are developer-preview evidence,
not production proof.

## What Is Missing

1. Better labeled data
   - Thousands to tens of thousands of clean exact-span examples.
   - Strong coverage for real names, nicknames, initials, addresses, places,
     agencies, hospitals, schools, companies, government-service text,
     multilingual/code-switched text, and ORG-heavy cases.
   - Hard negatives for generic words like `Building`, `Company`,
     `Department`, commas, titles, and ordinary service terms.

2. Error analysis before another training run
   - Bucket every failed exact-span prediction into `missed_entity`,
     `wrong_label`, `partial_span`, `boundary_too_wide`,
     `boundary_too_narrow`, `punctuation_only_span`,
     `generic_word_false_positive`, or `false_positive`.
   - Use those buckets to choose data/model fixes rather than guessing.

3. Strong teacher model first
   - Use a stronger teacher model for offline labeling only.
   - Clean and adjudicate teacher labels into exact character spans.
   - Train a stronger medium model, then distill into the browser-sized model.
   - Quantize to int8 only after held-out exact-span quality is strong.

4. Better architecture
   - Keep regex/local heuristic for structured PII.
   - Use the neural ONNX model for semantic `PERSON`, `LOCATION`, and `ORG`.
   - Consider stronger base encoders, CRF/span-boundary decoding, label-specific
     thresholds, and post-processing that rejects punctuation/generic spans.

5. Real pilot review data
   - Collect privacy-safe decision metadata, not raw prompts.
   - Review false positives and missed detections with design partners.
   - Feed adjudicated labels back into private training/eval slices.

6. Hard release gate
   - Exact-span F1 >= `0.85`.
   - Exact-span recall >= `0.90`.
   - `PERSON` recall >= `0.90`.
   - `LOCATION` recall >= `0.85`.
   - `ORG` recall >= `0.85`.
   - Browser p95/cold-load/model-size acceptable on low-end devices.
   - Pilot false-positive review rate <= `5%` with >= `80%` review coverage.

## New Error Analysis Loop

Run the analyzer after calibration and held-out eval:

```bash
PYTHONPATH=scripts/veilstream \
PYTHONPYCACHEPREFIX=/Users/cno/reputation-api/.pycache \
.venv-veilstream/bin/python scripts/veilstream/analyze_ner_errors.py \
  --onnx models/veilstream-browser/onnx-piibench-mixed-10000/model.int8.onnx \
  --tokenizer-dir models/veilstream-browser/onnx-piibench-mixed-10000 \
  --eval-jsonl data/veilstream/external/piibench-clean-test-2000-normalized.jsonl \
  --thresholds-json models/veilstream-browser/onnx-piibench-mixed-10000/thresholds.validation.json \
  --report data/veilstream/external/piibench-mixed-10000-error-analysis.json \
  --review-queue data/veilstream/external/piibench-mixed-10000-review-queue.jsonl
```

Use `--include-text` only for local benchmark/curation data where storing full
text is acceptable. For privacy-sensitive review exports, pass
`--privacy-safe-review`, or use the separate pilot review queue that stores
privacy-safe Sentinel metadata instead of raw prompt text.

The JSON report gives bucket counts, per-label metrics, examples, generic false
positive terms, thresholds, and runtime stats. The JSONL review queue is the
working set for clean-label curation and teacher-model adjudication.

## Teacher Ensemble Labeling Loop

Run the offline teacher ensemble before the next compact-model training pass.
The ensemble normalizes Privacy Filter, GLiNER-PII, Presidio, and the current
ONNX model into the `rampart_like` label profile, auto-accepts only exact-span
consensus, and sends boundary or label disagreements to a review queue.

```bash
npm run veilstream:teacher:ensemble -- \
  --input data/veilstream/external/piibench-clean-semantic-train-10000-normalized.jsonl \
  --accepted-output data/veilstream/distillation/rampart-like/teacher-ensemble-accepted.jsonl \
  --compact-output data/veilstream/distillation/rampart-like/teacher-ensemble-compact.jsonl \
  --review-queue data/veilstream/distillation/rampart-like/teacher-ensemble-review-queue.jsonl \
  --report data/veilstream/distillation/rampart-like/teacher-ensemble-report.json \
  --current-model-onnx models/veilstream-browser/candidates/rampart-like-bert-mini-v3/onnx/model.int8.onnx \
  --current-model-tokenizer-dir models/veilstream-browser/candidates/rampart-like-bert-mini-v3/onnx \
  --current-model-thresholds-json models/veilstream-browser/candidates/rampart-like-bert-mini-v3/reports/thresholds.json
```

Install the optional model-build dependencies in `requirements-veilstream-model.txt`
before running the full ensemble. For fast local validation without downloading
teachers, pass `--teachers ''` plus two or more `--fixture-teacher NAME=PATH`
inputs.

## Practical Build Order

1. Run `veilstream:model:errors` on the failed candidate.
2. Fix deterministic junk first:
   - punctuation-only spans;
   - generic-word false positives;
   - obvious span trimming bugs.
3. Build a clean-label curation set from the review queue:
   - missed entities become positive examples;
   - false positives become hard negatives;
   - wrong labels become contrastive examples;
   - boundary failures become exact-span examples.
4. Teacher-label broader private/synthetic text with the ensemble, then
   human-review the conflict queue and a stratified accepted slice until label
   agreement is high.
5. Train a medium model and evaluate exact spans.
6. Distill/quantize into the browser model.
7. Calibrate per-label thresholds on validation data only.
8. Re-run external held-out eval, browser performance, pilot review, and market
   readiness.

## Product Claim Until Gates Pass

Allowed:

> VeilStream provides browser-local PII redaction with regex/local-heuristic
> structured PII detection and an advanced local ONNX/WASM semantic detector in
> developer preview.

Not allowed yet:

> VeilStream fully protects citizen privacy or has a market-ready semantic PII
> model.
