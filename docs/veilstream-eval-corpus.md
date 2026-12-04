# VeilStream Privacy Eval Corpus

The browser privacy promise is stronger than ordinary NER:

> Raw personal information is removed locally before any request leaves the
> browser.

That requires evals across direct PII, contextual names, addresses,
organizations, government-service language, multilingual cases, route-aware
policy contexts, and false positives.

The generated corpus now follows:

- PIIBench-style canonical labels such as `PERSON`, `LOCATION`, `ORG`,
  `EMAIL`, `ADDRESS`, and `GOV_ID`.
- GLiNER2-style synthetic diversity across locale, domain, route, phrasing,
  entity density, and hard negatives.
- Exact character offsets for NER entities so ONNX evals can score exact span
  precision, recall, and F1.
- Labeled browser redaction expectations via `mustRedactEntities`, so regex
  structured PII recall is measured separately from semantic NER recall.

## Local Eval Harness

Run:

```bash
npm run veilstream:privacy-eval -- \
--file data/veilstream/browser-privacy-eval.jsonl \
--preset local-heuristic
```

Generate hundreds or thousands of synthetic/private-shaped cases:

```bash
npm run veilstream:corpus:generate -- \
  --train-count 1200 \
  --dev-count 300 \
  --ner-eval-count 300 \
  --browser-eval-count 600 \
  --output-dir data/veilstream/generated
```

Then run the generated browser privacy eval:

```bash
npm run veilstream:privacy-eval -- \
--file data/veilstream/generated/browser-privacy-eval.generated.jsonl \
--preset local-heuristic
```

Gate a release:

```bash
npm run veilstream:privacy-eval -- \
--preset local-heuristic \
--minStructuredRecall 0.99 \
--maxFalsePositiveRate 0.05
```

### Structured PII from held-out public rows

The 12 hand-written cases above cannot measure the pattern lane. A second set takes
3,000 Nemotron-PII (CC BY 4.0) and 1,000 Gretel PII-masking EN v1 (Apache-2.0) test
rows from `data/veilstream/clean-sources` and keeps the values the pattern lane covers:
email, URL, phone and fax, card, SSN and national insurance numbers, account numbers,
street addresses, dates of birth and IP addresses. It needs `pyarrow`.

```bash
npm run veilstream:structured:build
npm run veilstream:structured:eval -- \
  --file data/veilstream/structured/structured-pii-benchmark.jsonl \
  --preset regex \
  --negatives data/veilstream/autoresearch/fewnerd-dev.exact.jsonl \
  --negative-dirs docs,src \
  --report data/veilstream/structured/reports/strict-regex.json
```

`eval-structured-pii.ts` is stricter than `veilstream:privacy-eval`: a value counts only
when every letter and digit of it is inside a span, so masking one digit of a phone
number is a miss. It also counts spans that touch no gold value of any kind, and spans in
text with no structured PII (Few-NERD sentences, this repository's docs and source), as
false-positive checks. Labels in these sources are synthetic and partly noisy: some
"email" values are phrases such as "Beneficiary Email", and most card and IBAN numbers
fail their checksums, so the pattern lane does not require checksums.

For French, `--language France` builds the set from the French test rows of Gretel
synthetic PII finance multilingual (Apache-2.0) instead, written to
`structured-pii-benchmark-france.jsonl`; its IBAN and BBAN values count as account numbers.

```bash
npm run veilstream:structured:build -- --language France
npm run veilstream:structured:eval -- \
  --file data/veilstream/structured/structured-pii-benchmark-france.jsonl \
  --report data/veilstream/structured/reports/strict-france-regex.json
```

The corpus file is intentionally human-readable JSONL:

```json
{
  "id": "gov_us_benefits",
  "locale": "en-US",
  "domain": "government_services",
  "route": "/benefits/apply",
  "labelNormalization": "piibench-style-canonical-v1",
  "syntheticDiversity": "gliner2-style-synthetic-pii-v1",
  "text": "Patient Nina Patel lives at 123 Main Street...",
  "mustRedact": ["Nina Patel", "123 Main Street"],
  "mustRedactEntities": [
    { "label": "PERSON", "text": "Nina Patel", "start": 8, "end": 18 },
    { "label": "ADDRESS", "text": "123 Main Street", "start": 28, "end": 43 }
  ],
  "mustKeep": ["benefits updates"]
}
```

## External Resources To Build The Serious Corpus

- [PIIBench](https://arxiv.org/abs/2604.15776): useful as a benchmark direction for modern PII detection and privacy leakage evaluation.
- [GLiNER2-PII / gliner_multi_pii-v1](https://huggingface.co/urchade/gliner_multi_pii-v1): useful for a broad multilingual PII label taxonomy and teacher-model bootstrapping.
- [Babelscape MultiNERD](https://huggingface.co/datasets/Babelscape/multinerd): useful multilingual `PER`, `LOC`, and `ORG` NER data.
- [Microsoft Presidio synthetic data generation](https://microsoft.github.io/presidio/samples/python/synthetic_data/): useful for generating domain-shaped PII examples without using real citizen data.
- [OpenAddresses](https://openaddresses.io/): useful for address formats and locality patterns.

## Production Eval Plan

1. Build a private synthetic corpus from service workflows:
   - benefits applications
   - healthcare intake
   - permit/licensing support
   - refunds/payments
   - account recovery
   - case notes and review queues
2. Mix in multilingual and regional address forms:
   - English, French, Spanish, German first
   - Canadian, US, EU address/postal code patterns
3. Add hard negatives:
   - product names
   - route names like `/admin/export`
   - organization names that should be kept in business contexts
   - model/vendor names
   - policy and receipt language
4. Track separate metrics:
  - direct PII recall
   - structured PII recall for regex/local-heuristic
   - semantic recall for fallback diagnostics only
   - contextual name recall
   - address recall
   - multilingual recall
   - exact character-span precision / recall / F1 for ONNX NER
   - route-policy coverage for `/admin/*`, `/export/*`, and `/tools/*`
   - per-label threshold behavior
   - false-positive rate
   - p95 local latency
   - cold-load time
5. Only call the model market-ready when the eval gates pass on data that was
   not generated from the same templates used for training.

## Current Generated-Corpus Baseline

Generated locally with:

```bash
npm run veilstream:corpus:generate -- \
  --train-count 1200 \
  --ner-eval-count 300 \
  --browser-eval-count 600 \
  --output-dir data/veilstream/generated
```

Generated browser privacy corpus shape:

```json
{
  "cases": 600,
  "expectedRedactions": 2100,
  "falsePositiveRows": 75,
  "labelNormalization": "piibench-style-canonical-v1",
  "syntheticDiversity": "gliner2-style-synthetic-pii-v1"
}
```

ONNX generated-corpus eval reports now use this exact-span shape:

```json
{
  "labelNormalization": "piibench-style-canonical-v1",
  "thresholds": {
    "PERSON": 0.82,
    "LOCATION": 0.9,
    "ORG": 0.92
  },
  "exactSpanPrecision": 1,
  "exactSpanRecall": 1,
  "exactSpanF1": 1,
  "expectedEntities": 13500,
  "predictedEntities": 13500,
  "exactMatchedEntities": 13500,
  "falsePositiveEntities": 0,
  "p95LatencyMs": 1.4571659999997877,
  "coldLoadMs": 38.15187500000006,
  "modelBytes": 11298751
}
```

The current generated browser eval reports `structuredRecall: 1` for the
local-heuristic lane and lower semantic fallback recall. That is expected:
PERSON, LOCATION, and ORG market gates belong to the advanced local ONNX/WASM
model. The generated corpus is a stronger synthetic benchmark, not a substitute
for private design partner traffic or third-party PII benchmarks.
