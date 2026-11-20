# VeilStream Local PII Model Card

## Model Summary

- **Model name:** `veilstream-ner-int8`
- **Release package:** `@sentinel/veilstream-browser@0.1.0-developer-preview`
- **Model artifact version:** `0.3.0`
- **Artifact manifest:** `models/veilstream-browser/public/veilstream-ner-int8.0.3.0.manifest.json`
- **Primary model file:** `models/veilstream-browser/public/veilstream-ner-int8.0c9b4c547e43.onnx`
- **Model size:** 11,298,751 bytes
- **Runtime:** Browser-local ONNX/WASM token-classification adapter
- **Task:** Semantic token classification backend for local privacy filtering
- **Current packaged labels:** `PERSON`, `LOCATION`, `ORG`
- **Next training profile:** `rampart_like`, a 35-label BIO profile across 17
  private-term entity types for names, phone/tax/bank/government identifiers,
  address parts, username, and medical-record number.
- **Structured PII lane:** Regex/local heuristic detector in the SDK handles email,
  phone, URL, SSN, credit card, account number, date, and IP-style structured PII.

VeilStream is designed to redact or pseudonymize sensitive text locally in the
browser before application code sends a request to Sentinel or an upstream AI API.
The advanced local model is optional and should normally be loaded through
`loadAdvancedLocalPiiDetector`, which combines this compact semantic token
classifier with deterministic structured PII recognizers.

## Intended Use

Use this developer-preview model as the semantic backend when a browser
application needs local detection for names, locations, and organizations before
network send. Do not make this model responsible for all PII categories:
structured identifiers should stay in the deterministic recognizer lane.

Recommended integration path:

1. Use `createVeilStreamBrowser(...)`.
2. Use `veil.fetch(...)` protected send instead of manually calling `sanitize(...)`
   followed by a raw `fetch`.
3. Show the privacy receipt in the UI.
4. Send the sanitized payload to Sentinel or the upstream AI API.
5. Route sensitive operations through Sentinel route policy and false-positive review.

## Out Of Scope

This model is not a standalone privacy guarantee. It is not designed to:

- detect every PII category or every jurisdiction-specific identifier;
- replace data classification, DLP, consent, retention, or access-control programs;
- certify compliance with HIPAA, GDPR, FERPA, SOC 2, or public-sector privacy rules;
- provide cryptographic anonymization;
- evaluate images, audio, PDFs, binary files, or hidden metadata;
- make server-side logging safe if application code bypasses protected send.

## Training And Data

The current packaged model was trained/evaluated against a synthetic/diverse
internal corpus generated for names, locations, organizations,
service/government-style phrasing, multilingual-lite cases, and false-positive
counterexamples. The next candidate path uses the `rampart_like` profile with a
MiniLM-L6 compact token classifier and broader real/private-term distributions.

The pipeline uses:

- PIIBench-style canonical label normalization.
- GLiNER2-style synthetic diversity for varied entities and contexts.
- Exact-span evaluation for `PERSON`, `LOCATION`, and `ORG`.

No claim is made that the training corpus fully represents real citizen,
healthcare, financial, education, or public-sector traffic.

## Evaluation Snapshot

Generated-corpus ONNX exact-span evaluation:

| Metric | Value |
|---|---:|
| Exact-span precision | 1.00 |
| Exact-span recall | 1.00 |
| Exact-span F1 | 1.00 |
| Expected entities | 13,500 |
| Predicted entities | 13,500 |
| False-positive entities | 0 |
| Median model latency | 1.115 ms |
| p95 model latency | 1.635 ms |
| Cold-load time | 48.200 ms |
| Model bytes | 11,298,751 |

Per-label generated-corpus results:

| Label | Expected | Precision | Recall | F1 |
|---|---:|---:|---:|---:|
| `PERSON` | 6,760 | 1.00 | 1.00 | 1.00 |
| `LOCATION` | 3,000 | 1.00 | 1.00 | 1.00 |
| `ORG` | 3,740 | 1.00 | 1.00 | 1.00 |

These numbers are useful for pipeline validation, not final market proof.
They must be weighed against the external PIIBench result below.

External PIIBench held-out slice, first 1,000 rows from the public
`Pritesh-2711/pii-bench` Hugging Face `test` split:

| Metric | Value | Required |
|---|---:|---:|
| Rows | 1,000 | n/a |
| Semantic entities | 889 | n/a |
| Exact-span precision | 0.0806 | n/a |
| Exact-span recall | 0.1451 | 0.9000 |
| Exact-span F1 | 0.1036 | 0.8500 |
| `PERSON` recall | 0.1633 | 0.9000 |
| `LOCATION` recall | 0.1561 | 0.8500 |
| `ORG` recall | 0.0504 | 0.8500 |

This external result fails the market-readiness gate. The compact ONNX model
must be retrained or replaced before production privacy claims.

Rejected retraining attempt, `ner-finetuned-piibench-mixed-10000`, trained on
10,000 PIIBench rows plus 1,200 generated government/service cases with
class-balanced entity loss and validation-calibrated thresholds:

| Metric | Value | Required |
|---|---:|---:|
| Held-out rows | 2,000 | n/a |
| Semantic entities | 1,741 | n/a |
| Exact-span precision | 0.2196 | n/a |
| Exact-span recall | 0.5055 | 0.9000 |
| Exact-span F1 | 0.3062 | 0.8500 |
| `PERSON` recall | 0.5274 | 0.9000 |
| `LOCATION` recall | 0.4829 | 0.8500 |
| `ORG` recall | 0.5057 | 0.8500 |
| Quantized size | 11,298,751 bytes | < 16 MiB |
| p95 model latency | 5.578 ms | n/a |

This attempt improves external recall over the public developer-preview model,
but still fails release gates and produces too many false positives even after
deterministic punctuation/generic-span filtering. It was not packaged or
promoted to the public model manifest.

## Known Limitations

- The strongest ONNX metrics are from generated held-out data. External
  PIIBench-style evaluation now exists and fails the market-readiness gate,
  including the larger class-balanced PIIBench mixed retraining attempt.
- Browser privacy evaluation currently reports the regex/local-heuristic lane
  separately from ONNX semantic recall. The local heuristic lane catches all
  structured PII in the local report but misses some semantic `PERSON`,
  `LOCATION`, and `ORG` values.
- Real-world text can include abbreviations, nicknames, transliteration, OCR
  noise, typographical errors, code-switching, and jurisdiction-specific
  identifiers not covered by the synthetic corpus.
- False positives can remove harmless business terms, product names, locations,
  or organization names that users intended to send.
- False negatives can occur for unseen languages, short fragments, ambiguous
  entities, or domain-specific service language.
- The browser cannot protect data if application code sends raw text through a
  separate network path. Use `veil.fetch(...)` protected send for integrations.
- Local-only reversible pseudonyms are for product continuity. They are not
  cryptographic anonymization and should not be described as such.
- The local dry-run false-positive review workflow has been exercised with
  privacy-safe trust receipt metadata, but real customer pilot reviewer verdicts
  are still required.
- The model and SDK are developer-preview artifacts and should be tested against
  each customer's own data and routes before enforcement.

## Thresholds

The release manifest applies per-label thresholds locally:

| Label | Threshold |
|---|---:|
| `PERSON` | 0.82 |
| `LOCATION` | 0.90 |
| `ORG` | 0.92 |

Applications may choose stricter thresholds for high-risk routes such as
`/export/*`, `/admin/*`, `/tools/*`, or government-service workflows.

## Privacy And Security Notes

- Raw PII should not be sent to Sentinel to run this model.
- Receipts should not include raw PII.
- The SDK can fail closed on unsupported body types.
- Model assets should be served with immutable caching and hash verification.
- Teams should keep a false-positive review workflow for pilot traffic.

## Release Stage

`0.1.0-developer-preview` is **pilot-ready, not market-ready**.

Market-ready claims require:

- retraining or replacement that passes external PIIBench-style ONNX eval;
- passing per-label exact-span metrics on external data;
- multilingual and government-service eval slices;
- low-end browser performance tests;
- real pilot false-positive review coverage, not only local dry-run reviews;
- documented false-positive/false-negative examples from customer traffic.
