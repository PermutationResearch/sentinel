# VeilStream Local PII Evaluation Report

Release: `@sentinel/veilstream-browser@0.1.0-developer-preview`
Model artifact: `veilstream-ner-int8@0.3.0`
Report date: 2026-06-30

## Summary

The developer-preview release passes the generated-corpus ONNX gates, model size
gate, structured PII browser recall gate, local latency gates, and the local
dry-run review mechanics. It does **not** pass final market-readiness because
the advanced local ONNX model fails the external PIIBench held-out slice.

Current stage: **pilot-ready, not market-ready**.

## Evaluated Artifacts

| Artifact | Path |
|---|---|
| ONNX int8 model | `models/veilstream-browser/onnx-diverse-20260630/model.int8.onnx` |
| Public ONNX model | `models/veilstream-browser/public/veilstream-ner-int8.0c9b4c547e43.onnx` |
| Public manifest | `models/veilstream-browser/public/veilstream-ner-int8.0.3.0.manifest.json` |
| Asset SHA256 manifest | `models/veilstream-browser/public/SHA256SUMS.json` |
| Generated-corpus ONNX eval | `data/veilstream/generated/onnx-eval-report-diverse-20260630.json` |
| External PIIBench normalized report | `data/veilstream/external/piibench-normalized-report.json` |
| External PIIBench ONNX eval | `data/veilstream/external/piibench-onnx-eval-report.json` |
| Browser privacy report | `data/veilstream/generated/browser-privacy-eval-report.json` |
| Browser performance report | `data/veilstream/generated/browser-performance-report.json` |
| Review report | `data/veilstream/generated/false-positive-review-report.json` |
| Market-readiness report | `data/veilstream/generated/market-readiness-report.json` |

## Generated-Corpus ONNX Evaluation

Source: `data/veilstream/generated/onnx-eval-report-diverse-20260630.json`

| Metric | Value |
|---|---:|
| Exact-span precision | 1.000 |
| Exact-span recall | 1.000 |
| Exact-span F1 | 1.000 |
| Expected entities | 13,500 |
| Predicted entities | 13,500 |
| Exact matched entities | 13,500 |
| False-positive entities | 0 |
| Median model latency | 1.115 ms |
| p95 model latency | 1.635 ms |
| Cold-load time | 48.200 ms |
| Model bytes | 11,298,751 |

Per-label generated-corpus results:

| Label | Expected | Precision | Recall | F1 |
|---|---:|---:|---:|---:|
| `PERSON` | 6,760 | 1.000 | 1.000 | 1.000 |
| `LOCATION` | 3,000 | 1.000 | 1.000 | 1.000 |
| `ORG` | 3,740 | 1.000 | 1.000 | 1.000 |

Interpretation: this validates the generated data pipeline and quantized model
against the current generated held-out set. It is not proof of performance on
production citizen, healthcare, finance, education, or government workloads.

## External PIIBench Held-Out Slice

Source: `Pritesh-2711/pii-bench` Hugging Face `test` split, first 1,000 rows
retrieved through the public datasets server on 2026-06-30.

Normalized benchmark:

| Metric | Value |
|---|---:|
| Rows | 1,000 |
| Rows with semantic entities | 426 |
| Semantic entities | 889 |
| `PERSON` entities | 392 |
| `LOCATION` entities | 378 |
| `ORG` entities | 119 |

ONNX exact-span result:

| Metric | Value | Required |
|---|---:|---:|
| Exact-span precision | 0.0806 | n/a |
| Exact-span recall | 0.1451 | 0.9000 |
| Exact-span F1 | 0.1036 | 0.8500 |
| `PERSON` recall | 0.1633 | 0.9000 |
| `LOCATION` recall | 0.1561 | 0.8500 |
| `ORG` recall | 0.0504 | 0.8500 |
| p95 model latency | 5.887 ms | n/a |
| Cold-load time | 82.168 ms | n/a |

Interpretation: the compact ONNX model does not generalize to this real
PIIBench held-out slice. The model must be retrained or replaced before any
market-ready privacy claim.

## Larger PIIBench Mixed Retraining Attempt

Candidate artifact: `models/veilstream-browser/onnx-piibench-mixed-10000/model.int8.onnx`

Training data:

- `data/veilstream/external/piibench-compact-train-10000.jsonl`
- `data/veilstream/generated/ner-train.generated.jsonl`

Validation calibration:

- `data/veilstream/external/piibench-clean-validation-2000-normalized.jsonl`
- Selected thresholds: `PERSON=0.90`, `LOCATION=0.00`, `ORG=0.40`
- Validation gate passed: `false`

Held-out external test:

| Metric | Value | Required |
|---|---:|---:|
| Rows | 2,000 | n/a |
| Semantic entities | 1,741 | n/a |
| Exact-span precision | 0.2196 | n/a |
| Exact-span recall | 0.5055 | 0.9000 |
| Exact-span F1 | 0.3062 | 0.8500 |
| `PERSON` recall | 0.5274 | 0.9000 |
| `LOCATION` recall | 0.4829 | 0.8500 |
| `ORG` recall | 0.5057 | 0.8500 |
| False-positive entities | 3,127 | n/a |
| p95 model latency | 5.578 ms | n/a |
| Cold-load time | 80.621 ms | n/a |
| Model bytes | 11,298,751 | < 16 MiB |

Interpretation: the larger PIIBench mixed run materially improves recall over
the public developer-preview model, but exact-span quality remains far below the
release gate and false positives remain too high. This candidate was rejected
and was not packaged.

## Browser Privacy Evaluation

Source: `data/veilstream/generated/browser-privacy-eval-report.json`

This covers the default local browser privacy lane. Structured PII is measured
separately from semantic entities.

| Metric | Value |
|---|---:|
| Cases | 600 |
| Expected redactions | 2,100 |
| Redacted | 1,679 |
| Overall recall | 0.7995 |
| Structured expected redactions | 750 |
| Structured redacted | 750 |
| Structured recall | 1.000 |
| Semantic expected redactions | 1,350 |
| Semantic redacted | 929 |
| Semantic recall | 0.6881 |
| False-positive case rate | 0.000 |

Interpretation: structured PII is strong in the local browser lane. Semantic
recall in the regex/local-heuristic lane is not enough for strong privacy
claims. The advanced ONNX/WASM model is the intended path for semantic
`PERSON`, `LOCATION`, and `ORG` detection, but the current model fails the
external benchmark.

### Structured PII on held-out public rows (2026-11-24)

The generated corpus above shares its value formats with the patterns, so its 1.000
structured recall overstated real coverage. On 4,000 held-out Nemotron-PII and Gretel
rows (8,212 values; build and run steps in `docs/veilstream-eval-corpus.md`), strict
recall of the `regex` preset (every letter and digit of a value redacted):

| Label | Values | Before | After |
|---|---:|---:|---:|
| `ACCOUNT_NUMBER` | 552 | 0.319 | 0.935 |
| `ADDRESS` | 853 | 0.301 | 0.786 |
| `CREDIT_CARD` | 581 | 0.991 | 0.991 |
| `DATE` (date of birth) | 1,136 | 1.000 | 1.000 |
| `EMAIL` | 1,808 | 0.993 | 0.993 |
| `IP_ADDRESS` | 493 | 0.779 | 0.974 |
| `PHONE` | 1,082 | 0.683 | 0.990 |
| `SSN` | 608 | 0.816 | 0.984 |
| `URL` | 1,099 | 0.998 | 0.998 |
| All | 8,212 | 0.811 | 0.967 |

What changed in `detector.ts`: values after a cue word ("Account Number:", "SSNs …, …",
"contact our support team at …"), international and national phone formats, IPv6, UK
National Insurance numbers, IBANs with spaces (and no more matches on lowercase tokens such
as `Ed25519` or base64 strings), and more street formats. The email pattern no longer
rescans long runs without an `@`: a 100,000-character token took about 24 s on the
old pattern and takes milliseconds now.

False-positive checks: on this repository's `src/`, account-number spans fell from 127
(key names and base64 strings) to 0; address spans in 1,817 Few-NERD sentences went
from 5 to 7, both new ones real street addresses ("127 West 46th Street", "3, Rue Royale").
`ADDRESS` stays the weakest label: most remaining misses are names without a number,
venue names, and formats such as "Calle 50, 120".

### French and European formats (2026-11-24)

French text was not measured before. The French ("France") test rows of Gretel's synthetic
PII finance multilingual set (Apache-2.0; 257 documents, 497 covered values; build with
`--language France`) gave, before and after French cue words, Québec and French address
formats, UK postcodes and more European street formats:

| Label | Values | Before | After |
|---|---:|---:|---:|
| `ACCOUNT_NUMBER` | 16 | 0.688 | 0.688 |
| `ADDRESS` | 274 | 0.150 | 0.715 |
| `CREDIT_CARD` | 4 | 1.000 | 1.000 |
| `DATE` (date of birth) | 15 | 0.867 | 0.867 |
| `EMAIL` | 83 | 0.940 | 0.940 |
| `IP_ADDRESS` | 14 | 1.000 | 1.000 |
| `PHONE` | 79 | 0.962 | 0.962 |
| `SSN` | 12 | 0.667 | 0.667 |
| All | 497 | 0.493 | 0.805 |

The English set above moved from 0.967 to 0.968 (`ADDRESS` 0.786 to 0.798) with the same
unsupported spans (273) and the same spans on Few-NERD, `docs/` and `src/`. New
"unsupported" spans in the French rows are real values its labels leave out ("Numéro de
compte : 123456789", "12 Rue de la République" in a CSV row). Remaining French-set address
misses are mostly the generator's own habits (a house number before Spanish and Italian
street names, "[ADRESSE]" placeholders) rather than real conventions. Bank transit numbers,
"-pad" and a bare "-ring" stay out on purpose: "transit 50000 riders", "Launchpad 2" and
"During 2020" would trip in English text.

### Real business email (private set, 2026-11-24)

Two private sets of 500 real business emails each (half French, half English; subject plus the
first ~230 characters of the body; 1,341 and 1,272 hand-labelled values) were scored for what
leaks: a value counts as hidden only when every letter and digit of it is inside a redaction
span. The sets stay on the owner's disk and are never committed or trained on. Set A was used to
find the error types; set B was not looked at until the changes were made. Set B, with
0.4.0-rc.1 and the pattern lane combined exactly as `AdvancedLocalPiiDetector` ships them:

| | Hidden | French | English | Organisations | People | Places | Extra redaction |
|---|---:|---:|---:|---:|---:|---:|---:|
| Before | 0.498 | 0.380 | 0.656 | 0.299 | 0.743 | 0.367 | 2.8% |
| + syndicate and legal-suffix rules | 0.657 | 0.585 | 0.754 | 0.640 | 0.743 | 0.367 | 3.0% |
| + known terms, full names only | 0.748 | 0.696 | 0.819 | 0.743 | 0.794 | 0.745 | 3.2% |
| + known terms with single-word names | 0.810 | 0.772 | 0.861 | 0.827 | 0.869 | 0.755 | 4.4% |
| + greeting names, upper-case street types (no terms) | 0.676 | 0.618 | 0.754 | 0.640 | 0.806 | 0.367 | 3.0% |
| same, with known terms | 0.820 | 0.789 | 0.861 | 0.827 | 0.900 | 0.755 | 4.4% |
| + Québec streets without a type ("1234 Sherbrooke Est") (no terms) | 0.686 | 0.628 | 0.763 | 0.640 | 0.809 | 0.367 | 3.0% |
| same, with known terms | 0.829 | 0.798 | 0.871 | 0.827 | 0.900 | 0.755 | 4.4% |
| + built-in place names (no terms) | 0.705 | 0.661 | 0.765 | 0.640 | 0.809 | 0.602 | 3.1% |
| same, with known terms | 0.847 | 0.828 | 0.872 | 0.827 | 0.900 | 0.980 | 4.4% |
| same, scored with the offset fix below (no terms) | 0.708 | 0.662 | 0.771 | 0.644 | 0.811 | 0.602 | 3.0% |
| + organisation cues, invoice vendors, built-in organisation names (no terms) | 0.748 | 0.721 | 0.784 | 0.728 | 0.811 | 0.602 | 3.1% |
| same, with known terms | 0.865 | 0.860 | 0.871 | 0.862 | 0.903 | 0.980 | 4.4% |
| + trade-word organisation names, titles, mentions, initials, sign-offs (no terms) | 0.796 | 0.789 | 0.806 | 0.817 | 0.837 | 0.602 | 3.1% |
| same, with known terms | 0.872 | 0.874 | 0.869 | 0.871 | 0.914 | 0.980 | 4.5% |

Offset note (2026-11-25): the pattern lane reports JavaScript (UTF-16) string indices and the
labels use code points, so in the 14 set B emails that contain an emoji a span after it was scored
one character late. The rows above were scored before the scorer converted offsets; with the
conversion they are up to 0.003 higher (for example 0.705 -> 0.708, and 0.847 with known terms).
The public structured benchmarks have no such characters and are unaffected.

"Extra redaction" is the share of letters and digits redacted outside any labelled value. Known
terms came from the mail system's own records (contacts, sender names, building names), not from
the test labels. A placeholder left by an earlier redaction inside a labelled value
("[REDACTED_POSTAL]") is not counted as leaked; the rows above use that rule. The 8-layer
0.5.0-rc.1 scores within 0.01 of 0.4.0-rc.1 on these sets. Still weak:
street addresses (0.62 hidden on set B) and account numbers (0.25 of 16).

The place names are a list written for this package (Québec municipalities, regions and
neighbourhoods; Canadian provinces and cities; countries; US states; large cities abroad), matched
without accents, with "St"/"Ste" read as "Saint"/"Sainte", only where the list's capitals are
kept and never inside a longer hyphenated name ("Hydro-Québec"). Every span the lane found before
is still found. On the public benchmarks strict recall is unchanged (English 0.969, French
0.835); the new spans there are real places those sets do not label ("Paris", "France",
"Madrid"), so unsupported spans rose from 285 to 307 (English) and 211 to 300 (French). Set A
missed places were mostly a residence name, which belongs in the caller's known terms.

Offsets: the pattern lane reports JavaScript (UTF-16) string indices and the labels use code
points, so a span after an emoji used to be scored one character late (14 of set B's 500 emails
have such characters). The scorer now converts; the last three rows use it.

Organisations were the largest group of leaked values on set A (182 of 655 not hidden with
0.6.0-rc.1). Three rules, chosen on set A and then checked once on set B:

- a name after words that introduce an organisation ("de la part de", "au nom de", "chez",
  "présidente de", "paiement à/pour", "Facture 123 de", "Relevé de compte de", "auprès de",
  "on behalf of", "Someone at", "works at", "payment to", "invoice from", "CEO of"), over
  capitalised words only;
- the vendor printed on the line under an invoice number ("INVOICE Nº 1234", "FACTURE
  AB0012345");
- a list of 112 organisation names written for this package (`organisation-names.ts`: banks,
  telecoms, utilities, government bodies, couriers, retailers, insurers, airlines), matched
  like the place names (`name-list.ts`, shared by both lists). Product and software names
  ("QuickBooks", "Interac", "Instagram", "Google") stay out: the labelling rules do not count
  them, and on set A they matched 54 times outside any labelled value and never inside one.
  "UPS" and a bare "TD" stay out too (a backup power supply, an HTML table cell).

With 0.6.0-rc.1 (`outsideLogitBias` 1, through the browser loader) the pattern lane change moves:

| | Hidden | French | English | Organisations | People | Places | Extra redaction |
|---|---:|---:|---:|---:|---:|---:|---:|
| Set A, place names | 0.784 | 0.750 | 0.825 | 0.722 | 0.877 | 0.831 | 3.2% |
| Set A, + organisation rules | 0.827 | 0.812 | 0.845 | 0.809 | 0.877 | 0.831 | 3.3% |
| Set B, place names | 0.778 | 0.750 | 0.817 | 0.739 | 0.891 | 0.663 | 3.4% |
| Set B, + organisation rules | 0.811 | 0.800 | 0.824 | 0.808 | 0.891 | 0.663 | 3.4% |
| Set B, place names, with known terms | 0.875 | 0.862 | 0.893 | 0.866 | 0.937 | 0.990 | 4.7% |
| Set B, + organisation rules, with known terms | 0.891 | 0.888 | 0.895 | 0.899 | 0.937 | 0.990 | 4.7% |
| Set A, + trade words and person rules | 0.860 | 0.859 | 0.861 | 0.866 | 0.895 | 0.831 | 3.3% |
| Set B, + trade words and person rules | 0.831 | 0.832 | 0.830 | 0.850 | 0.894 | 0.663 | 3.5% |
| Set B, + trade words and person rules, with known terms | 0.892 | 0.892 | 0.893 | 0.903 | 0.937 | 0.990 | 4.7% |
| Set A, + masked and client account numbers | 0.864 | 0.867 | 0.861 | 0.866 | 0.895 | 0.831 | 3.3% |
| **Set B, + masked and client account numbers** | **0.834** | **0.837** | **0.830** | **0.850** | **0.894** | **0.663** | **3.5%** |
| **same, with known terms** | **0.895** | **0.897** | **0.893** | **0.903** | **0.937** | **0.990** | **4.7%** |
| same, no terms, `outsideLogitBias` 2 | 0.855 | 0.856 | 0.854 | 0.876 | 0.920 | 0.663 | 4.4% |

GLiNER-PII (DeBERTa base, server-size) hides 0.866 of set B at cutoff 0.3 with 4.2% extra
redaction. Simulated rules left out: any CamelCase word ("ToitPro"; +0.006 hidden for
+0.38 points of extra redaction on set A, mostly product names and random tokens) and a bare
"with" cue (more product names than organisations). On the public benchmarks strict recall is
unchanged (English 0.969, French 0.835); unsupported spans rose from 307 to 312 (English) and
300 to 304 (French), ORG spans on Few-NERD negative sentences from 13 to 27 (real organisations
those rows do not label) and in this repository's `src/` from 6 to 10 (company names in IP
lookup fixtures).

A second round, also chosen on set A and checked once on set B:

- a Québec business name led by a French trade word ("Gestion Tremblay", "Plomberie Rapide
  Laval", "Protection incendie Boréal", "Les Entreprises Gagnon") or ended by one ("Tremblay
  Immobilier", "Lavage Boréal Environnement", "Nordik Gestion"). English words that also lead
  or end title-case headings ("Construction Contract", "Product Design", "Quality Assurance",
  "Marketing Solutions") are left out, as are a leading job title or determiner ("Votre
  Courtier Immobilier");
- a name after a title, the title left out ("M. Gagnon", "Mme Roy", "Monsieur", "Dr."), after
  "@" in a message (not a handle such as "@AthleticaUSA"), with an initial ("P. Lavoie"; not at
  a line start, where "I. Résumé" numbers an outline, not after a coordinate or inside a code),
  and on its own line under a sign-off ("Bonne journée,\nSophie Lambert"; not "Your Fitness
  Coach" or "L'équipe ...").

Most of the gain without known terms comes from one name: the mailbox's own management company
is a "Gestion ..." name, in about one email in five (164 of set A's 1,341 labelled values,
144 of set B's 1,272). With known terms, which hold
that name already, set B moves only from 0.891 to 0.892. On the public benchmarks strict recall
is unchanged; unsupported spans rose from 312 to 324 (English) and 304 to 319 (French), nearly
all real names those sets do not label ("Dr. Smith", "Mr. Kim", the name under "Sincerely,");
on Few-NERD negative sentences PERSON spans rose from 80 to 107 (initials of real people,
"R. Becher"), in `docs/` from 3 to 6 and in `src/` not at all.

Account numbers: the visible end of a masked number ("******829", "XXXX-1234") and a client or
customer number after its cue ("Numéro de client : 11XXXX878", "Customer number: 4471029"; the
labelling rules count client numbers as account numbers). Account values fully inside a pattern
span rose from 4 to 10 of 11 on set A and from 4 to 8 of 16 on set B. On the public benchmark the
new spans are customer IDs ("Customer ID CUS092347") and a masked card ending; strict recall is
unchanged.

At `outsideLogitBias` 2 (a manifest setting, no new model), VeilStream with this pattern lane
hides 0.855 of set B at 4.4% extra redaction, against GLiNER-PII's 0.866 at 4.2%.

## Browser Performance Evaluation

Source: `data/veilstream/generated/browser-performance-report.json`

| Metric | Value |
|---|---:|
| Preset | `local-heuristic` |
| Cases | 600 |
| Iterations | 1 |
| Cold-load time | 0.109 ms |
| Median latency | 0.032 ms |
| p95 latency | 0.071 ms |
| p99 latency | 0.145 ms |
| Max latency | 0.547 ms |
| Estimated low-end p95 | 0.284 ms |
| Estimated low-end multiplier | 4x |

Interpretation: the default local-heuristic lane is fast. Browser ONNX/WASM
performance still needs direct browser-device measurement before market-ready
claims.

## False-Positive Review

Source: `data/veilstream/generated/false-positive-review-report.json`

| Metric | Value |
|---|---:|
| Review items | 1,949 |
| Reviewed | 1,949 |
| Review coverage | 1.000 |
| False-positive rate | 0.000 |

Interpretation: this is a local dry-run review generated from privacy-safe trust
receipt metadata. It proves the review workflow mechanics, not customer pilot
false-positive performance. Replace it with design-partner reviewer verdicts
before making production claims.

## Market Readiness

Passed gates:

- Generated-corpus ONNX exact-span F1 >= 0.90.
- Generated-corpus ONNX exact-span recall >= 0.95.
- Generated-corpus `PERSON`, `LOCATION`, and `ORG` recall gates.
- Quantized model size under 16 MiB.
- Browser p95, low-end p95, and cold-load gates for the current browser lane.
- Browser structured PII recall >= 0.99.
- Browser false-positive case rate <= 0.01.
- External PIIBench normalization coverage exists.
- Local dry-run false-positive review mechanics pass.

Failed gates:

- External PIIBench exact-span F1 is 0.1036; required 0.85.
- External PIIBench exact-span recall is 0.1451; required 0.90.
- External PIIBench per-label recall fails for `PERSON`, `LOCATION`, and `ORG`.
- Larger class-balanced PIIBench mixed retraining still fails: exact-span F1 is
  0.3062 and exact-span recall is 0.5055 on the 2,000-row held-out test split.

## Release Guidance

Release as **developer preview** only.

Safe public claim:

> VeilStream runs local PII detection in the browser so teams can redact or
> pseudonymize sensitive text before sending it to Sentinel or an upstream AI API.

Avoid these claims:

- "Guaranteed PII removal."
- "Fully protects citizen privacy."
- "Production-certified for regulated workloads."
- "External benchmark validated."
- "Market-ready PII model."

## Next Evaluation Work

1. Retrain or replace the compact ONNX model using PIIBench-style external data.
2. Re-run exact-span external eval on held-out PIIBench rows not used in training.
3. Add multilingual and government-service benchmark slices.
4. Measure ONNX/WASM p95 and cold-load in real browsers, including low-end devices.
5. Replace dry-run review data with design-partner pilot reviewer verdicts.
6. Publish false-positive and false-negative examples without raw PII.
