#!/usr/bin/env python3
"""Evaluate a packaged VeilStream ONNX NER model.

The report is intentionally stricter than a text-only NER smoke test:
- labels are normalized into the VeilStream/PIIBench-style canonical set;
- per-label confidence thresholds are applied before decoding spans;
- exact character-span precision, recall, and F1 are reported per label.
"""

from __future__ import annotations

import argparse
import importlib.metadata
import json
import re
import statistics
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

import numpy as np


def version_tuple(value: str) -> Tuple[int, int, int]:
    match = re.match(r"^(\d+)(?:\.(\d+))?(?:\.(\d+))?", value)
    if not match:
        return (0, 0, 0)
    return tuple(int(part or "0") for part in match.groups())  # type: ignore[return-value]


def package_version(name: str) -> str:
    try:
        return importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError:
        return "not-installed"


def ensure_model_toolchain() -> None:
    numpy_version = np.__version__
    onnxruntime_version = package_version("onnxruntime")
    problems: List[str] = []

    if version_tuple(numpy_version) >= (2, 0, 0):
        problems.append(f"numpy is {numpy_version}; expected >=1.24,<2.0")

    if onnxruntime_version == "not-installed":
        problems.append("onnxruntime is not installed; expected >=1.18.1,<1.19.0")
    else:
        ort_version = version_tuple(onnxruntime_version)
        if ort_version < (1, 18, 1) or ort_version >= (1, 19, 0):
            problems.append(
                f"onnxruntime is {onnxruntime_version}; expected >=1.18.1,<1.19.0",
            )

    if problems:
        details = "\n  - ".join(problems)
        raise SystemExit(
            "VeilStream ONNX eval must run in the model-build environment from "
            "requirements-veilstream-model.txt.\n"
            f"  - {details}\n"
            "Create a clean venv and install the pinned toolchain before running "
            "veilstream:model:eval.",
        )


ensure_model_toolchain()
import onnxruntime as ort
from transformers import AutoTokenizer

from pii_labels import canonical_label, model_label_to_canonical, split_bio


DEFAULT_THRESHOLDS = {
    "PERSON": 0.82,
    "LOCATION": 0.90,
    "ORG": 0.92,
}

SEMANTIC_MODEL_LABELS = {"PERSON", "LOCATION", "ORG"}
SEMANTIC_GENERIC_SPANS = {
    "a",
    "administration",
    "agency",
    "an",
    "and",
    "application",
    "as",
    "at",
    "authority",
    "bank",
    "board",
    "branch",
    "building",
    "bureau",
    "case",
    "centre",
    "city",
    "clinic",
    "committee",
    "company",
    "council",
    "county",
    "court",
    "department",
    "division",
    "district",
    "dr",
    "faculty",
    "for",
    "foundation",
    "from",
    "government",
    "group",
    "hospital",
    "in",
    "institute",
    "minister",
    "ministry",
    "mr",
    "mrs",
    "ms",
    "of",
    "office",
    "on",
    "or",
    "organization",
    "patient",
    "prof",
    "program",
    "province",
    "school",
    "service",
    "services",
    "state",
    "team",
    "the",
    "to",
    "trust",
    "university",
    "with",
    "without",
}

Entity = Dict[str, Any]
SpanKey = Tuple[str, int, int]


def load_eval(path: Path) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            if line.strip():
                rows.append(json.loads(line))
    return rows


def normalize_entity(text: str, raw: Dict[str, Any]) -> Optional[Entity]:
    label = canonical_label(raw.get("label", ""))
    if label == "O":
        return None

    value = str(raw.get("text", ""))
    start = raw.get("start")
    end = raw.get("end")
    if not isinstance(start, int) or not isinstance(end, int):
        start = text.lower().find(value.lower())
        if start < 0:
            return None
        end = start + len(value)

    if start < 0 or end <= start or end > len(text):
        return None

    return {
        "label": label,
        "start": start,
        "end": end,
        "text": text[start:end],
    }


def span_key(entity: Entity) -> SpanKey:
    return (str(entity["label"]), int(entity["start"]), int(entity["end"]))


def entity_text_key(entity: Entity) -> Tuple[str, str]:
    return (str(entity["label"]), str(entity["text"]).casefold())


def softmax(row: np.ndarray) -> np.ndarray:
    shifted = row - np.max(row)
    exp = np.exp(shifted)
    total = np.sum(exp)
    if total <= 0:
        return np.zeros_like(row)
    return exp / total


def finalize_active(active: Optional[Entity]) -> Optional[Entity]:
    if not active:
        return None
    confidences = active.pop("_tokenConfidences", [])
    if confidences:
        active["confidence"] = float(sum(confidences) / len(confidences))
        active["minTokenConfidence"] = float(min(confidences))
    return active


def token_predictions(
    encoded: Any,
    logits: np.ndarray,
    id2label: Dict[int, str],
) -> List[Dict[str, Any]]:
    """Best label and its probability for each real token, with the token's word id when known."""
    token_logits = np.asarray(logits)
    if token_logits.ndim == 3:
        token_logits = token_logits[0]
    offsets = encoded["offset_mapping"][0].tolist()
    word_ids = encoded.word_ids(0) if callable(getattr(encoded, "word_ids", None)) else None

    predictions: List[Dict[str, Any]] = []
    for token_index, (start, end) in enumerate(offsets[: len(token_logits)]):
        if start == end:
            continue
        probs = softmax(token_logits[token_index])
        best = int(np.argmax(probs))
        predictions.append(
            {
                "start": int(start),
                "end": int(end),
                "bioLabel": model_label_to_canonical(id2label.get(best, "O")),
                "confidence": float(probs[best]),
                "wordId": word_ids[token_index] if word_ids is not None else None,
            }
        )
    return predictions


def word_level_predictions(predictions: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Decode whole words: a word takes its first word piece's label and confidence and spans all its pieces.

    Without word ids (wordId None) every token stays its own unit. The browser adapter
    (model-artifacts/ort-token-classification-adapter.js) decodes the same way.
    """
    words: List[Dict[str, Any]] = []
    for prediction in predictions:
        word_id = prediction.get("wordId")
        if word_id is not None and words and words[-1].get("wordId") == word_id:
            words[-1]["end"] = prediction["end"]
            continue
        words.append(dict(prediction))
    return words


def decode_predictions(
    text: str,
    predictions: Iterable[Dict[str, Any]],
    thresholds: Dict[str, float],
) -> List[Entity]:
    entities: List[Entity] = []
    active: Optional[Entity] = None

    for prediction in predictions:
        start, end = int(prediction["start"]), int(prediction["end"])
        confidence = float(prediction["confidence"])
        bio_label = str(prediction["bioLabel"])

        if bio_label == "O":
            finalized = finalize_active(active)
            if finalized:
                entities.append(finalized)
            active = None
            continue

        prefix, entity_label = split_bio(bio_label)
        threshold = thresholds.get(entity_label, 0.0)
        if confidence < threshold:
            finalized = finalize_active(active)
            if finalized:
                entities.append(finalized)
            active = None
            continue

        if prefix == "B" or not active or active["label"] != entity_label:
            finalized = finalize_active(active)
            if finalized:
                entities.append(finalized)
            active = {
                "label": entity_label,
                "start": int(start),
                "end": int(end),
                "text": text[int(start):int(end)],
                "_tokenConfidences": [confidence],
            }
        else:
            active["end"] = int(end)
            active["text"] = text[int(active["start"]):int(end)]
            active["_tokenConfidences"].append(confidence)

    finalized = finalize_active(active)
    if finalized:
        entities.append(finalized)

    return [
        entity
        for entity in (trim_entity_edges(text, entity) for entity in entities)
        if entity is not None and is_meaningful_semantic_entity(entity)
    ]


POSSESSIVE_SUFFIX = re.compile(r"(?:['’][sS]|['’])$")


def trim_entity_edges(text: str, entity: Entity) -> Optional[Entity]:
    """Drop a trailing possessive ('s, ’s or a bare apostrophe) and non-alphanumeric edges.

    The model often carries an entity over "'s" ("Lumina Credit's"); reference spans stop at
    the name. The browser adapter's decodeSpans trims the same way.
    """
    start, end = int(entity["start"]), int(entity["end"])
    suffix = POSSESSIVE_SUFFIX.search(text[start:end])
    if suffix:
        end = start + suffix.start()
    while start < end and not text[start].isalnum():
        start += 1
    while end > start and not text[end - 1].isalnum():
        end -= 1
    if end <= start:
        return None
    return {**entity, "start": start, "end": end, "text": text[start:end]}


def decode_entities(
    text: str,
    encoded: Any,
    logits: np.ndarray,
    id2label: Dict[int, str],
    thresholds: Dict[str, float],
) -> List[Entity]:
    return decode_predictions(
        text,
        word_level_predictions(token_predictions(encoded, logits, id2label)),
        thresholds,
    )


WINDOW_OVERLAP = 32


def window_starts(count: int, width: int, overlap: int) -> List[int]:
    """Start piece of each window of `width` word pieces over `count` pieces."""
    if count <= width:
        return [0]
    stride = max(1, width - overlap)
    return list(range(0, count - width, stride)) + [count - width]


def best_window(index: int, starts: List[int], width: int, count: int) -> int:
    """The window where piece `index` is farthest from a cut edge.

    The text's own ends are not cuts; ties go to the earlier window.
    """
    best, best_distance = 0, -1
    for k, start in enumerate(starts):
        if not start <= index < start + width:
            continue
        left = index - start if start > 0 else count
        right = start + width - 1 - index if start + width < count else count
        distance = min(left, right)
        if distance > best_distance:
            best, best_distance = k, distance
    return best


def merge_window_logits(windows: List[np.ndarray], starts: List[int], width: int, count: int) -> np.ndarray:
    """Logits for [CLS] + all `count` pieces + [SEP]; the special-token rows stay zero.

    windows[k] holds (tokens, labels) logits for [CLS] + the pieces from starts[k] + [SEP].
    """
    merged = np.zeros((count + 2, windows[0].shape[-1]), dtype=windows[0].dtype)
    for index in range(count):
        k = best_window(index, starts, width, count)
        merged[index + 1] = windows[k][index - starts[k] + 1]
    return merged


def model_logits(
    session: Any,
    input_names: Iterable[str],
    tokenizer: Any,
    text: str,
    max_length: int,
    overlap: int = WINDOW_OVERLAP,
) -> Tuple[Any, np.ndarray]:
    """Encode all of text; return (encoding, logits of shape (1, tokens, labels)).

    Text longer than one window is read in windows of max_length tokens that overlap by
    `overlap` word pieces, each piece keeping the window where it sits farthest from a cut.
    The browser adapter's detectInWindows (model-artifacts/ort-token-classification-adapter.js)
    reads text the same way.
    """
    encoded = tokenizer(text, return_tensors="np", return_offsets_mapping=True, verbose=False)
    ids = encoded["input_ids"][0].astype(np.int64)
    body = ids[1:-1]
    width = max_length - 2
    starts = window_starts(len(body), width, overlap)
    names = set(input_names)
    windows = []
    for start in starts:
        window = np.concatenate([ids[:1], body[start : start + width], ids[-1:]])[None]
        feeds = {
            "input_ids": window,
            "attention_mask": np.ones_like(window),
            "token_type_ids": np.zeros_like(window),
        }
        windows.append(session.run(None, {name: feeds[name] for name in feeds if name in names})[0][0])
    return encoded, merge_window_logits(windows, starts, width, len(body))[None]


def is_meaningful_semantic_entity(entity: Entity) -> bool:
    label = str(entity.get("label", "")).upper()
    text = str(entity.get("text", "")).strip()
    if not text:
        return False
    if label not in SEMANTIC_MODEL_LABELS:
        return True
    if not any(char.isalnum() for char in text):
        return False
    normalized = re.sub(r"\s+", " ", text).casefold()
    return normalized not in SEMANTIC_GENERIC_SPANS


def p95(values: List[float]) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(len(ordered) - 1, int(len(ordered) * 0.95))
    return ordered[index]


def load_labels(tokenizer_dir: Path) -> Dict[int, str]:
    labels_path = tokenizer_dir / "labels.json"
    if not labels_path.exists():
        raise SystemExit("labels.json with id2label is required")
    labels_payload = json.loads(labels_path.read_text(encoding="utf-8"))
    id2label = labels_payload.get("id2label", {})
    return {int(key): str(value) for key, value in id2label.items()}


def parse_threshold_pair(value: str) -> Tuple[str, float]:
    if "=" not in value:
        raise argparse.ArgumentTypeError("threshold must be LABEL=VALUE")
    label, raw_threshold = value.split("=", 1)
    normalized = canonical_label(label)
    threshold = float(raw_threshold)
    if threshold < 0 or threshold > 1:
        raise argparse.ArgumentTypeError("threshold must be between 0 and 1")
    return normalized, threshold


def load_thresholds(args: argparse.Namespace) -> Dict[str, float]:
    thresholds = dict(DEFAULT_THRESHOLDS)

    if args.manifest:
        manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
        for label, value in manifest.get("thresholds", {}).items():
            thresholds[canonical_label(label)] = float(value)

    if args.thresholds_json:
        payload = json.loads(Path(args.thresholds_json).read_text(encoding="utf-8"))
        for label, value in payload.items():
            thresholds[canonical_label(label)] = float(value)

    for label, value in args.threshold:
        thresholds[label] = value

    return thresholds


def metric_triplet(matched: int, expected: int, predicted: int) -> Dict[str, float]:
    precision = matched / predicted if predicted else 1.0
    recall = matched / expected if expected else 1.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {
        "precision": precision,
        "recall": recall,
        "f1": f1,
    }


def labels_from(entities: Iterable[Entity]) -> List[str]:
    return sorted({str(entity["label"]) for entity in entities})


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--onnx", default="models/veilstream-browser/onnx/model.int8.onnx")
    parser.add_argument("--tokenizer-dir", default="models/veilstream-browser/onnx")
    parser.add_argument("--eval-jsonl", default="data/veilstream/ner-eval.jsonl")
    parser.add_argument("--report", default="models/veilstream-browser/eval-report.json")
    parser.add_argument("--manifest", default="")
    parser.add_argument("--thresholds-json", default="")
    parser.add_argument("--threshold", action="append", type=parse_threshold_pair, default=[])
    parser.add_argument(
        "--eval-label",
        action="append",
        default=[],
        help="Restrict exact-span scoring to this canonical label. Repeatable.",
    )
    parser.add_argument("--iterations", type=int, default=20)
    parser.add_argument(
        "--max-length", type=int, default=160,
        help="tokens per model window; longer text is read in overlapping windows",
    )
    parser.add_argument("--min-exact-span-f1", type=float, default=0.0)
    parser.add_argument("--min-exact-span-recall", type=float, default=0.0)
    parser.add_argument("--max-false-positive-entities", type=int, default=-1)
    parser.add_argument("--max-near-misses", type=int, default=25)
    args = parser.parse_args()

    thresholds = load_thresholds(args)
    eval_labels = {canonical_label(label) for label in args.eval_label}

    cold_start = time.perf_counter()
    tokenizer = AutoTokenizer.from_pretrained(args.tokenizer_dir, use_fast=True)
    session = ort.InferenceSession(args.onnx, providers=["CPUExecutionProvider"])
    cold_load_ms = (time.perf_counter() - cold_start) * 1000
    id2label = load_labels(Path(args.tokenizer_dir))

    rows = load_eval(Path(args.eval_jsonl))
    latencies: List[float] = []
    exact_matched_total = 0
    expected_total = 0
    predicted_total = 0
    false_positive_total = 0
    near_misses: List[Dict[str, Any]] = []
    by_label: Dict[str, Dict[str, int]] = {}

    input_names = {item.name for item in session.get_inputs()}
    for _ in range(args.iterations):
        for row in rows:
            text = row["text"]
            started = time.perf_counter()
            encoded, logits = model_logits(session, input_names, tokenizer, text, args.max_length)
            latencies.append((time.perf_counter() - started) * 1000)

            expected = [
                entity
                for entity in (
                    normalize_entity(text, item)
                    for item in row.get("entities", [])
                )
                if entity is not None
                and (not eval_labels or str(entity["label"]) in eval_labels)
            ]
            predicted = [
                entity
                for entity in decode_entities(text, encoded, logits, id2label, thresholds)
                if not eval_labels or str(entity["label"]) in eval_labels
            ]

            expected_keys = {span_key(entity) for entity in expected}
            predicted_keys = {span_key(entity) for entity in predicted}
            expected_text_keys = {entity_text_key(entity) for entity in expected}

            exact_matched = len(expected_keys & predicted_keys)
            false_positives = [
                entity
                for entity in predicted
                if span_key(entity) not in expected_keys
            ]
            exact_matched_total += exact_matched
            expected_total += len(expected)
            predicted_total += len(predicted)
            false_positive_total += len(false_positives)

            all_labels = set(labels_from(expected)) | set(labels_from(predicted))
            for label in all_labels:
                label_expected = [entity for entity in expected if entity["label"] == label]
                label_predicted = [entity for entity in predicted if entity["label"] == label]
                label_expected_keys = {span_key(entity) for entity in label_expected}
                label_predicted_keys = {span_key(entity) for entity in label_predicted}
                bucket = by_label.setdefault(
                    label,
                    {"expected": 0, "predicted": 0, "exactMatched": 0, "falsePositive": 0},
                )
                bucket["expected"] += len(label_expected)
                bucket["predicted"] += len(label_predicted)
                bucket["exactMatched"] += len(label_expected_keys & label_predicted_keys)
                bucket["falsePositive"] += len(label_predicted_keys - label_expected_keys)

            if len(near_misses) < args.max_near_misses:
                for entity in false_positives:
                    if entity_text_key(entity) in expected_text_keys:
                        near_misses.append({
                            "id": row.get("id"),
                            "label": entity["label"],
                            "text": entity["text"],
                            "predictedStart": entity["start"],
                            "predictedEnd": entity["end"],
                        })

    exact_metrics = metric_triplet(exact_matched_total, expected_total, predicted_total)
    label_metrics = {
        label: {
            **counts,
            **metric_triplet(
                counts["exactMatched"],
                counts["expected"],
                counts["predicted"],
            ),
        }
        for label, counts in sorted(by_label.items())
    }

    report = {
        "labelNormalization": "piibench-style-canonical-v1",
        "thresholds": thresholds,
        "exactSpanPrecision": exact_metrics["precision"],
        "exactSpanRecall": exact_metrics["recall"],
        "exactSpanF1": exact_metrics["f1"],
        "expectedEntities": expected_total,
        "predictedEntities": predicted_total,
        "exactMatchedEntities": exact_matched_total,
        "falsePositiveEntities": false_positive_total,
        "nearMisses": near_misses,
        "byLabel": label_metrics,
        "p95LatencyMs": p95(latencies),
        "medianLatencyMs": statistics.median(latencies) if latencies else 0.0,
        "coldLoadMs": cold_load_ms,
        "modelBytes": Path(args.onnx).stat().st_size,
        "iterations": args.iterations,
        "maxLength": args.max_length,
        "windowOverlap": WINDOW_OVERLAP,
    }

    report_path = Path(args.report)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))

    if report["exactSpanF1"] < args.min_exact_span_f1:
        raise SystemExit(
            f"Exact span F1 {report['exactSpanF1']} below required {args.min_exact_span_f1}"
        )
    if report["exactSpanRecall"] < args.min_exact_span_recall:
        raise SystemExit(
            f"Exact span recall {report['exactSpanRecall']} below required {args.min_exact_span_recall}"
        )
    if (
        args.max_false_positive_entities >= 0
        and false_positive_total > args.max_false_positive_entities
    ):
        raise SystemExit(
            f"False positives {false_positive_total} above allowed {args.max_false_positive_entities}"
        )


if __name__ == "__main__":
    main()
