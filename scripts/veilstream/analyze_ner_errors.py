#!/usr/bin/env python3
"""Bucket exact-span VeilStream ONNX NER failures for data/model improvement.

The normal evaluator answers "did this model pass the release gate?" This script
answers "what kind of failures are blocking the gate?" and emits a curation
queue that can be reviewed, teacher-labeled, or converted into hard-negative
training data.
"""

from __future__ import annotations

import argparse
import json
import re
import statistics
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

import numpy as np
import onnxruntime as ort
from transformers import AutoTokenizer

from eval_ner_model import (
    Entity,
    decode_entities,
    load_eval,
    load_labels,
    load_thresholds,
    metric_triplet,
    normalize_entity,
    parse_threshold_pair,
    span_key,
)


GENERIC_FALSE_POSITIVE_TERMS = {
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
    "foundation",
    "for",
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

TOKEN_STRIP_RE = re.compile(r"^[\W_]+$", re.UNICODE)
SPACE_RE = re.compile(r"\s+")

Failure = Dict[str, Any]


def normalize_surface(value: Any) -> str:
    return SPACE_RE.sub(" ", str(value or "")).strip().casefold()


def entity_payload(entity: Optional[Entity], *, include_text: bool) -> Optional[Dict[str, Any]]:
    if entity is None:
        return None
    payload = {
        "label": str(entity["label"]),
        "start": int(entity["start"]),
        "end": int(entity["end"]),
    }
    if include_text:
        payload["text"] = str(entity["text"])
    if "confidence" in entity:
        payload["confidence"] = float(entity["confidence"])
    if "minTokenConfidence" in entity:
        payload["minTokenConfidence"] = float(entity["minTokenConfidence"])
    return payload


def overlaps(left: Entity, right: Entity) -> bool:
    return max(int(left["start"]), int(right["start"])) < min(
        int(left["end"]),
        int(right["end"]),
    )


def overlap_length(left: Entity, right: Entity) -> int:
    return max(
        0,
        min(int(left["end"]), int(right["end"]))
        - max(int(left["start"]), int(right["start"])),
    )


def best_overlap(entity: Entity, candidates: Iterable[Entity]) -> Optional[Entity]:
    overlapping = [candidate for candidate in candidates if overlaps(entity, candidate)]
    if not overlapping:
        return None
    return max(overlapping, key=lambda candidate: overlap_length(entity, candidate))


def same_label(left: Entity, right: Entity) -> bool:
    return str(left["label"]) == str(right["label"])


def same_text(left: Entity, right: Entity) -> bool:
    return normalize_surface(left["text"]) == normalize_surface(right["text"])


def boundary_bucket(expected: Entity, predicted: Entity) -> str:
    expected_start = int(expected["start"])
    expected_end = int(expected["end"])
    predicted_start = int(predicted["start"])
    predicted_end = int(predicted["end"])

    if predicted_start <= expected_start and predicted_end >= expected_end:
        return "boundary_too_wide"
    if predicted_start >= expected_start and predicted_end <= expected_end:
        return "boundary_too_narrow"
    return "partial_span"


def is_punctuation_only(entity: Entity) -> bool:
    text = str(entity["text"]).strip()
    return bool(text) and TOKEN_STRIP_RE.fullmatch(text) is not None


def is_generic_false_positive(entity: Entity) -> bool:
    text = normalize_surface(entity["text"])
    return text in GENERIC_FALSE_POSITIVE_TERMS


def context_window(text: str, expected: Optional[Entity], predicted: Optional[Entity], width: int) -> str:
    spans = [entity for entity in (expected, predicted) if entity is not None]
    if not spans:
        return text[: width * 2]
    start = max(0, min(int(entity["start"]) for entity in spans) - width)
    end = min(len(text), max(int(entity["end"]) for entity in spans) + width)
    return text[start:end]


def guidance_for(bucket: str, label: Optional[str]) -> str:
    label_hint = f" for {label}" if label else ""
    guidance = {
        "missed_entity": f"Add clean exact-span examples{label_hint} in this domain and run teacher-label agreement.",
        "wrong_label": "Check label normalization and add contrastive examples where the same surface could be another label.",
        "boundary_too_wide": "Add exact-boundary examples and consider span-boundary decoding or trimming post-processing.",
        "boundary_too_narrow": "Add full-entity span examples and penalize partial-token/entity fragments in validation.",
        "partial_span": "Add boundary-focused examples and inspect tokenization offsets around this phrase.",
        "punctuation_only_span": "Reject punctuation-only spans in post-processing and add punctuation hard negatives.",
        "generic_word_false_positive": "Add hard negatives for generic business/service words and review any route-specific allowlist.",
        "same_text_wrong_position": "Inspect duplicate surfaces and make sure labels are anchored to the correct occurrence.",
        "false_positive": "Add this as a hard negative or require higher confidence for this label/route.",
    }
    return guidance.get(bucket, "Review this failure and decide whether it is a label, data, or model issue.")


def add_failure(
    failures: List[Failure],
    *,
    row: Dict[str, Any],
    side: str,
    bucket: str,
    expected: Optional[Entity],
    predicted: Optional[Entity],
    context_chars: int,
    include_text: bool,
    include_context: bool,
    include_entity_text: bool,
) -> None:
    text = str(row.get("text", ""))
    label = str((expected or predicted or {}).get("label", ""))
    failure: Failure = {
        "id": f"{row.get('id', 'row')}-{len(failures) + 1}",
        "rowId": row.get("id"),
        "source": row.get("source"),
        "locale": row.get("locale"),
        "domain": row.get("domain"),
        "route": row.get("route"),
        "side": side,
        "bucket": bucket,
        "label": label or None,
        "expected": entity_payload(expected, include_text=include_entity_text),
        "predicted": entity_payload(predicted, include_text=include_entity_text),
        "guidance": guidance_for(bucket, label or None),
    }
    if include_context:
        failure["context"] = context_window(text, expected, predicted, context_chars)
    if include_text:
        failure["text"] = text
    failures.append(failure)


def classify_unmatched_expected(
    expected: Entity,
    unmatched_predicted: List[Entity],
) -> Tuple[str, Optional[Entity]]:
    same_label_overlap = [
        prediction
        for prediction in unmatched_predicted
        if same_label(expected, prediction) and overlaps(expected, prediction)
    ]
    if same_label_overlap:
        prediction = best_overlap(expected, same_label_overlap)
        if prediction is not None:
            return boundary_bucket(expected, prediction), prediction

    overlapping = [prediction for prediction in unmatched_predicted if overlaps(expected, prediction)]
    if overlapping:
        return "wrong_label", best_overlap(expected, overlapping)

    same_text_elsewhere = [
        prediction
        for prediction in unmatched_predicted
        if same_label(expected, prediction) and same_text(expected, prediction)
    ]
    if same_text_elsewhere:
        return "same_text_wrong_position", same_text_elsewhere[0]

    return "missed_entity", None


def classify_unmatched_predicted(
    predicted: Entity,
    unmatched_expected: List[Entity],
) -> Tuple[str, Optional[Entity]]:
    same_label_overlap = [
        expected
        for expected in unmatched_expected
        if same_label(expected, predicted) and overlaps(expected, predicted)
    ]
    if same_label_overlap:
        expected = best_overlap(predicted, same_label_overlap)
        if expected is not None:
            return boundary_bucket(expected, predicted), expected

    overlapping = [expected for expected in unmatched_expected if overlaps(expected, predicted)]
    if overlapping:
        return "wrong_label", best_overlap(predicted, overlapping)

    same_text_elsewhere = [
        expected
        for expected in unmatched_expected
        if same_label(expected, predicted) and same_text(expected, predicted)
    ]
    if same_text_elsewhere:
        return "same_text_wrong_position", same_text_elsewhere[0]

    if is_punctuation_only(predicted):
        return "punctuation_only_span", None

    if is_generic_false_positive(predicted):
        return "generic_word_false_positive", None

    return "false_positive", None


def p95(values: List[float]) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    return ordered[min(len(ordered) - 1, int(len(ordered) * 0.95))]


def predict_rows(args: argparse.Namespace, thresholds: Dict[str, float]) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    started = time.perf_counter()
    tokenizer = AutoTokenizer.from_pretrained(args.tokenizer_dir, use_fast=True)
    session = ort.InferenceSession(str(args.onnx), providers=["CPUExecutionProvider"])
    id2label = load_labels(Path(args.tokenizer_dir))
    input_names = {item.name for item in session.get_inputs()}
    rows = load_eval(Path(args.eval_jsonl))
    latencies: List[float] = []
    predicted_rows: List[Dict[str, Any]] = []

    for row in rows:
        text = str(row["text"])
        encoded = tokenizer(
            text,
            return_tensors="np",
            return_offsets_mapping=True,
            truncation=True,
            max_length=args.max_length,
        )
        feeds = {
            name: encoded[name]
            for name in input_names
            if name in encoded and name != "offset_mapping"
        }
        inference_started = time.perf_counter()
        logits = session.run(None, feeds)[0]
        latencies.append((time.perf_counter() - inference_started) * 1000)
        expected = [
            entity
            for entity in (
                normalize_entity(text, item)
                for item in row.get("entities", [])
            )
            if entity is not None
        ]
        predicted = decode_entities(text, encoded, np.asarray(logits), id2label, thresholds)
        predicted_rows.append(
            {
                "row": row,
                "expected": expected,
                "predicted": predicted,
            },
        )

    stats = {
        "rows": len(predicted_rows),
        "coldLoadAndInferenceMs": (time.perf_counter() - started) * 1000,
        "inferenceMedianMs": statistics.median(latencies) if latencies else 0.0,
        "inferenceP95Ms": p95(latencies),
    }
    return predicted_rows, stats


def summarize_failures(
    predicted_rows: List[Dict[str, Any]],
    *,
    context_chars: int,
    include_text: bool,
    include_context: bool,
    include_entity_text: bool,
    max_examples_per_bucket: int,
) -> Dict[str, Any]:
    bucket_counts: Counter[str] = Counter()
    by_label: Dict[str, Counter[str]] = defaultdict(Counter)
    examples: Dict[str, List[Failure]] = defaultdict(list)
    failures: List[Failure] = []
    expected_total = 0
    predicted_total = 0
    exact_matched_total = 0
    false_positive_total = 0
    per_label_counts: Dict[str, Counter[str]] = defaultdict(Counter)
    generic_false_positive_terms: Counter[str] = Counter()

    for item in predicted_rows:
        row = item["row"]
        expected: List[Entity] = item["expected"]
        predicted: List[Entity] = item["predicted"]
        expected_total += len(expected)
        predicted_total += len(predicted)

        expected_keys = {span_key(entity) for entity in expected}
        predicted_keys = {span_key(entity) for entity in predicted}
        matched_keys = expected_keys & predicted_keys
        exact_matched_total += len(matched_keys)

        unmatched_expected = [entity for entity in expected if span_key(entity) not in matched_keys]
        unmatched_predicted = [entity for entity in predicted if span_key(entity) not in matched_keys]
        false_positive_total += len(unmatched_predicted)

        for label in {str(entity["label"]) for entity in expected + predicted}:
            label_expected = [entity for entity in expected if entity["label"] == label]
            label_predicted = [entity for entity in predicted if entity["label"] == label]
            label_expected_keys = {span_key(entity) for entity in label_expected}
            label_predicted_keys = {span_key(entity) for entity in label_predicted}
            counts = per_label_counts[label]
            counts["expected"] += len(label_expected)
            counts["predicted"] += len(label_predicted)
            counts["exactMatched"] += len(label_expected_keys & label_predicted_keys)

        for entity in unmatched_expected:
            bucket, paired_prediction = classify_unmatched_expected(entity, unmatched_predicted)
            add_failure(
                failures,
                row=row,
                side="expected",
                bucket=bucket,
                expected=entity,
                predicted=paired_prediction,
                context_chars=context_chars,
                include_text=include_text,
                include_context=include_context,
                include_entity_text=include_entity_text,
            )

        for entity in unmatched_predicted:
            bucket, paired_expected = classify_unmatched_predicted(entity, unmatched_expected)
            if bucket == "generic_word_false_positive":
                generic_false_positive_terms[normalize_surface(entity["text"])] += 1
            add_failure(
                failures,
                row=row,
                side="predicted",
                bucket=bucket,
                expected=paired_expected,
                predicted=entity,
                context_chars=context_chars,
                include_text=include_text,
                include_context=include_context,
                include_entity_text=include_entity_text,
            )

    for failure in failures:
        bucket = str(failure["bucket"])
        label = str(failure.get("label") or "unknown")
        bucket_counts[bucket] += 1
        by_label[label][bucket] += 1
        if len(examples[bucket]) < max_examples_per_bucket:
            examples[bucket].append(failure)

    exact_metrics = metric_triplet(exact_matched_total, expected_total, predicted_total)
    label_metrics = {}
    for label, counts in sorted(per_label_counts.items()):
        label_metrics[label] = {
            "expected": counts["expected"],
            "predicted": counts["predicted"],
            "exactMatched": counts["exactMatched"],
            **metric_triplet(counts["exactMatched"], counts["expected"], counts["predicted"]),
        }

    return {
        "summary": {
            "expectedEntities": expected_total,
            "predictedEntities": predicted_total,
            "exactMatchedEntities": exact_matched_total,
            "falsePositiveEntities": false_positive_total,
            "exactSpanPrecision": exact_metrics["precision"],
            "exactSpanRecall": exact_metrics["recall"],
            "exactSpanF1": exact_metrics["f1"],
            "failureRows": len(failures),
        },
        "bucketCounts": dict(bucket_counts.most_common()),
        "bucketCountsByLabel": {
            label: dict(counts.most_common())
            for label, counts in sorted(by_label.items())
        },
        "byLabel": label_metrics,
        "topGenericFalsePositiveTerms": generic_false_positive_terms.most_common(25),
        "examples": dict(examples),
        "failures": failures,
    }


def write_jsonl(path: Path, rows: Iterable[Dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--onnx", required=True)
    parser.add_argument("--tokenizer-dir", required=True)
    parser.add_argument("--eval-jsonl", required=True)
    parser.add_argument("--report", required=True)
    parser.add_argument("--review-queue", required=True)
    parser.add_argument("--manifest", default="")
    parser.add_argument("--thresholds-json", default="")
    parser.add_argument("--threshold", action="append", type=parse_threshold_pair, default=[])
    parser.add_argument("--max-length", type=int, default=160)
    parser.add_argument("--context-chars", type=int, default=96)
    parser.add_argument("--max-examples-per-bucket", type=int, default=12)
    parser.add_argument(
        "--include-text",
        action="store_true",
        help="Include full benchmark text in the review queue. Keep off for privacy-sensitive pilot data.",
    )
    parser.add_argument(
        "--omit-context",
        action="store_true",
        help="Omit local context snippets from the review queue for privacy-sensitive data.",
    )
    parser.add_argument(
        "--omit-entity-text",
        action="store_true",
        help="Omit entity surface strings from expected/predicted payloads.",
    )
    parser.add_argument(
        "--privacy-safe-review",
        action="store_true",
        help="Omit full text, context snippets, and entity surface strings from the review queue.",
    )
    args = parser.parse_args()

    if args.privacy_safe_review and args.include_text:
        parser.error("--privacy-safe-review cannot be combined with --include-text")

    thresholds = load_thresholds(args)
    predicted_rows, runtime_stats = predict_rows(args, thresholds)
    analysis = summarize_failures(
        predicted_rows,
        context_chars=args.context_chars,
        include_text=args.include_text and not args.privacy_safe_review,
        include_context=not args.omit_context and not args.privacy_safe_review,
        include_entity_text=not args.omit_entity_text and not args.privacy_safe_review,
        max_examples_per_bucket=args.max_examples_per_bucket,
    )

    report = {
        "labelNormalization": "piibench-style-canonical-v1",
        "analysisKind": "exact-span-error-buckets-v1",
        "onnx": args.onnx,
        "tokenizerDir": args.tokenizer_dir,
        "evalJsonl": args.eval_jsonl,
        "thresholds": thresholds,
        "runtime": runtime_stats,
        "summary": analysis["summary"],
        "bucketCounts": analysis["bucketCounts"],
        "bucketCountsByLabel": analysis["bucketCountsByLabel"],
        "byLabel": analysis["byLabel"],
        "topGenericFalsePositiveTerms": analysis["topGenericFalsePositiveTerms"],
        "examples": analysis["examples"],
        "reviewQueue": args.review_queue,
        "nextActions": [
            "Fix punctuation-only and generic-word false positives with post-processing plus hard-negative examples.",
            "Use missed_entity and wrong_label rows as teacher-labeling jobs before adding them to training.",
            "Prioritize ORG-heavy and multilingual/government-service rows until per-label recall reaches the release gate.",
            "Calibrate thresholds on validation only, then rerun exact-span held-out eval and this analyzer.",
        ],
    }

    report_path = Path(args.report)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    write_jsonl(Path(args.review_queue), analysis["failures"])
    print(json.dumps({k: report[k] for k in ("summary", "bucketCounts", "reviewQueue")}, indent=2))


if __name__ == "__main__":
    main()
