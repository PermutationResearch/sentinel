#!/usr/bin/env python3
"""Calibrate per-label VeilStream NER thresholds on validation data.

The browser adapter applies confidence thresholds per token before forming BIO
spans. This script mirrors that behavior, but caches model logits once so the
threshold sweep does not repeatedly run ONNX inference.
"""

from __future__ import annotations

import argparse
import itertools
import json
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Tuple

import numpy as np
import onnxruntime as ort
from transformers import AutoTokenizer

from eval_ner_model import (
    DEFAULT_THRESHOLDS,
    Entity,
    labels_from,
    is_meaningful_semantic_entity,
    load_eval,
    load_labels,
    metric_triplet,
    normalize_entity,
    softmax,
    span_key,
)
from pii_labels import model_label_to_canonical, split_bio


DEFAULT_CALIBRATION_LABELS = ("PERSON", "LOCATION", "ORG")
TokenPrediction = Dict[str, Any]
CachedRow = Dict[str, Any]


def parse_candidates(raw: str) -> List[float]:
    values = sorted({round(float(item.strip()), 4) for item in raw.split(",") if item.strip()})
    if not values:
        raise argparse.ArgumentTypeError("at least one threshold candidate is required")
    for value in values:
        if value < 0 or value > 1:
            raise argparse.ArgumentTypeError("threshold candidates must be between 0 and 1")
    return values


def calibration_labels(tokenizer_dir: Path) -> Tuple[str, ...]:
    labels: List[str] = []
    for raw_label in load_labels(tokenizer_dir).values():
        prefix, entity = split_bio(model_label_to_canonical(raw_label))
        if prefix not in {"B", "I"} or entity == "O" or entity in labels:
            continue
        labels.append(entity)
    return tuple(labels or DEFAULT_CALIBRATION_LABELS)


def cache_predictions(
    onnx_path: Path,
    tokenizer_dir: Path,
    eval_jsonl: Path,
    max_length: int,
) -> Tuple[List[CachedRow], Dict[str, Any]]:
    started = time.perf_counter()
    tokenizer = AutoTokenizer.from_pretrained(tokenizer_dir, use_fast=True)
    session = ort.InferenceSession(str(onnx_path), providers=["CPUExecutionProvider"])
    id2label = load_labels(tokenizer_dir)
    input_names = {item.name for item in session.get_inputs()}
    rows = load_eval(eval_jsonl)
    cached: List[CachedRow] = []
    inference_latencies: List[float] = []

    for row in rows:
        text = row["text"]
        encoded = tokenizer(
            text,
            return_tensors="np",
            return_offsets_mapping=True,
            truncation=True,
            max_length=max_length,
        )
        feeds = {
            name: encoded[name]
            for name in input_names
            if name in encoded and name != "offset_mapping"
        }
        inference_started = time.perf_counter()
        logits = session.run(None, feeds)[0][0]
        inference_latencies.append((time.perf_counter() - inference_started) * 1000)
        offsets = encoded["offset_mapping"][0].tolist()
        predictions: List[TokenPrediction] = []

        for token_index, (start, end) in enumerate(offsets[: len(logits)]):
            if start == end:
                continue
            probs = softmax(np.asarray(logits[token_index]))
            best = int(np.argmax(probs))
            predictions.append(
                {
                    "start": int(start),
                    "end": int(end),
                    "bioLabel": model_label_to_canonical(id2label.get(best, "O")),
                    "confidence": float(probs[best]),
                }
            )

        expected = [
            entity
            for entity in (normalize_entity(text, item) for item in row.get("entities", []))
            if entity is not None
        ]
        cached.append({"text": text, "expected": expected, "predictions": predictions})

    ordered = sorted(inference_latencies)
    p95_index = min(len(ordered) - 1, int(len(ordered) * 0.95)) if ordered else 0
    summary = {
        "rows": len(cached),
        "coldAndCacheMs": (time.perf_counter() - started) * 1000,
        "inferenceP95Ms": ordered[p95_index] if ordered else 0,
        "inferenceMedianMs": ordered[len(ordered) // 2] if ordered else 0,
    }
    return cached, summary


def finalize_active(active: Dict[str, Any] | None) -> Entity | None:
    if active is None:
        return None
    confidences = active.pop("_tokenConfidences", [])
    if confidences:
        active["confidence"] = float(sum(confidences) / len(confidences))
        active["minTokenConfidence"] = float(min(confidences))
    return active


def decode_from_predictions(
    text: str,
    predictions: Iterable[TokenPrediction],
    thresholds: Dict[str, float],
) -> List[Entity]:
    entities: List[Entity] = []
    active: Dict[str, Any] | None = None

    for prediction in predictions:
        bio_label = str(prediction["bioLabel"])
        if bio_label == "O":
            finalized = finalize_active(active)
            if finalized:
                entities.append(finalized)
            active = None
            continue

        prefix, entity_label = split_bio(bio_label)
        confidence = float(prediction["confidence"])
        if confidence < thresholds.get(entity_label, 0.0):
            finalized = finalize_active(active)
            if finalized:
                entities.append(finalized)
            active = None
            continue

        start = int(prediction["start"])
        end = int(prediction["end"])
        if prefix == "B" or not active or active["label"] != entity_label:
            finalized = finalize_active(active)
            if finalized:
                entities.append(finalized)
            active = {
                "label": entity_label,
                "start": start,
                "end": end,
                "text": text[start:end],
                "_tokenConfidences": [confidence],
            }
        else:
            active["end"] = end
            active["text"] = text[int(active["start"]) : end]
            active["_tokenConfidences"].append(confidence)

    finalized = finalize_active(active)
    if finalized:
        entities.append(finalized)
    return [entity for entity in entities if is_meaningful_semantic_entity(entity)]


def evaluate(cached: List[CachedRow], thresholds: Dict[str, float]) -> Dict[str, Any]:
    exact_matched_total = 0
    expected_total = 0
    predicted_total = 0
    by_label: Dict[str, Dict[str, int]] = {}

    for row in cached:
        text = str(row["text"])
        expected = list(row["expected"])
        predicted = decode_from_predictions(text, row["predictions"], thresholds)
        expected_keys = {span_key(entity) for entity in expected}
        predicted_keys = {span_key(entity) for entity in predicted}
        exact_matched_total += len(expected_keys & predicted_keys)
        expected_total += len(expected)
        predicted_total += len(predicted)

        for label in set(labels_from(expected)) | set(labels_from(predicted)):
            label_expected = [entity for entity in expected if entity["label"] == label]
            label_predicted = [entity for entity in predicted if entity["label"] == label]
            label_expected_keys = {span_key(entity) for entity in label_expected}
            label_predicted_keys = {span_key(entity) for entity in label_predicted}
            counts = by_label.setdefault(label, {"expected": 0, "predicted": 0, "matched": 0})
            counts["expected"] += len(label_expected)
            counts["predicted"] += len(label_predicted)
            counts["matched"] += len(label_expected_keys & label_predicted_keys)

    exact_metrics = metric_triplet(exact_matched_total, expected_total, predicted_total)
    label_metrics = {
        label: {
            **counts,
            **metric_triplet(counts["matched"], counts["expected"], counts["predicted"]),
        }
        for label, counts in sorted(by_label.items())
    }
    return {
        "thresholds": dict(thresholds),
        "exactSpanPrecision": exact_metrics["precision"],
        "exactSpanRecall": exact_metrics["recall"],
        "exactSpanF1": exact_metrics["f1"],
        "expectedEntities": expected_total,
        "predictedEntities": predicted_total,
        "exactMatchedEntities": exact_matched_total,
        "byLabel": label_metrics,
    }


def gate_satisfied(
    report: Dict[str, Any],
    min_f1: float,
    min_recall: float,
    min_label_recall: Dict[str, float],
) -> bool:
    if report["exactSpanF1"] < min_f1 or report["exactSpanRecall"] < min_recall:
        return False
    by_label = report.get("byLabel", {})
    return all(by_label.get(label, {}).get("recall", 0.0) >= floor for label, floor in min_label_recall.items())


def score(
    report: Dict[str, Any],
    min_recall: float,
    min_label_recall: Dict[str, float],
) -> float:
    recall_deficit = max(0.0, min_recall - float(report["exactSpanRecall"]))
    for label, floor in min_label_recall.items():
        recall_deficit += max(0.0, floor - float(report.get("byLabel", {}).get(label, {}).get("recall", 0.0)))
    return float(report["exactSpanF1"]) - (recall_deficit * 2.0)


def select_thresholds(
    cached: List[CachedRow],
    labels: Tuple[str, ...],
    candidates: List[float],
    min_f1: float,
    min_recall: float,
    min_label_recall: Dict[str, float],
) -> Tuple[Dict[str, Any], bool, int]:
    best_report: Dict[str, Any] | None = None
    best_gate_report: Dict[str, Any] | None = None
    candidates_tested = 0

    def consider(report: Dict[str, Any]) -> None:
        nonlocal best_report, best_gate_report, candidates_tested
        candidates_tested += 1
        if best_report is None or score(report, min_recall, min_label_recall) > score(
            best_report,
            min_recall,
            min_label_recall,
        ):
            best_report = report
        if gate_satisfied(report, min_f1, min_recall, min_label_recall):
            if best_gate_report is None or report["exactSpanF1"] > best_gate_report["exactSpanF1"]:
                best_gate_report = report

    exhaustive_limit = 20000
    if len(candidates) ** len(labels) <= exhaustive_limit:
        for values in itertools.product(candidates, repeat=len(labels)):
            thresholds = {label: value for label, value in zip(labels, values)}
            consider(evaluate(cached, thresholds))
    else:
        thresholds = {label: 0.0 for label in labels}
        consider(evaluate(cached, thresholds))
        for _ in range(3):
            changed = False
            for label in labels:
                local_best = best_report
                local_value = thresholds[label]
                for value in candidates:
                    trial = dict(thresholds)
                    trial[label] = value
                    report = evaluate(cached, trial)
                    consider(report)
                    if local_best is None or score(report, min_recall, min_label_recall) > score(
                        local_best,
                        min_recall,
                        min_label_recall,
                    ):
                        local_best = report
                        local_value = value
                if thresholds[label] != local_value:
                    thresholds[label] = local_value
                    changed = True
            if not changed:
                break

    selected = best_gate_report or best_report or evaluate(cached, dict(DEFAULT_THRESHOLDS))
    return selected, best_gate_report is not None, candidates_tested


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--onnx", required=True)
    parser.add_argument("--tokenizer-dir", required=True)
    parser.add_argument("--eval-jsonl", required=True)
    parser.add_argument("--thresholds-output", required=True)
    parser.add_argument("--report", required=True)
    parser.add_argument("--max-length", type=int, default=160)
    parser.add_argument(
        "--candidates",
        type=parse_candidates,
        default=parse_candidates("0,0.01,0.02,0.05,0.1,0.15,0.2,0.3,0.4,0.5,0.7,0.9"),
    )
    parser.add_argument("--min-exact-span-f1", type=float, default=0.85)
    parser.add_argument("--min-exact-span-recall", type=float, default=0.90)
    parser.add_argument("--min-person-recall", type=float, default=0.90)
    parser.add_argument("--min-location-recall", type=float, default=0.85)
    parser.add_argument("--min-org-recall", type=float, default=0.85)
    args = parser.parse_args()

    labels = calibration_labels(Path(args.tokenizer_dir))
    legacy_label_floors = {
        "PERSON": args.min_person_recall,
        "LOCATION": args.min_location_recall,
        "ORG": args.min_org_recall,
    }
    min_label_recall = {
        label: floor
        for label, floor in legacy_label_floors.items()
        if label in labels
    }
    cached, cache_summary = cache_predictions(
        Path(args.onnx),
        Path(args.tokenizer_dir),
        Path(args.eval_jsonl),
        args.max_length,
    )

    selected, validation_gate_passed, candidates_tested = select_thresholds(
        cached,
        labels,
        args.candidates,
        args.min_exact_span_f1,
        args.min_exact_span_recall,
        min_label_recall,
    )
    payload = {
        "labelNormalization": "piibench-style-canonical-v1",
        "selection": "best_gate_f1" if validation_gate_passed else "best_penalized_f1_no_gate_match",
        "validationGatePassed": validation_gate_passed,
        "minRequirements": {
            "exactSpanF1": args.min_exact_span_f1,
            "exactSpanRecall": args.min_exact_span_recall,
            "byLabelRecall": min_label_recall,
        },
        "candidates": args.candidates,
        "labels": labels,
        "candidatesTested": candidates_tested,
        "cache": cache_summary,
        "selected": selected,
    }

    thresholds_path = Path(args.thresholds_output)
    thresholds_path.parent.mkdir(parents=True, exist_ok=True)
    thresholds_path.write_text(json.dumps(selected["thresholds"], indent=2) + "\n", encoding="utf-8")

    report_path = Path(args.report)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(payload, indent=2))


if __name__ == "__main__":
    main()
