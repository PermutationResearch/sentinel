#!/usr/bin/env python3
"""Build exact-span teacher consensus rows for Rampart-like PII distillation.

This is an offline model-building tool. It runs multiple teacher sources,
normalizes their output into the `rampart_like` label profile, auto-accepts
only high-confidence exact-span consensus, and writes disagreements to a
review queue.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import time
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

import numpy as np

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from pii_labels import RAMPART_LIKE_ENTITY_LABELS, canonical_label, model_label_to_canonical, split_bio


RAMPART_LABELS = set(RAMPART_LIKE_ENTITY_LABELS)
DEFAULT_TEACHERS = ("privacy-filter", "gliner-pii", "presidio", "current-model")
EDGE_STRIP = " \t\r\n\"'`“”‘’()[]{}<>"
TRAILING_PUNCT = ",;:!?"
TOKEN_RE = re.compile(r"\w+(?:[-']\w+)*|[^\w\s]", re.UNICODE)

LABEL_ALIASES = {
    "ACCOUNT": "BANK_ACCOUNT",
    "ACCOUNT_ID": "BANK_ACCOUNT",
    "ACCOUNT_NUMBER": "BANK_ACCOUNT",
    "BANK": "BANK_ACCOUNT",
    "BANK_ACCOUNT": "BANK_ACCOUNT",
    "BANK_ACCOUNT_NUMBER": "BANK_ACCOUNT",
    "BANK_ROUTING_NUMBER": "ROUTING_NUMBER",
    "BIC": "ROUTING_NUMBER",
    "CERTIFICATE_LICENSE_NUMBER": "GOVERNMENT_ID",
    "CUSTOMER_ID": "GOVERNMENT_ID",
    "DL": "DRIVERS_LICENSE",
    "DRIVER_LICENSE": "DRIVERS_LICENSE",
    "DRIVERS_LICENSE": "DRIVERS_LICENSE",
    "EMPLOYEE_ID": "GOVERNMENT_ID",
    "FAX_NUMBER": "PHONE",
    "FIRST_NAME": "GIVEN_NAME",
    "GIVEN": "GIVEN_NAME",
    "GIVEN_NAME": "GIVEN_NAME",
    "GOV_ID": "GOVERNMENT_ID",
    "GOVERNMENT_ID": "GOVERNMENT_ID",
    "HEALTH_PLAN_BENEFICIARY_NUMBER": "MEDICAL_RECORD_NUMBER",
    "IBAN": "BANK_ACCOUNT",
    "ID_NUMBER": "GOVERNMENT_ID",
    "LAST_NAME": "SURNAME",
    "LICENSE_PLATE": "GOVERNMENT_ID",
    "MEDICAL_RECORD": "MEDICAL_RECORD_NUMBER",
    "MEDICAL_RECORD_NUMBER": "MEDICAL_RECORD_NUMBER",
    "MRN": "MEDICAL_RECORD_NUMBER",
    "NATIONAL_ID": "GOVERNMENT_ID",
    "PASSPORT": "PASSPORT",
    "PASSPORT_NUMBER": "PASSPORT",
    "PHONE": "PHONE",
    "PHONE_NUMBER": "PHONE",
    "PIN": "GOVERNMENT_ID",
    "POSTAL_CODE": "ZIP_CODE",
    "POSTCODE": "ZIP_CODE",
    "ROUTING": "ROUTING_NUMBER",
    "ROUTING_NUMBER": "ROUTING_NUMBER",
    "SECONDARY_ADDRESS": "SECONDARY_ADDRESS",
    "SOCIAL_SECURITY_NUMBER": "TAX_ID",
    "SSN": "TAX_ID",
    "STATE": "STATE",
    "STREET": "STREET_NAME",
    "STREET_NAME": "STREET_NAME",
    "SURNAME": "SURNAME",
    "TAX_ID": "TAX_ID",
    "TIN": "TAX_ID",
    "USER": "USERNAME",
    "USER_NAME": "USERNAME",
    "USERNAME": "USERNAME",
    "ZIP": "ZIP_CODE",
    "ZIP_CODE": "ZIP_CODE",
}

PRESIDIO_LABELS = {
    "US_BANK_NUMBER": "BANK_ACCOUNT",
    "IBAN_CODE": "BANK_ACCOUNT",
    "US_DRIVER_LICENSE": "DRIVERS_LICENSE",
    "US_PASSPORT": "PASSPORT",
    "US_SSN": "TAX_ID",
    "PHONE_NUMBER": "PHONE",
    "MEDICAL_LICENSE": "GOVERNMENT_ID",
    "LOCATION": "CITY",
}

PRIVACY_FILTER_LABELS = {
    "PRIVATE_ACCOUNT": "BANK_ACCOUNT",
    "PRIVATE_ACCOUNT_NUMBER": "BANK_ACCOUNT",
    "PRIVATE_BANK_ACCOUNT": "BANK_ACCOUNT",
    "PRIVATE_DRIVER_LICENSE": "DRIVERS_LICENSE",
    "PRIVATE_DRIVERS_LICENSE": "DRIVERS_LICENSE",
    "PRIVATE_GOVERNMENT_ID": "GOVERNMENT_ID",
    "PRIVATE_ID": "GOVERNMENT_ID",
    "PRIVATE_MEDICAL_RECORD": "MEDICAL_RECORD_NUMBER",
    "PRIVATE_PASSPORT": "PASSPORT",
    "PRIVATE_PHONE": "PHONE",
    "PRIVATE_PHONE_NUMBER": "PHONE",
    "PRIVATE_ROUTING_NUMBER": "ROUTING_NUMBER",
    "PRIVATE_SSN": "TAX_ID",
    "PRIVATE_TAX_ID": "TAX_ID",
    "PRIVATE_USERNAME": "USERNAME",
}

GLINER_PROMPTS = {
    "given name": "GIVEN_NAME",
    "surname": "SURNAME",
    "phone number": "PHONE",
    "tax id": "TAX_ID",
    "bank account number": "BANK_ACCOUNT",
    "routing number": "ROUTING_NUMBER",
    "government id": "GOVERNMENT_ID",
    "passport number": "PASSPORT",
    "driver license number": "DRIVERS_LICENSE",
    "building number": "BUILDING_NUMBER",
    "street name": "STREET_NAME",
    "secondary address": "SECONDARY_ADDRESS",
    "city": "CITY",
    "state": "STATE",
    "zip code": "ZIP_CODE",
    "username": "USERNAME",
    "medical record number": "MEDICAL_RECORD_NUMBER",
}


@dataclass(frozen=True)
class Prediction:
    teacher: str
    label: str
    start: int
    end: int
    confidence: float
    raw_label: str

    def key(self) -> Tuple[str, int, int]:
        return self.label, self.start, self.end


def read_jsonl(path: Path) -> List[Dict[str, Any]]:
    with path.open("r", encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def write_jsonl(path: Path, rows: Iterable[Dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n")


def row_text(row: Dict[str, Any]) -> Optional[str]:
    value = row.get("text")
    if isinstance(value, str) and value.strip():
        return value
    tokens = row.get("tokens")
    if isinstance(tokens, list) and tokens:
        return " ".join(str(token) for token in tokens)
    return None


def stable_id(*parts: object) -> str:
    payload = "\n".join(str(part) for part in parts)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:20]


def text_hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def normalize_raw_label(raw: object) -> Optional[str]:
    label = str(raw or "").strip()
    if not label:
        return None
    normalized = label.upper().replace("-", "_").replace(" ", "_").replace("/", "_")
    normalized = normalized.removeprefix("B_").removeprefix("I_")
    normalized = canonical_label(normalized)
    mapped = PRIVACY_FILTER_LABELS.get(normalized) or LABEL_ALIASES.get(normalized) or normalized
    return mapped if mapped in RAMPART_LABELS else None


def trim_span(text: str, start: int, end: int) -> Tuple[int, int]:
    while start < end and text[start] in EDGE_STRIP:
        start += 1
    while end > start and text[end - 1] in EDGE_STRIP + TRAILING_PUNCT:
        end -= 1
    return start, end


def clean_prediction(
    text: str,
    teacher: str,
    label: object,
    start: object,
    end: object,
    confidence: object,
) -> Optional[Prediction]:
    normalized = normalize_raw_label(label)
    if normalized is None:
        return None
    if not isinstance(start, int) or not isinstance(end, int):
        return None
    start, end = trim_span(text, start, end)
    if start < 0 or end <= start or end > len(text):
        return None
    if not text[start:end].strip():
        return None
    try:
        score = float(confidence)
    except (TypeError, ValueError):
        score = 1.0
    return Prediction(
        teacher=teacher,
        label=normalized,
        start=start,
        end=end,
        confidence=max(0.0, min(1.0, score)),
        raw_label=str(label or ""),
    )


def evidence_for(text: str, prediction: Prediction, include_surface: bool) -> Dict[str, Any]:
    item: Dict[str, Any] = {
        "teacher": prediction.teacher,
        "label": prediction.label,
        "start": prediction.start,
        "end": prediction.end,
        "length": prediction.end - prediction.start,
        "confidence": round(prediction.confidence, 6),
        "rawLabel": prediction.raw_label,
    }
    surface = text[prediction.start : prediction.end]
    item["surfaceHash"] = text_hash(surface)
    if include_surface:
        item["surface"] = surface
    return item


def entity_from_group(text: str, group: Sequence[Prediction]) -> Dict[str, Any]:
    first = group[0]
    confidences = [item.confidence for item in group]
    return {
        "label": first.label,
        "text": text[first.start : first.end],
        "start": first.start,
        "end": first.end,
        "confidence": float(sum(confidences) / len(confidences)),
        "teacherConsensus": {
            "teachers": sorted({item.teacher for item in group}),
            "support": len({item.teacher for item in group}),
            "minConfidence": float(min(confidences)),
            "meanConfidence": float(sum(confidences) / len(confidences)),
            "evidence": [evidence_for(text, item, include_surface=False) for item in group],
        },
    }


def overlaps(left: Prediction, right: Prediction) -> bool:
    return left.start < right.end and right.start < left.end


def exact_consensus(
    predictions: Sequence[Prediction],
    *,
    min_teachers: int,
    min_mean_confidence: float,
) -> List[List[Prediction]]:
    grouped: Dict[Tuple[str, int, int], Dict[str, Prediction]] = defaultdict(dict)
    for prediction in predictions:
        current = grouped[prediction.key()].get(prediction.teacher)
        if current is None or prediction.confidence > current.confidence:
            grouped[prediction.key()][prediction.teacher] = prediction

    accepted: List[List[Prediction]] = []
    for teacher_predictions in grouped.values():
        group = list(teacher_predictions.values())
        if len(group) < min_teachers:
            continue
        mean_confidence = sum(item.confidence for item in group) / len(group)
        if mean_confidence >= min_mean_confidence:
            accepted.append(group)
    accepted.sort(
        key=lambda group: (
            -len({item.teacher for item in group}),
            -(sum(item.confidence for item in group) / len(group)),
            group[0].start,
            -(group[0].end - group[0].start),
        )
    )
    return accepted


def choose_non_overlapping(groups: Sequence[Sequence[Prediction]]) -> Tuple[List[List[Prediction]], List[List[Prediction]]]:
    chosen: List[List[Prediction]] = []
    rejected: List[List[Prediction]] = []
    chosen_spans: List[Prediction] = []
    for group in groups:
        representative = group[0]
        if any(overlaps(representative, other) for other in chosen_spans):
            rejected.append(list(group))
            continue
        chosen.append(list(group))
        chosen_spans.append(representative)
    chosen.sort(key=lambda group: (group[0].start, group[0].end, group[0].label))
    return chosen, rejected


def disagreement_items(
    row: Dict[str, Any],
    text: str,
    predictions: Sequence[Prediction],
    overlap_rejected: Sequence[Sequence[Prediction]],
    *,
    include_text: bool,
) -> List[Dict[str, Any]]:
    items: List[Dict[str, Any]] = []
    row_id = str(row.get("id") or row.get("rowId") or stable_id(text))

    by_label: Dict[str, List[Prediction]] = defaultdict(list)
    for prediction in predictions:
        by_label[prediction.label].append(prediction)

    for label, label_predictions in by_label.items():
        for index, prediction in enumerate(label_predictions):
            cluster = [
                other
                for other in label_predictions[index:]
                if other.teacher != prediction.teacher and overlaps(prediction, other)
            ]
            if not cluster:
                continue
            cluster.append(prediction)
            boundaries = {(item.start, item.end) for item in cluster}
            teachers = {item.teacher for item in cluster}
            if len(boundaries) <= 1 or len(teachers) <= 1:
                continue
            item = make_review_item(
                "boundary_disagreement",
                row_id,
                text,
                cluster,
                include_text=include_text,
                label=label,
            )
            items.append(item)

    for index, prediction in enumerate(predictions):
        cluster = [
            other
            for other in predictions[index + 1 :]
            if other.teacher != prediction.teacher
            and other.label != prediction.label
            and overlaps(prediction, other)
        ]
        if not cluster:
            continue
        cluster.append(prediction)
        items.append(
            make_review_item(
                "label_conflict",
                row_id,
                text,
                cluster,
                include_text=include_text,
                label=None,
            )
        )

    for group in overlap_rejected:
        items.append(
            make_review_item(
                "overlapping_consensus_candidates",
                row_id,
                text,
                list(group),
                include_text=include_text,
                label=group[0].label,
            )
        )

    deduped: Dict[str, Dict[str, Any]] = {}
    for item in items:
        signature = json.dumps(
            {
                "kind": item["kind"],
                "rowId": item["rowId"],
                "evidence": [
                    (span["teacher"], span["label"], span["start"], span["end"])
                    for span in item["teacherEvidence"]
                ],
            },
            sort_keys=True,
        )
        deduped[stable_id(signature)] = item
    return list(deduped.values())


def make_review_item(
    kind: str,
    row_id: str,
    text: str,
    predictions: Sequence[Prediction],
    *,
    include_text: bool,
    label: Optional[str],
) -> Dict[str, Any]:
    starts = [item.start for item in predictions]
    ends = [item.end for item in predictions]
    item: Dict[str, Any] = {
        "id": stable_id(kind, row_id, [(p.teacher, p.label, p.start, p.end) for p in predictions]),
        "kind": kind,
        "rowId": row_id,
        "reviewStatus": "pending",
        "label": label,
        "textHash": text_hash(text),
        "spanWindow": {"start": min(starts), "end": max(ends)},
        "teacherEvidence": [
            evidence_for(text, prediction, include_surface=include_text)
            for prediction in sorted(predictions, key=lambda item: (item.start, item.end, item.teacher))
        ],
    }
    if include_text:
        window_start = max(0, min(starts) - 80)
        window_end = min(len(text), max(ends) + 80)
        item["text"] = text
        item["context"] = text[window_start:window_end]
        item["contextStart"] = window_start
    return item


def accepted_row(
    row: Dict[str, Any],
    text: str,
    accepted_groups: Sequence[Sequence[Prediction]],
    *,
    source: str,
) -> Dict[str, Any]:
    row_id = str(row.get("id") or row.get("rowId") or stable_id(text))
    entities = [entity_from_group(text, group) for group in accepted_groups]
    return {
        "id": row_id,
        "source": source,
        "locale": row.get("locale", "unknown"),
        "domain": row.get("domain", "unknown"),
        "route": row.get("route", "/unknown"),
        "labelNormalization": "rampart-like-consensus-v1",
        "text": text,
        "entities": entities,
        "teacher": {
            "backend": "teacher-ensemble",
            "reviewStatus": "accepted",
            "requiresHumanAdjudication": False,
            "consensusPolicy": "exact-span",
        },
        "reviewStatus": "accepted",
        "requiresHumanAdjudication": False,
    }


def tokenize_with_offsets(text: str) -> List[Tuple[str, int, int]]:
    return [(match.group(0), match.start(), match.end()) for match in TOKEN_RE.finditer(text)]


def spans_overlap(left_start: int, left_end: int, right_start: int, right_end: int) -> bool:
    return left_start < right_end and right_start < left_end


def compact_from_accepted(row: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    text = row.get("text")
    if not isinstance(text, str) or not text.strip():
        return None
    tokens = tokenize_with_offsets(text)
    if not tokens:
        return None
    labels = ["O"] * len(tokens)
    for entity in sorted(row.get("entities", []), key=lambda item: (int(item["start"]), int(item["end"]))):
        label = normalize_raw_label(entity.get("label"))
        if label is None:
            continue
        start = int(entity["start"])
        end = int(entity["end"])
        token_indexes = [
            index
            for index, (_, token_start, token_end) in enumerate(tokens)
            if spans_overlap(token_start, token_end, start, end)
        ]
        if not token_indexes:
            continue
        labels[token_indexes[0]] = f"B-{label}"
        for index in token_indexes[1:]:
            labels[index] = f"I-{label}"
    compact = {
        "id": row["id"],
        "source": row.get("source", "teacher-ensemble-consensus"),
        "locale": row.get("locale", "unknown"),
        "domain": row.get("domain", "unknown"),
        "route": row.get("route", "/unknown"),
        "labelProfile": "rampart_like",
        "tokens": [token for token, _, _ in tokens],
        "labels": labels,
        "curriculumReason": "teacher-ensemble-consensus",
    }
    if row.get("teacher"):
        compact["teacher"] = row["teacher"]
    return compact


def compact_rows(accepted: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    for row in accepted:
        compact = compact_from_accepted(row)
        if compact:
            rows.append(compact)
    return rows


def softmax(row: np.ndarray) -> np.ndarray:
    shifted = row - np.max(row)
    exp = np.exp(shifted)
    total = np.sum(exp)
    if total <= 0:
        return np.zeros_like(row)
    return exp / total


def load_veilstream_labels(tokenizer_dir: Path) -> Dict[int, str]:
    labels_path = tokenizer_dir / "labels.json"
    if not labels_path.exists():
        raise ValueError(f"{labels_path} with id2label is required")
    labels_payload = json.loads(labels_path.read_text(encoding="utf-8"))
    id2label = labels_payload.get("id2label", {})
    return {int(key): str(value) for key, value in id2label.items()}


def finalize_current_entity(active: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    if not active:
        return None
    confidences = active.pop("_tokenConfidences", [])
    if confidences:
        active["confidence"] = float(sum(confidences) / len(confidences))
    return active


def decode_current_model_entities(
    text: str,
    encoded: Any,
    logits: np.ndarray,
    id2label: Dict[int, str],
    thresholds: Dict[str, float],
) -> List[Dict[str, Any]]:
    token_logits = np.asarray(logits)
    if token_logits.ndim == 3:
        token_logits = token_logits[0]

    offsets = encoded["offset_mapping"][0].tolist()
    entities: List[Dict[str, Any]] = []
    active: Optional[Dict[str, Any]] = None
    for token_index, (start, end) in enumerate(offsets[: len(token_logits)]):
        if start == end:
            continue
        probs = softmax(token_logits[token_index])
        best = int(np.argmax(probs))
        confidence = float(probs[best])
        bio_label = model_label_to_canonical(id2label.get(best, "O"), profile="rampart_like")
        if bio_label == "O":
            finalized = finalize_current_entity(active)
            if finalized:
                entities.append(finalized)
            active = None
            continue
        prefix, entity_label = split_bio(bio_label)
        if confidence < thresholds.get(entity_label, 0.0):
            finalized = finalize_current_entity(active)
            if finalized:
                entities.append(finalized)
            active = None
            continue
        if prefix == "B" or not active or active["label"] != entity_label:
            finalized = finalize_current_entity(active)
            if finalized:
                entities.append(finalized)
            active = {
                "label": entity_label,
                "start": int(start),
                "end": int(end),
                "text": text[int(start) : int(end)],
                "_tokenConfidences": [confidence],
            }
        else:
            active["end"] = int(end)
            active["text"] = text[int(active["start"]) : int(end)]
            active["_tokenConfidences"].append(confidence)
    finalized = finalize_current_entity(active)
    if finalized:
        entities.append(finalized)
    return entities


def rows_by_id(path: Path) -> Dict[str, Dict[str, Any]]:
    rows: Dict[str, Dict[str, Any]] = {}
    for row in read_jsonl(path):
        row_id = str(row.get("id") or row.get("rowId") or "")
        if row_id:
            rows[row_id] = row
    return rows


def load_fixture_predictions(path: Path, teacher: str, input_rows: Sequence[Dict[str, Any]]) -> Dict[str, List[Prediction]]:
    fixture_rows = rows_by_id(path)
    output: Dict[str, List[Prediction]] = defaultdict(list)
    for row in input_rows:
        row_id = str(row.get("id") or row.get("rowId") or "")
        text = row_text(row)
        if not row_id or not text or row_id not in fixture_rows:
            continue
        for raw in fixture_rows[row_id].get("entities", []):
            prediction = clean_prediction(
                text,
                teacher,
                raw.get("label"),
                raw.get("start"),
                raw.get("end"),
                raw.get("confidence", raw.get("score", 1.0)),
            )
            if prediction:
                output[row_id].append(prediction)
    return output


def run_privacy_filter(rows: Sequence[Dict[str, Any]], args: argparse.Namespace) -> Dict[str, List[Prediction]]:
    from transformers import pipeline

    kwargs: Dict[str, Any] = {
        "task": "token-classification",
        "model": args.privacy_filter_model,
        "tokenizer": args.privacy_filter_model,
        "aggregation_strategy": "simple",
    }
    if args.trust_remote_code:
        kwargs["trust_remote_code"] = True
    pipe = pipeline(**kwargs)

    output: Dict[str, List[Prediction]] = defaultdict(list)
    for row in rows:
        text = row_text(row)
        if not text:
            continue
        row_id = str(row.get("id") or row.get("rowId") or stable_id(text))
        for raw in pipe(text):
            score = raw.get("score", 0.0)
            if float(score) < args.privacy_filter_threshold:
                continue
            prediction = clean_prediction(
                text,
                "privacy-filter",
                raw.get("entity_group") or raw.get("entity"),
                raw.get("start"),
                raw.get("end"),
                score,
            )
            if prediction:
                output[row_id].append(prediction)
    return output


def run_gliner(rows: Sequence[Dict[str, Any]], args: argparse.Namespace) -> Dict[str, List[Prediction]]:
    from gliner import GLiNER

    model = GLiNER.from_pretrained(args.gliner_model)
    prompts = list(GLINER_PROMPTS)
    output: Dict[str, List[Prediction]] = defaultdict(list)
    for row in rows:
        text = row_text(row)
        if not text:
            continue
        row_id = str(row.get("id") or row.get("rowId") or stable_id(text))
        for raw in model.predict_entities(text, prompts, threshold=args.gliner_threshold):
            label = GLINER_PROMPTS.get(str(raw.get("label", "")).casefold())
            if not label:
                continue
            prediction = clean_prediction(
                text,
                "gliner-pii",
                label,
                raw.get("start"),
                raw.get("end"),
                raw.get("score", args.gliner_threshold),
            )
            if prediction:
                output[row_id].append(prediction)
    return output


def run_presidio(rows: Sequence[Dict[str, Any]], args: argparse.Namespace) -> Dict[str, List[Prediction]]:
    from presidio_analyzer import AnalyzerEngine

    analyzer = AnalyzerEngine()
    supported = set(analyzer.get_supported_entities(language=args.presidio_language))
    entities = sorted(set(PRESIDIO_LABELS).intersection(supported))
    output: Dict[str, List[Prediction]] = defaultdict(list)
    if not entities:
        return output
    for row in rows:
        text = row_text(row)
        if not text:
            continue
        row_id = str(row.get("id") or row.get("rowId") or stable_id(text))
        for raw in analyzer.analyze(text=text, entities=entities, language=args.presidio_language):
            if float(raw.score) < args.presidio_threshold:
                continue
            prediction = clean_prediction(
                text,
                "presidio",
                PRESIDIO_LABELS.get(raw.entity_type, raw.entity_type),
                int(raw.start),
                int(raw.end),
                float(raw.score),
            )
            if prediction:
                output[row_id].append(prediction)
    return output


def load_current_thresholds(path: str) -> Dict[str, float]:
    if not path:
        return {}
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    return {canonical_label(label): float(value) for label, value in payload.items()}


def run_current_model(rows: Sequence[Dict[str, Any]], args: argparse.Namespace) -> Dict[str, List[Prediction]]:
    if not args.current_model_onnx or not args.current_model_tokenizer_dir:
        raise ValueError("--current-model-onnx and --current-model-tokenizer-dir are required for current-model")

    import numpy as np
    import onnxruntime as ort
    from transformers import AutoTokenizer

    tokenizer = AutoTokenizer.from_pretrained(args.current_model_tokenizer_dir, use_fast=True)
    session = ort.InferenceSession(args.current_model_onnx, providers=["CPUExecutionProvider"])
    input_names = {item.name for item in session.get_inputs()}
    id2label = load_veilstream_labels(Path(args.current_model_tokenizer_dir))
    thresholds = load_current_thresholds(args.current_model_thresholds_json)

    output: Dict[str, List[Prediction]] = defaultdict(list)
    for row in rows:
        text = row_text(row)
        if not text:
            continue
        row_id = str(row.get("id") or row.get("rowId") or stable_id(text))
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
        logits = session.run(None, feeds)[0]
        for entity in decode_current_model_entities(text, encoded, np.asarray(logits), id2label, thresholds):
            prediction = clean_prediction(
                text,
                "current-model",
                entity.get("label"),
                entity.get("start"),
                entity.get("end"),
                entity.get("confidence", 1.0),
            )
            if prediction:
                output[row_id].append(prediction)
    return output


def parse_teachers(raw: str) -> List[str]:
    if raw.strip().lower() == "all":
        return list(DEFAULT_TEACHERS)
    return [item.strip() for item in raw.split(",") if item.strip()]


def parse_fixture(raw: str) -> Tuple[str, Path]:
    if "=" not in raw:
        raise argparse.ArgumentTypeError("fixture teachers must be NAME=PATH")
    name, path = raw.split("=", 1)
    name = name.strip()
    if not name:
        raise argparse.ArgumentTypeError("fixture teacher name is required")
    return name, Path(path)


def run_teacher(
    name: str,
    rows: Sequence[Dict[str, Any]],
    args: argparse.Namespace,
) -> Tuple[Dict[str, List[Prediction]], Dict[str, Any]]:
    started = time.perf_counter()
    status: Dict[str, Any] = {"teacher": name, "status": "ok"}
    try:
        if name == "privacy-filter":
            predictions = run_privacy_filter(rows, args)
        elif name == "gliner-pii":
            predictions = run_gliner(rows, args)
        elif name == "presidio":
            predictions = run_presidio(rows, args)
        elif name == "current-model":
            predictions = run_current_model(rows, args)
        else:
            raise ValueError(f"unknown teacher {name!r}")
        status["rowsWithPredictions"] = sum(1 for items in predictions.values() if items)
        status["predictions"] = sum(len(items) for items in predictions.values())
    except Exception as exc:
        predictions = {}
        status.update({"status": "skipped", "error": f"{type(exc).__name__}: {exc}"})
    status["runtimeMs"] = round((time.perf_counter() - started) * 1000, 3)
    return predictions, status


def merge_teacher_predictions(
    target: Dict[str, List[Prediction]],
    source: Dict[str, List[Prediction]],
) -> None:
    for row_id, predictions in source.items():
        target[row_id].extend(predictions)


def build_outputs(rows: Sequence[Dict[str, Any]], all_predictions: Dict[str, List[Prediction]], args: argparse.Namespace) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], Dict[str, Any]]:
    accepted: List[Dict[str, Any]] = []
    review: List[Dict[str, Any]] = []
    counters: Counter[str] = Counter()
    label_counts: Counter[str] = Counter()

    for row in rows:
        text = row_text(row)
        if not text:
            counters["rows_without_text"] += 1
            continue
        row_id = str(row.get("id") or row.get("rowId") or stable_id(text))
        predictions = all_predictions.get(row_id, [])
        if not predictions:
            counters["rows_without_predictions"] += 1
            continue

        exact_groups = exact_consensus(
            predictions,
            min_teachers=args.min_teachers,
            min_mean_confidence=args.min_mean_confidence,
        )
        chosen, overlap_rejected = choose_non_overlapping(exact_groups)
        review_items = disagreement_items(
            row,
            text,
            predictions,
            overlap_rejected,
            include_text=args.include_review_text,
        )
        review.extend(review_items)

        if chosen:
            out_row = accepted_row(row, text, chosen, source=args.source_name)
            accepted.append(out_row)
            counters["accepted_rows"] += 1
            for entity in out_row["entities"]:
                label_counts[str(entity["label"])] += 1
        else:
            counters["rows_without_exact_consensus"] += 1
        if review_items:
            counters["rows_with_review_items"] += 1

    report = {
        "inputRows": len(rows),
        "acceptedRows": len(accepted),
        "acceptedEntities": sum(len(row.get("entities", [])) for row in accepted),
        "reviewItems": len(review),
        "entityMentions": dict(sorted(label_counts.items())),
        "rowCounters": dict(counters),
        "consensusPolicy": {
            "labelProfile": "rampart_like",
            "minTeachers": args.min_teachers,
            "minMeanConfidence": args.min_mean_confidence,
            "exactSpanOnly": True,
        },
    }
    return accepted, review, report


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", required=True)
    parser.add_argument("--accepted-output", required=True)
    parser.add_argument("--review-queue", required=True)
    parser.add_argument("--report", required=True)
    parser.add_argument("--compact-output", default="")
    parser.add_argument("--teachers", default="all")
    parser.add_argument("--fixture-teacher", action="append", type=parse_fixture, default=[])
    parser.add_argument("--limit", type=int, default=0)
    parser.add_argument("--source-name", default="teacher-ensemble-consensus")
    parser.add_argument("--min-teachers", type=int, default=2)
    parser.add_argument("--min-mean-confidence", type=float, default=0.7)
    parser.add_argument("--include-review-text", action="store_true")
    parser.add_argument("--privacy-filter-model", default="openai/privacy-filter")
    parser.add_argument("--privacy-filter-threshold", type=float, default=0.55)
    parser.add_argument("--gliner-model", default="knowledgator/gliner-pii-base-v1.0")
    parser.add_argument("--gliner-threshold", type=float, default=0.5)
    parser.add_argument("--presidio-threshold", type=float, default=0.5)
    parser.add_argument("--presidio-language", default="en")
    parser.add_argument("--current-model-onnx", default="")
    parser.add_argument("--current-model-tokenizer-dir", default="")
    parser.add_argument("--current-model-thresholds-json", default="")
    parser.add_argument("--max-length", type=int, default=160)
    parser.add_argument("--trust-remote-code", action="store_true")
    args = parser.parse_args()

    rows = read_jsonl(Path(args.input))
    if args.limit:
        rows = rows[: args.limit]

    all_predictions: Dict[str, List[Prediction]] = defaultdict(list)
    teacher_reports: List[Dict[str, Any]] = []

    for name, path in args.fixture_teacher:
        started = time.perf_counter()
        predictions = load_fixture_predictions(path, name, rows)
        merge_teacher_predictions(all_predictions, predictions)
        teacher_reports.append(
            {
                "teacher": name,
                "backend": "fixture",
                "status": "ok",
                "path": str(path),
                "rowsWithPredictions": sum(1 for items in predictions.values() if items),
                "predictions": sum(len(items) for items in predictions.values()),
                "runtimeMs": round((time.perf_counter() - started) * 1000, 3),
            }
        )

    for teacher in parse_teachers(args.teachers):
        predictions, status = run_teacher(teacher, rows, args)
        merge_teacher_predictions(all_predictions, predictions)
        teacher_reports.append(status)

    accepted, review, report = build_outputs(rows, all_predictions, args)
    compact = compact_rows(accepted) if args.compact_output else []
    report["teachers"] = teacher_reports
    report["outputs"] = {
        "accepted": args.accepted_output,
        "reviewQueue": args.review_queue,
        "compact": args.compact_output,
        "report": args.report,
    }
    if args.compact_output:
        report["compactRows"] = len(compact)

    write_jsonl(Path(args.accepted_output), accepted)
    write_jsonl(Path(args.review_queue), review)
    if args.compact_output:
        write_jsonl(Path(args.compact_output), compact)
    report_path = Path(args.report)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
