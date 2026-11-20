#!/usr/bin/env python3
"""Build a clean VeilStream NER corpus for teacher/student distillation.

This script is the data factory for the production PII model loop:

1. keep clean gold exact-span rows as the source of truth;
2. accept optional teacher-labeled exact-span rows after human/QA review;
3. mine the student error queue into boundary examples and hard negatives;
4. write compact BIO rows for the existing trainer;
5. report label balance and leakage warnings so release evals stay honest.

It performs hard-label distillation: the teacher produces exact spans, humans or
review rules adjudicate them, and the compact browser model trains on the
cleaned spans. Full logit distillation can be added later, but this gives us the
production-critical loop first: better labels and better held-out discipline.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from pii_labels import MODEL_ENTITY_LABELS, canonical_label


TOKEN_RE = re.compile(r"\w+(?:[-']\w+)*|[^\w\s]", re.UNICODE)
RELEASE_LABELS = ("PERSON", "LOCATION", "ORG")
MODEL_LABEL_SPACE = ["O", "B-PER", "I-PER", "B-LOC", "I-LOC", "B-ORG", "I-ORG"]
BOUNDARY_BUCKETS = {
    "boundary_too_wide",
    "boundary_too_narrow",
    "partial_span",
    "same_text_wrong_position",
}
POSITIVE_BUCKETS = {
    "missed_entity",
    "wrong_label",
    *BOUNDARY_BUCKETS,
}
HARD_NEGATIVE_BUCKETS = {
    "false_positive",
    "generic_word_false_positive",
    "punctuation_only_span",
}


def read_jsonl(path: Path) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as handle:
        for line_no, line in enumerate(handle, 1):
            if not line.strip():
                continue
            row = json.loads(line)
            if not isinstance(row, dict):
                raise ValueError(f"{path}:{line_no} must contain JSON objects")
            rows.append(row)
    return rows


def write_jsonl(path: Path, rows: Iterable[Dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n")


def tokenize_with_offsets(text: str) -> List[Tuple[str, int, int]]:
    return [(match.group(0), match.start(), match.end()) for match in TOKEN_RE.finditer(text)]


def overlaps(start: int, end: int, entity: Dict[str, Any]) -> bool:
    return start < int(entity["end"]) and end > int(entity["start"])


def clean_entity(text: str, raw: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    label = canonical_label(raw.get("label", ""))
    if label not in RELEASE_LABELS:
        return None
    start = raw.get("start")
    end = raw.get("end")
    if not isinstance(start, int) or not isinstance(end, int):
        value = raw.get("text")
        if not isinstance(value, str) or not value:
            return None
        start = text.casefold().find(value.casefold())
        if start < 0:
            return None
        end = start + len(value)
    if start < 0 or end <= start or end > len(text):
        return None
    surface = text[start:end]
    if not surface.strip():
        return None
    return {
        "label": label,
        "text": surface,
        "start": start,
        "end": end,
    }


def compact_from_exact(row: Dict[str, Any], *, reason: str) -> Optional[Dict[str, Any]]:
    text = row.get("text")
    if not isinstance(text, str) or not text.strip():
        return None
    entities = [
        entity
        for entity in (clean_entity(text, raw) for raw in row.get("entities", []))
        if entity is not None
    ]
    tokens_with_offsets = tokenize_with_offsets(text)
    if not tokens_with_offsets:
        return None

    labels = ["O"] * len(tokens_with_offsets)
    for entity in sorted(entities, key=lambda item: (int(item["start"]), int(item["end"]))):
        model_label = MODEL_ENTITY_LABELS.get(canonical_label(entity["label"]))
        if not model_label:
            continue
        token_indexes = [
            index
            for index, (_, start, end) in enumerate(tokens_with_offsets)
            if overlaps(start, end, entity)
        ]
        if not token_indexes:
            continue
        labels[token_indexes[0]] = f"B-{model_label}"
        for index in token_indexes[1:]:
            labels[index] = f"I-{model_label}"

    compact = {
        "id": str(row.get("id") or stable_id(text)),
        "source": row.get("source") or row.get("teacher", {}).get("modelId") or "distillation",
        "locale": row.get("locale", "unknown"),
        "domain": row.get("domain", "unknown"),
        "route": row.get("route", "/unknown"),
        "tokens": [token for token, _, _ in tokens_with_offsets],
        "labels": labels,
        "curriculumReason": reason,
    }
    if row.get("teacher"):
        compact["teacher"] = row["teacher"]
    return compact


def normalize_compact(row: Dict[str, Any], *, reason: str) -> Optional[Dict[str, Any]]:
    tokens = row.get("tokens")
    labels = row.get("labels")
    if not isinstance(tokens, list) or not isinstance(labels, list) or len(tokens) != len(labels):
        return None
    normalized = {
        "id": str(row.get("id") or stable_id(" ".join(str(token) for token in tokens))),
        "source": row.get("source", "compact"),
        "locale": row.get("locale", "unknown"),
        "domain": row.get("domain", "unknown"),
        "route": row.get("route", "/unknown"),
        "tokens": [str(token) for token in tokens],
        "labels": [normalize_bio_label(label) for label in labels],
        "curriculumReason": row.get("curriculumReason", reason),
    }
    return normalized


def normalize_bio_label(raw: Any) -> str:
    value = str(raw)
    if value == "O":
        return "O"
    if "-" not in value:
        return "O"
    prefix, entity = value.split("-", 1)
    prefix = prefix.upper()
    if prefix not in {"B", "I"}:
        return "O"
    model_label = MODEL_ENTITY_LABELS.get(canonical_label(entity))
    if not model_label:
        return "O"
    return f"{prefix}-{model_label}"


def stable_id(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:16]


def row_signature(row: Dict[str, Any]) -> str:
    tokens = " ".join(str(token) for token in row.get("tokens", []))
    labels = " ".join(str(label) for label in row.get("labels", []))
    reason = str(row.get("curriculumReason", ""))
    return hashlib.sha256(f"{reason}\n{tokens}\n{labels}".encode("utf-8")).hexdigest()


def has_label(row: Dict[str, Any], model_label: str) -> bool:
    return any(str(label).endswith(f"-{model_label}") for label in row.get("labels", []))


def is_all_negative(row: Dict[str, Any]) -> bool:
    return all(label == "O" for label in row.get("labels", []))


def load_exact_rows(paths: Sequence[str], *, reason: str) -> Tuple[List[Dict[str, Any]], Dict[str, Dict[str, Any]]]:
    compact_rows: List[Dict[str, Any]] = []
    exact_by_id: Dict[str, Dict[str, Any]] = {}
    for raw_path in paths:
        for row in read_jsonl(Path(raw_path)):
            row_id = str(row.get("id") or "")
            if row_id:
                exact_by_id[row_id] = row
            compact = compact_from_exact(row, reason=reason)
            if compact:
                compact_rows.append(compact)
    return compact_rows, exact_by_id


def load_compact_rows(paths: Sequence[str], *, reason: str) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    for raw_path in paths:
        for row in read_jsonl(Path(raw_path)):
            compact = normalize_compact(row, reason=reason)
            if compact:
                rows.append(compact)
    return rows


def teacher_rows(paths: Sequence[str], *, accept_unreviewed: bool) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    for raw_path in paths:
        for row in read_jsonl(Path(raw_path)):
            status = str(row.get("reviewStatus") or row.get("status") or "").casefold()
            if status and status not in {"accepted", "approved", "valid", "reviewed-valid"}:
                continue
            if not status and not accept_unreviewed:
                continue
            compact = compact_from_exact(row, reason="teacher-adjudicated")
            if compact:
                rows.append(compact)
    return rows


def mine_error_queue(
    paths: Sequence[str],
    exact_by_id: Dict[str, Dict[str, Any]],
    *,
    positive_repeat: int,
    hard_negative_repeat: int,
) -> Tuple[List[Dict[str, Any]], Counter[str]]:
    mined: List[Dict[str, Any]] = []
    counts: Counter[str] = Counter()
    seen: set[Tuple[str, str]] = set()

    for raw_path in paths:
        for failure in read_jsonl(Path(raw_path)):
            bucket = str(failure.get("bucket") or "")
            row_id = str(failure.get("rowId") or "")
            gold = exact_by_id.get(row_id)
            if not gold:
                counts["missing_gold_row"] += 1
                continue
            if bucket in POSITIVE_BUCKETS:
                repeat = positive_repeat
                reason = f"student-error:{bucket}"
            elif bucket in HARD_NEGATIVE_BUCKETS:
                repeat = hard_negative_repeat
                reason = f"hard-negative:{bucket}"
            else:
                counts["ignored_bucket:" + bucket] += 1
                continue
            key = (row_id, reason)
            if key in seen:
                continue
            seen.add(key)
            compact = compact_from_exact(gold, reason=reason)
            if not compact:
                counts["invalid_gold_row"] += 1
                continue
            for copy_index in range(max(1, repeat)):
                copy = dict(compact)
                copy["id"] = f"{compact['id']}::{reason}::{copy_index}"
                mined.append(copy)
            counts[reason] += 1
    return mined, counts


def balanced_curriculum(
    rows: List[Dict[str, Any]],
    *,
    org_boost: int,
    person_boost: int,
    location_boost: int,
    negative_cap_ratio: float,
) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    positive_rows = [row for row in rows if not is_all_negative(row)]
    negative_rows = [row for row in rows if is_all_negative(row)]

    for row in positive_rows:
        repeat = 1
        if has_label(row, "ORG"):
            repeat = max(repeat, org_boost)
        if has_label(row, "PER"):
            repeat = max(repeat, person_boost)
        if has_label(row, "LOC"):
            repeat = max(repeat, location_boost)
        if str(row.get("curriculumReason", "")).startswith("student-error:"):
            repeat = max(repeat, 2)
        for index in range(repeat):
            copy = dict(row)
            copy["id"] = f"{row['id']}::bal::{index}" if repeat > 1 else row["id"]
            out.append(copy)

    max_negatives = int(max(1, len(out)) * negative_cap_ratio)
    out.extend(negative_rows[:max_negatives])
    return out


def dedupe_rows(rows: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen: set[str] = set()
    out: List[Dict[str, Any]] = []
    for row in rows:
        signature = row_signature(row)
        if signature in seen:
            continue
        seen.add(signature)
        out.append(row)
    return out


def summarize(rows: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    label_counts: Counter[str] = Counter()
    reason_counts: Counter[str] = Counter()
    source_counts: Counter[str] = Counter()
    rows_with_entities = 0
    for row in rows:
        has_entity = False
        for label in row.get("labels", []):
            if isinstance(label, str) and label.startswith("B-"):
                label_counts[label[2:]] += 1
                has_entity = True
        if has_entity:
            rows_with_entities += 1
        reason_counts[str(row.get("curriculumReason", "unknown"))] += 1
        source_counts[str(row.get("source", "unknown"))] += 1
    return {
        "rows": len(rows),
        "rowsWithEntities": rows_with_entities,
        "allNegativeRows": len(rows) - rows_with_entities,
        "tokens": sum(len(row.get("tokens", [])) for row in rows),
        "entityMentions": dict(sorted(label_counts.items())),
        "curriculumReasons": dict(reason_counts.most_common()),
        "sources": dict(source_counts.most_common(20)),
        "labelSpace": MODEL_LABEL_SPACE,
    }


def leakage_warnings(paths: Sequence[str]) -> List[str]:
    warnings: List[str] = []
    for path in paths:
        lowered = path.casefold()
        if "test" in lowered:
            warnings.append(
                f"{path} appears to be a test/hold-out file. Do not use this output for release claims.",
            )
    return warnings


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--train-compact", action="append", default=[])
    parser.add_argument("--train-exact", action="append", default=[])
    parser.add_argument("--validation-compact", action="append", default=[])
    parser.add_argument("--validation-exact", action="append", default=[])
    parser.add_argument("--teacher-exact", action="append", default=[])
    parser.add_argument("--accept-unreviewed-teacher", action="store_true")
    parser.add_argument("--error-queue", action="append", default=[])
    parser.add_argument(
        "--error-gold-jsonl",
        action="append",
        default=[],
        help="Exact-span rows keyed by id for the error queue. Avoid held-out test files for release training.",
    )
    parser.add_argument("--output-dir", default="data/veilstream/distillation")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--org-boost", type=int, default=3)
    parser.add_argument("--person-boost", type=int, default=1)
    parser.add_argument("--location-boost", type=int, default=1)
    parser.add_argument("--positive-error-repeat", type=int, default=2)
    parser.add_argument("--hard-negative-repeat", type=int, default=1)
    parser.add_argument("--negative-cap-ratio", type=float, default=0.35)
    args = parser.parse_args()

    rng = random.Random(args.seed)
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    train_rows = load_compact_rows(args.train_compact, reason="gold-compact-train")
    exact_train_rows, train_exact_by_id = load_exact_rows(args.train_exact, reason="gold-exact-train")
    train_rows.extend(exact_train_rows)
    train_rows.extend(teacher_rows(args.teacher_exact, accept_unreviewed=args.accept_unreviewed_teacher))

    error_gold_rows, error_exact_by_id = load_exact_rows(args.error_gold_jsonl, reason="error-gold-reference")
    del error_gold_rows
    exact_by_id = {**train_exact_by_id, **error_exact_by_id}
    mined_rows, mined_counts = mine_error_queue(
        args.error_queue,
        exact_by_id,
        positive_repeat=args.positive_error_repeat,
        hard_negative_repeat=args.hard_negative_repeat,
    )
    train_rows.extend(mined_rows)

    train_rows = dedupe_rows(train_rows)
    train_rows = balanced_curriculum(
        train_rows,
        org_boost=args.org_boost,
        person_boost=args.person_boost,
        location_boost=args.location_boost,
        negative_cap_ratio=args.negative_cap_ratio,
    )
    rng.shuffle(train_rows)

    validation_rows = load_compact_rows(args.validation_compact, reason="gold-compact-validation")
    validation_exact_rows, _ = load_exact_rows(args.validation_exact, reason="gold-exact-validation")
    validation_rows.extend(validation_exact_rows)
    validation_rows = dedupe_rows(validation_rows)

    train_path = output_dir / "ner-train.distilled.jsonl"
    validation_path = output_dir / "ner-validation.distilled.jsonl"
    report_path = output_dir / "distillation-corpus-report.json"
    write_jsonl(train_path, train_rows)
    write_jsonl(validation_path, validation_rows)

    report = {
        "kind": "veilstream-distillation-corpus-v1",
        "train": str(train_path),
        "validation": str(validation_path),
        "trainSummary": summarize(train_rows),
        "validationSummary": summarize(validation_rows),
        "minedErrorQueue": dict(mined_counts.most_common()),
        "leakageWarnings": leakage_warnings(
            [
                *args.train_compact,
                *args.train_exact,
                *args.teacher_exact,
                *args.error_queue,
                *args.error_gold_jsonl,
            ],
        ),
        "releaseUse": "Allowed only if leakageWarnings is empty and final held-out exact-span gates pass.",
    }
    report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
