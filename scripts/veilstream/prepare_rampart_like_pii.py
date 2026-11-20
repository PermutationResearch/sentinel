#!/usr/bin/env python3
"""Prepare broad private-term BIO rows for a Rampart-like VeilStream model.

The raw PIIBench rows already contain token-level labels across many sources.
This converter maps that noisy taxonomy into the `rampart_like` label profile:
17 entity types / 35 BIO labels. Deterministic-only categories such as email,
URL, IP address, credit card, date, time, password, and crypto address are
intentionally dropped because VeilStream handles them in the structured lane.
"""

from __future__ import annotations

import argparse
import json
import random
from collections import Counter
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from pii_labels import label_space, to_model_entity_label


DETERMINISTIC_ONLY = {
    "CREDIT_CARD",
    "CREDIT_CARD_NUMBER",
    "CREDIT_DEBIT_CARD",
    "CRYPTO_ADDRESS",
    "DATE",
    "DATE_OF_BIRTH",
    "DATE_TIME",
    "EMAIL",
    "HTTP_COOKIE",
    "IP",
    "IP_ADDRESS",
    "IPV4",
    "IPV6",
    "PASSWORD",
    "TIME",
    "URL",
}

SIMPLE_ALIASES = {
    "ACCOUNT_NUMBER": "BANK_ACCOUNT",
    "BANK_ACCOUNT": "BANK_ACCOUNT",
    "BANK_ROUTING_NUMBER": "ROUTING_NUMBER",
    "BIC": "ROUTING_NUMBER",
    "CERTIFICATE_LICENSE_NUMBER": "GOVERNMENT_ID",
    "CITY": "CITY",
    "CUSTOMER_ID": "GOVERNMENT_ID",
    "DRIVER_LICENSE": "DRIVERS_LICENSE",
    "DRIVERS_LICENSE": "DRIVERS_LICENSE",
    "EMPLOYEE_ID": "GOVERNMENT_ID",
    "FAX_NUMBER": "PHONE",
    "FIRST_NAME": "GIVEN_NAME",
    "HEALTH_PLAN_BENEFICIARY_NUMBER": "MEDICAL_RECORD_NUMBER",
    "IBAN": "BANK_ACCOUNT",
    "LAST_NAME": "SURNAME",
    "LICENSE_PLATE": "GOVERNMENT_ID",
    "MEDICAL_RECORD": "MEDICAL_RECORD_NUMBER",
    "MEDICAL_RECORD_NUMBER": "MEDICAL_RECORD_NUMBER",
    "NATIONAL_ID": "GOVERNMENT_ID",
    "PASSPORT": "PASSPORT",
    "PASSPORT_NUMBER": "PASSPORT",
    "PHONE": "PHONE",
    "PHONE_NUMBER": "PHONE",
    "PIN": "GOVERNMENT_ID",
    "POSTCODE": "ZIP_CODE",
    "ROUTING_NUMBER": "ROUTING_NUMBER",
    "SSN": "TAX_ID",
    "STATE": "STATE",
    "TAX_ID": "TAX_ID",
    "TIN": "TAX_ID",
    "USER_NAME": "USERNAME",
    "USERNAME": "USERNAME",
    "ZIP": "ZIP_CODE",
    "ZIP_CODE": "ZIP_CODE",
}

ADDRESS_LABELS = {"ADDRESS", "STREET_ADDRESS"}
PERSON_LABELS = {"NAME", "PERSON", "PERSON_NAME", "PER"}


def read_jsonl(path: Path) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as handle:
        for line_no, line in enumerate(handle, 1):
            if not line.strip():
                continue
            row = json.loads(line)
            tokens = row.get("tokens")
            labels = row.get("labels")
            if not isinstance(tokens, list) or not isinstance(labels, list):
                raise ValueError(f"{path}:{line_no} must contain tokens and labels")
            if len(tokens) != len(labels):
                raise ValueError(f"{path}:{line_no} token/label length mismatch")
            rows.append(row)
    return rows


def write_jsonl(path: Path, rows: Iterable[Dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n")


def split_bio(label: object) -> Tuple[str, str]:
    raw = str(label or "O").strip()
    if not raw or raw == "O":
        return "O", "O"
    if "-" not in raw:
        return "B", normalize_source_label(raw)
    prefix, entity = raw.split("-", 1)
    prefix = prefix.upper()
    if prefix not in {"B", "I"}:
        prefix = "B"
    return prefix, normalize_source_label(entity)


def normalize_source_label(label: str) -> str:
    return label.strip().upper().replace("-", "_").replace(" ", "_")


def entity_runs(labels: Sequence[object]) -> List[Tuple[str, int, int]]:
    runs: List[Tuple[str, int, int]] = []
    active_label = ""
    active_start = 0
    for index, raw_label in enumerate([*labels, "O"]):
        prefix, label = split_bio(raw_label)
        if prefix == "O" or label == "O":
            if active_label:
                runs.append((active_label, active_start, index))
                active_label = ""
            continue
        if prefix == "B" or label != active_label:
            if active_label:
                runs.append((active_label, active_start, index))
            active_label = label
            active_start = index
    return runs


def is_wordish(token: str) -> bool:
    stripped = token.strip("#").strip()
    return any(char.isalnum() for char in stripped)


def assign_span(
    labels: List[str],
    start: int,
    end: int,
    entity: str,
    *,
    first_prefix: str = "B",
) -> None:
    first = True
    for index in range(start, end):
        prefix = first_prefix if first else "I"
        labels[index] = f"{prefix}-{entity}"
        first = False


def assign_person(labels: List[str], tokens: Sequence[str], start: int, end: int) -> None:
    word_indexes = [index for index in range(start, end) if is_wordish(str(tokens[index]))]
    if not word_indexes:
        return
    if len(word_indexes) == 1:
        assign_span(labels, word_indexes[0], word_indexes[0] + 1, "GIVEN_NAME")
        return
    surname_start = word_indexes[-1]
    assign_span(labels, word_indexes[0], surname_start, "GIVEN_NAME")
    assign_span(labels, surname_start, word_indexes[-1] + 1, "SURNAME")


def assign_address(labels: List[str], tokens: Sequence[str], start: int, end: int) -> None:
    street_open = False
    secondary_open = False
    for index in range(start, end):
        token = str(tokens[index]).strip("#")
        lower = token.lower().strip(".,")
        if not is_wordish(token):
            street_open = False
            secondary_open = False
            continue
        if token.isdigit() and labels[index] == "O":
            labels[index] = "B-BUILDING_NUMBER"
            street_open = False
            secondary_open = False
        elif lower in {"apt", "apartment", "suite", "unit", "ste", "#"}:
            labels[index] = "B-SECONDARY_ADDRESS"
            street_open = False
            secondary_open = True
        elif labels[index] == "O":
            if secondary_open:
                labels[index] = "I-SECONDARY_ADDRESS"
            else:
                labels[index] = ("I" if street_open else "B") + "-STREET_NAME"
                street_open = True


def convert_labels(tokens: Sequence[str], raw_labels: Sequence[object]) -> List[str]:
    labels = ["O"] * len(raw_labels)
    for source_label, start, end in entity_runs(raw_labels):
        if source_label in DETERMINISTIC_ONLY:
            continue
        if source_label in PERSON_LABELS:
            assign_person(labels, tokens, start, end)
            continue
        if source_label in ADDRESS_LABELS:
            assign_address(labels, tokens, start, end)
            continue
        target = SIMPLE_ALIASES.get(source_label)
        if target is None:
            target = to_model_entity_label(source_label, profile="rampart_like")
        if target:
            assign_span(labels, start, end, target)
    return labels


def token_surface(token: str) -> str:
    if token == "[UNK]":
        return ""
    return token[2:] if token.startswith("##") else token


def token_offsets(text: str, tokens: Sequence[str]) -> List[Optional[Tuple[int, int]]]:
    offsets: List[Optional[Tuple[int, int]]] = []
    cursor = 0
    lower_text = text.casefold()
    for token in tokens:
        surface = token_surface(str(token))
        if not surface:
            offsets.append(None)
            continue
        index = lower_text.find(surface.casefold(), cursor)
        if index < 0:
            index = lower_text.find(surface.casefold())
        if index < 0:
            offsets.append(None)
            continue
        end = index + len(surface)
        offsets.append((index, end))
        cursor = end
    return offsets


def entities_from_labels(
    text: str,
    tokens: Sequence[str],
    labels: Sequence[str],
) -> List[Dict[str, Any]]:
    offsets = token_offsets(text, tokens)
    entities: List[Dict[str, Any]] = []
    for label, start_index, end_index in entity_runs(labels):
        span_offsets = [
            item
            for item in offsets[start_index:end_index]
            if item is not None
        ]
        if not span_offsets:
            continue
        start = min(item[0] for item in span_offsets)
        end = max(item[1] for item in span_offsets)
        if start < end:
            entities.append({
                "label": label,
                "text": text[start:end],
                "start": start,
                "end": end,
            })
    return entities


def convert_row(row: Dict[str, Any], row_id: str) -> Dict[str, Any]:
    tokens = [str(token) for token in row["tokens"]]
    labels = convert_labels(tokens, row["labels"])
    text = str(row.get("text", " ".join(tokens).replace(" ##", "")))
    return {
        "id": row.get("id") or row_id,
        "source": row.get("source", "piibench-raw"),
        "locale": row.get("locale", "unknown"),
        "domain": row.get("domain", "external-pii-benchmark"),
        "route": row.get("route", "/external/pii-benchmark"),
        "labelProfile": "rampart_like",
        "text": text,
        "entities": entities_from_labels(text, tokens, labels),
        "tokens": tokens,
        "labels": labels,
    }


def summarize(rows: Sequence[Dict[str, Any]], dropped: Counter[str]) -> Dict[str, Any]:
    mentions = Counter(
        str(label)[2:]
        for row in rows
        for label in row["labels"]
        if isinstance(label, str) and label.startswith("B-")
    )
    return {
        "rows": len(rows),
        "rowsWithEntities": sum(any(label != "O" for label in row["labels"]) for row in rows),
        "tokens": sum(len(row["tokens"]) for row in rows),
        "entityMentions": dict(sorted(mentions.items())),
        "droppedSourceLabels": dict(sorted(dropped.items())),
        "labelSpace": label_space("rampart_like"),
        "labelProfile": "rampart_like",
    }


def row_entity_labels(row: Dict[str, Any]) -> set[str]:
    return {
        str(label)[2:]
        for label in row["labels"]
        if isinstance(label, str) and label.startswith("B-")
    }


def balance_training_rows(
    rows: Sequence[Dict[str, Any]],
    *,
    rare_min_rows: int,
    negative_limit: int,
    seed: int,
) -> List[Dict[str, Any]]:
    rng = random.Random(seed)
    positives: List[Dict[str, Any]] = []
    negatives: List[Dict[str, Any]] = []
    by_label: Dict[str, List[Dict[str, Any]]] = {label[2:]: [] for label in label_space("rampart_like") if label.startswith("B-")}

    for row in rows:
        labels = row_entity_labels(row)
        if labels:
            positives.append(row)
            for label in labels:
                by_label.setdefault(label, []).append(row)
        else:
            negatives.append(row)

    balanced = list(positives)
    for label, label_rows in sorted(by_label.items()):
        if not label_rows or len(label_rows) >= rare_min_rows:
            continue
        needed = rare_min_rows - len(label_rows)
        balanced.extend(rng.choice(label_rows) for _ in range(needed))

    if negative_limit > 0 and len(negatives) > negative_limit:
        balanced.extend(rng.sample(negatives, negative_limit))
    else:
        balanced.extend(negatives)

    rng.shuffle(balanced)
    return balanced


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", action="append", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--balanced-train-output", default="")
    parser.add_argument("--rare-min-rows", type=int, default=750)
    parser.add_argument("--negative-limit", type=int, default=2000)
    parser.add_argument("--seed", type=int, default=1729)
    parser.add_argument("--report", default="")
    args = parser.parse_args()

    rows: List[Dict[str, Any]] = []
    dropped: Counter[str] = Counter()
    for raw_path in args.input:
        for offset, row in enumerate(read_jsonl(Path(raw_path))):
            converted = convert_row(row, f"{Path(raw_path).stem}_{offset}")
            rows.append(converted)
            for _, source_label in (split_bio(label) for label in row["labels"]):
                if source_label in DETERMINISTIC_ONLY:
                    dropped[source_label] += 1

    write_jsonl(Path(args.output), rows)
    report = summarize(rows, dropped)
    if args.balanced_train_output:
        balanced_rows = balance_training_rows(
            rows,
            rare_min_rows=args.rare_min_rows,
            negative_limit=args.negative_limit,
            seed=args.seed,
        )
        write_jsonl(Path(args.balanced_train_output), balanced_rows)
        report["balancedTraining"] = {
            "output": args.balanced_train_output,
            "rareMinRows": args.rare_min_rows,
            "negativeLimit": args.negative_limit,
            "seed": args.seed,
            **summarize(balanced_rows, Counter()),
        }
    print(json.dumps(report, indent=2, ensure_ascii=False))
    if args.report:
        report_path = Path(args.report)
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
