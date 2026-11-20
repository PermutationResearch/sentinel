#!/usr/bin/env python3
"""Normalize external PII benchmark rows into VeilStream exact-span eval JSONL.

Accepted input shapes include:
- {"text": "...", "entities": [{"label": "PER", "start": 0, "end": 4}]}
- {"full_text": "...", "spans": [{"type": "PERSON_NAME", "start_offset": 0, "end_offset": 4}]}
- {"tokens": ["Nina"], "labels": ["B-PER"]}

By default this keeps only PERSON, LOCATION, and ORG because the ONNX model
covers semantic NER while browser regex/local-heuristic handles structured PII.
Use --all-labels when normalizing a mixed structured-PII benchmark for other
analysis.
"""

from __future__ import annotations

import argparse
import json
import re
from collections import Counter
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from pii_labels import canonical_label, split_bio, to_model_entity_label


TEXT_KEYS = ("text", "full_text", "content", "document", "prompt", "sentence")
ENTITY_LIST_KEYS = ("entities", "spans", "annotations", "pii")
LABEL_KEYS = ("label", "type", "entity", "category", "tag", "class")
VALUE_KEYS = ("text", "value", "span", "surface", "entity_text")
START_KEYS = ("start", "start_offset", "begin", "begin_offset", "char_start")
END_KEYS = ("end", "end_offset", "stop", "stop_offset", "char_end")
TOKEN_LABEL_KEYS = ("labels", "ner_tags", "tags", "bio_labels")
CCR_PLACEHOLDER_RE = re.compile(r"^<<ccr:[^>]+>>$")
NO_SPACE_BEFORE = set(",.;:!?%)]}\"'")
NO_SPACE_AFTER = set("([{\"'")


def load_rows(path: Path) -> List[Dict[str, Any]]:
    text = path.read_text(encoding="utf-8")
    stripped = text.strip()
    if not stripped:
        return []
    if stripped.startswith("["):
        payload = json.loads(stripped)
        if not isinstance(payload, list):
            raise ValueError(f"{path} JSON payload must be a list")
        return [row for row in payload if isinstance(row, dict)]
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def row_text(row: Dict[str, Any]) -> str:
    tokens = row.get("tokens")
    if isinstance(tokens, list) and token_labels(row) and not has_explicit_entity_list(row):
        return tokens_to_text(tokens)

    for key in TEXT_KEYS:
        value = row.get(key)
        if isinstance(value, str) and not CCR_PLACEHOLDER_RE.match(value):
            return value

    if isinstance(tokens, list):
        return tokens_to_text(tokens)
    raise ValueError("row missing text/full_text/content/document/prompt/sentence/tokens")


def tokens_to_text(tokens: Sequence[Any]) -> str:
    text, _ = detokenize_tokens(tokens)
    return text


def detokenize_tokens(tokens: Sequence[Any]) -> Tuple[str, List[Tuple[int, int]]]:
    text_parts: List[str] = []
    offsets: List[Tuple[int, int]] = []
    cursor = 0

    for token in tokens:
        raw_piece = str(token)
        if raw_piece.startswith("##"):
            separator = ""
            piece = raw_piece[2:]
        else:
            piece = raw_piece
            separator = token_separator(text_parts, piece)

        if separator:
            text_parts.append(separator)
            cursor += len(separator)

        start = cursor
        text_parts.append(piece)
        cursor += len(piece)
        offsets.append((start, cursor))

    return "".join(text_parts), offsets


def token_separator(text_parts: Sequence[str], piece: str) -> str:
    if not text_parts:
        return ""
    previous = text_parts[-1]
    if not piece:
        return ""
    if piece in NO_SPACE_BEFORE:
        return ""
    if previous and previous[-1] in NO_SPACE_AFTER:
        return ""
    return " "


def has_explicit_entity_list(row: Dict[str, Any]) -> bool:
    for key in ENTITY_LIST_KEYS:
        value = row.get(key)
        if isinstance(value, list) and any(isinstance(item, dict) for item in value):
            return True
    return False


def token_labels(row: Dict[str, Any]) -> Optional[Sequence[Any]]:
    for key in TOKEN_LABEL_KEYS:
        value = row.get(key)
        if isinstance(value, list):
            return value
    return None


def token_offsets(tokens: Sequence[Any]) -> List[Tuple[int, int]]:
    _, offsets = detokenize_tokens(tokens)
    return offsets


def extract_entities_from_tokens(row: Dict[str, Any]) -> List[Dict[str, Any]]:
    tokens = row.get("tokens")
    labels = token_labels(row)
    if not isinstance(tokens, list) or not labels:
        return []
    text = tokens_to_text(tokens)
    offsets = token_offsets(tokens)
    entities: List[Dict[str, Any]] = []
    active: Optional[Dict[str, Any]] = None

    for label, (start, end) in zip(labels, offsets):
        prefix, entity = split_bio(label)
        if prefix == "O" or entity == "O":
            if active:
                active["text"] = text[active["start"]:active["end"]]
                entities.append(active)
            active = None
            continue

        if prefix == "B" or not active or active["label"] != entity:
            if active:
                active["text"] = text[active["start"]:active["end"]]
                entities.append(active)
            active = {"label": entity, "start": start, "end": end}
        else:
            active["end"] = end

    if active:
        active["text"] = text[active["start"]:active["end"]]
        entities.append(active)
    return entities


def raw_entities(row: Dict[str, Any]) -> Iterable[Dict[str, Any]]:
    for key in ENTITY_LIST_KEYS:
        value = row.get(key)
        if isinstance(value, list):
            yielded = False
            for item in value:
                if isinstance(item, dict):
                    yielded = True
                    yield item
            if yielded:
                return
    yield from extract_entities_from_tokens(row)


def first_value(raw: Dict[str, Any], keys: Sequence[str]) -> Any:
    for key in keys:
        if key in raw:
            return raw[key]
    return None


def normalize_entity(text: str, raw: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    label = canonical_label(first_value(raw, LABEL_KEYS))
    if label == "O":
        return None

    start = first_value(raw, START_KEYS)
    end = first_value(raw, END_KEYS)
    value = first_value(raw, VALUE_KEYS)
    if not isinstance(start, int) or not isinstance(end, int):
        if not isinstance(value, str) or not value:
            return None
        start = text.casefold().find(value.casefold())
        if start < 0:
            return None
        end = start + len(value)

    if start < 0 or end <= start or end > len(text):
        return None

    return {
        "label": label,
        "text": text[start:end],
        "start": start,
        "end": end,
    }


def normalize_rows(
    rows: Iterable[Dict[str, Any]],
    source: str,
    model_labels_only: bool,
) -> Tuple[List[Dict[str, Any]], Counter[str]]:
    out: List[Dict[str, Any]] = []
    dropped = Counter()

    for index, row in enumerate(rows):
        try:
            text = row_text(row)
        except ValueError:
            dropped["missing_text"] += 1
            continue

        entities = [
            entity
            for entity in (normalize_entity(text, raw) for raw in raw_entities(row))
            if entity is not None
        ]
        if model_labels_only:
            entities = [
                entity
                for entity in entities
                if to_model_entity_label(entity["label"])
            ]
        if not entities:
            dropped["empty_entities_after_normalization"] += 1

        out.append({
            "id": str(row.get("id") or row.get("record_id") or f"{source}_{index}"),
            "source": source,
            "locale": row.get("locale") or row.get("language") or "unknown",
            "domain": row.get("domain") or row.get("dataset") or "external-pii-benchmark",
            "route": row.get("route") or "/external/pii-benchmark",
            "labelNormalization": "piibench-style-canonical-v1",
            "text": text,
            "entities": entities,
        })

    return out, dropped


def write_jsonl(path: Path, rows: Iterable[Dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, separators=(",", ":")))
            handle.write("\n")


def summarize(rows: List[Dict[str, Any]], dropped: Counter[str]) -> Dict[str, Any]:
    labels = Counter(
        entity["label"]
        for row in rows
        for entity in row.get("entities", [])
    )
    return {
        "rows": len(rows),
        "rowsWithEntities": sum(1 for row in rows if row.get("entities")),
        "entities": sum(len(row.get("entities", [])) for row in rows),
        "labels": dict(sorted(labels.items())),
        "dropped": dict(sorted(dropped.items())),
        "labelNormalization": "piibench-style-canonical-v1",
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--report", default="")
    parser.add_argument("--source", default="external-pii-benchmark")
    parser.add_argument("--all-labels", action="store_true")
    args = parser.parse_args()

    rows, dropped = normalize_rows(
        load_rows(Path(args.input)),
        args.source,
        model_labels_only=not args.all_labels,
    )
    write_jsonl(Path(args.output), rows)
    report = summarize(rows, dropped)
    print(json.dumps(report, indent=2, ensure_ascii=False))
    if args.report:
        report_path = Path(args.report)
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(
            json.dumps(report, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )


if __name__ == "__main__":
    main()
