#!/usr/bin/env python3
"""Prepare PIIBench-style rows for compact VeilStream NER fine-tuning.

The public PIIBench dataset mixes word-level tokens, WordPiece-looking tokens,
structured PII labels, and broad NER labels. The browser ONNX model only covers
PERSON, LOCATION, and ORG, so this script:

- normalizes source labels with the same PIIBench-style canonical map used by
  external exact-span eval;
- keeps only PERSON, LOCATION, and ORG;
- rebuilds a simple word/punctuation token sequence from normalized text;
- writes compact BIO labels in the trainer's `PER`, `LOC`, `ORG` label space.

It is intentionally deterministic and small enough for bounded dataset slices.
"""

from __future__ import annotations

import argparse
import json
import re
from collections import Counter
from pathlib import Path
from typing import Any, Dict, Iterable, List, Tuple

from normalize_external_pii_benchmark import load_rows, normalize_rows
from pii_labels import MODEL_ENTITY_LABELS, canonical_label


TOKEN_RE = re.compile(r"\w+(?:[-']\w+)*|[^\w\s]", re.UNICODE)


def tokenize_with_offsets(text: str) -> List[Tuple[str, int, int]]:
    return [(match.group(0), match.start(), match.end()) for match in TOKEN_RE.finditer(text)]


def overlaps(start: int, end: int, entity: Dict[str, Any]) -> bool:
    return start < int(entity["end"]) and end > int(entity["start"])


def compact_row(row: Dict[str, Any]) -> Dict[str, Any]:
    text = str(row["text"])
    entities = sorted(
        [
            entity
            for entity in row.get("entities", [])
            if MODEL_ENTITY_LABELS.get(canonical_label(entity.get("label")))
        ],
        key=lambda item: (int(item["start"]), int(item["end"])),
    )

    tokens_with_offsets = tokenize_with_offsets(text)
    tokens = [token for token, _, _ in tokens_with_offsets]
    labels = ["O"] * len(tokens)

    for entity in entities:
        canonical = canonical_label(entity["label"])
        model_label = MODEL_ENTITY_LABELS[canonical]
        first = True
        for index, (_, start, end) in enumerate(tokens_with_offsets):
            if not overlaps(start, end, entity):
                continue
            labels[index] = f"{'B' if first else 'I'}-{model_label}"
            first = False

    return {
        "id": row.get("id"),
        "source": row.get("source"),
        "locale": row.get("locale", "unknown"),
        "domain": row.get("domain", "external-pii-benchmark"),
        "route": row.get("route", "/external/pii-benchmark"),
        "tokens": tokens,
        "labels": labels,
    }


def write_jsonl(path: Path, rows: Iterable[Dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, separators=(",", ":")))
            handle.write("\n")


def summarize(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    labels = Counter(
        label[2:]
        for row in rows
        for label in row["labels"]
        if isinstance(label, str) and label.startswith("B-")
    )
    token_count = sum(len(row["tokens"]) for row in rows)
    entity_rows = sum(any(label != "O" for label in row["labels"]) for row in rows)
    return {
        "rows": len(rows),
        "rowsWithEntities": entity_rows,
        "tokens": token_count,
        "entityMentions": dict(sorted(labels.items())),
        "labelSpace": ["O", "B-PER", "I-PER", "B-LOC", "I-LOC", "B-ORG", "I-ORG"],
        "labelNormalization": "piibench-style-canonical-v1",
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--report", default="")
    parser.add_argument("--source", default="piibench")
    args = parser.parse_args()

    normalized, _ = normalize_rows(
        load_rows(Path(args.input)),
        source=args.source,
        model_labels_only=True,
    )
    rows = [compact_row(row) for row in normalized]
    write_jsonl(Path(args.output), rows)
    report = summarize(rows)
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
