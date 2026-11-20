#!/usr/bin/env python3
"""Filter normalized external rows into a clean semantic NER corpus."""

from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path
from typing import Any, Dict, Iterable, List

from normalize_external_pii_benchmark import load_rows, normalize_rows
from semantic_ner_cleaning import clean_entities_for_semantic_ner


def write_jsonl(path: Path, rows: Iterable[Dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n")


def clean_rows(rows: List[Dict[str, Any]], drop_empty: bool) -> tuple[List[Dict[str, Any]], Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    dropped = Counter()
    kept_labels = Counter()
    input_entities = 0

    for row in rows:
        text = str(row.get("text", ""))
        input_entities += len(row.get("entities", []))
        entities = clean_entities_for_semantic_ner(text, row.get("entities", []), dropped)
        if drop_empty and not entities:
            dropped["empty_row_after_cleaning"] += 1
            continue
        for entity in entities:
            kept_labels[str(entity["label"])] += 1
        out.append({**row, "entities": entities, "semanticClean": "strict-semantic-ner-v1"})

    report = {
        "rowsIn": len(rows),
        "rowsOut": len(out),
        "inputEntities": input_entities,
        "outputEntities": sum(kept_labels.values()),
        "keptLabels": dict(sorted(kept_labels.items())),
        "dropped": dict(sorted(dropped.items())),
        "cleaning": "strict-semantic-ner-v1",
    }
    return out, report


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--report", required=True)
    parser.add_argument("--source", default="external-pii-benchmark")
    parser.add_argument("--already-normalized", action="store_true")
    parser.add_argument("--drop-empty", action="store_true")
    args = parser.parse_args()

    raw_rows = load_rows(Path(args.input))
    if args.already_normalized:
        rows = raw_rows
    else:
        rows, _ = normalize_rows(raw_rows, source=args.source, model_labels_only=True)

    cleaned, report = clean_rows(rows, args.drop_empty)
    write_jsonl(Path(args.output), cleaned)
    report_path = Path(args.report)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
