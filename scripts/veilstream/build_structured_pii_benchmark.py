#!/usr/bin/env python3
"""Build a structured-PII benchmark for the VeilStream browser pattern detectors.

Rows come from the test splits of licence-clean sources already in
data/veilstream/clean-sources: Nemotron-PII (CC BY 4.0) and Gretel PII-masking EN v1
(Apache-2.0) for the English set; with --language, Gretel synthetic PII finance multilingual
(Apache-2.0) rows in that language instead (its French rows are labelled "France"). Each row keeps the labels VeilStream's structured lane claims to cover,
mapped to the labels scripts/veilstream/eval-browser-privacy.ts scores. Gold values of
other kinds (passwords, medical record numbers, API keys, ...) go to `uncovered`, and
names, companies and places (the model's lane) to `semantic`. eval-browser-privacy.ts ignores
both; eval-structured-pii.ts uses them to tell unsupported spans from real values.

Output (one JSON object per line, the eval's row format):
  {"id", "source", "text", "mustRedact": [...], "mustRedactEntities": [{"text", "label"}],
   "uncovered": [{"text", "label"}], "semantic": [{"text", "label"}]}

Usage: build_structured_pii_benchmark.py [--nemotron 3000] [--gretel 1000] [--seed 7] [--output PATH]
       build_structured_pii_benchmark.py --language France [--output PATH]
"""

from __future__ import annotations

import argparse
import ast
import json
import random
from collections import Counter
from pathlib import Path

import pyarrow.parquet as pq

REPO = Path(__file__).resolve().parents[2]
SOURCES = REPO / "data/veilstream/clean-sources"
DEFAULT_OUTPUT = REPO / "data/veilstream/structured/structured-pii-benchmark.jsonl"

# Source label -> eval label. Only date_of_birth stands for DATE: a plain date is not PII on its own.
COVERED = {
    "email": "EMAIL",
    "url": "URL",
    "phone_number": "PHONE",
    "fax_number": "PHONE",
    "credit_debit_card": "CREDIT_CARD",
    "credit_card_number": "CREDIT_CARD",
    "ssn": "SSN",
    "account_number": "ACCOUNT_NUMBER",
    "street_address": "ADDRESS",
    "address": "ADDRESS",
    "date_of_birth": "DATE",
    "ipv4": "IP_ADDRESS",
    "ipv6": "IP_ADDRESS",
}
# Gretel finance also labels bank account numbers by scheme.
FINANCE_COVERED = {**COVERED, "iban": "ACCOUNT_NUMBER", "bban": "ACCOUNT_NUMBER"}
SEMANTIC = {"first_name", "last_name", "name", "company_name", "city", "state", "country", "county"}


def parse(value):
    if isinstance(value, str):
        try:
            return json.loads(value)
        except json.JSONDecodeError:
            return ast.literal_eval(value)
    return value or []


def nemotron_rows():
    table = pq.read_table(SOURCES / "nvidia__Nemotron-PII/default-test.parquet", columns=["uid", "text", "spans"])
    for uid, text, spans in zip(*(table.column(c).to_pylist() for c in ("uid", "text", "spans"))):
        yield f"nemotron-pii:test:{uid}", "nemotron-pii", text, [
            (text[int(s["start"]) : int(s["end"])], s["label"]) for s in parse(spans)
        ]


def gretel_rows():
    table = pq.read_table(SOURCES / "gretelai__gretel-pii-masking-en-v1/default-test.parquet", columns=["uid", "text", "entities"])
    for uid, text, entities in zip(*(table.column(c).to_pylist() for c in ("uid", "text", "entities"))):
        yield f"gretel-pii:test:{uid}", "gretel-pii", text, [
            (e["entity"], t) for e in parse(entities) for t in (e.get("types") or [])
        ]


def gretel_finance_rows(language):
    path = SOURCES / "gretelai__synthetic_pii_finance_multilingual/default-test.parquet"
    table = pq.read_table(path, columns=["index", "language", "generated_text", "pii_spans"])
    columns = (table.column(c).to_pylist() for c in ("index", "language", "generated_text", "pii_spans"))
    for index, row_language, text, spans in zip(*columns):
        if row_language == language:
            yield f"gretel-finance:test:{index}", "gretel-finance", text, [
                (text[int(s["start"]) : int(s["end"])], s["label"]) for s in parse(spans)
            ]


def build_row(row_id, source, text, gold, covered=COVERED):
    """The eval row for one document, or None when it holds no covered value."""
    expected, uncovered, semantic, seen, stats = [], [], [], set(), Counter()
    for value, label in gold:
        value = (value or "").strip()
        if not value or value not in text:
            stats["dropped_value_not_in_text"] += 1
            continue
        if label in covered:
            key = (value, covered[label])
            if key not in seen:
                seen.add(key)
                expected.append({"text": value, "label": covered[label]})
                stats[f"covered:{covered[label]}"] += 1
        elif label in SEMANTIC:
            semantic.append({"text": value, "label": label})
        else:
            uncovered.append({"text": value, "label": label})
            stats[f"uncovered:{label}"] += 1
    if not expected:
        return None
    return {
        "id": row_id,
        "source": source,
        "text": text,
        "mustRedact": [e["text"] for e in expected],
        "mustRedactEntities": expected,
        "uncovered": uncovered,
        "semantic": semantic,
        "_stats": stats,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--nemotron", type=int, default=3000)
    parser.add_argument("--gretel", type=int, default=1000)
    parser.add_argument("--seed", type=int, default=7)
    parser.add_argument("--language", help="Gretel finance language instead of the English set, e.g. France")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    stats: Counter[str] = Counter()
    rows = []
    if args.language:
        rows = [r for r in (build_row(*raw, covered=FINANCE_COVERED) for raw in gretel_finance_rows(args.language)) if r]
        stats[f"rows:gretel-finance:{args.language}"] = len(rows)
        output = args.output or DEFAULT_OUTPUT.with_name(f"structured-pii-benchmark-{args.language.lower()}.jsonl")
    else:
        for name, source_rows, count in (("nemotron-pii", nemotron_rows, args.nemotron), ("gretel-pii", gretel_rows, args.gretel)):
            built = [r for r in (build_row(*raw) for raw in source_rows()) if r]
            random.Random(args.seed).shuffle(built)
            rows += built[:count]
            stats[f"rows:{name}"] = min(count, len(built))
        output = args.output or DEFAULT_OUTPUT
    for row in rows:
        stats.update(row.pop("_stats"))
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")
    print(json.dumps({"output": str(output), **dict(sorted(stats.items()))}, indent=2))


if __name__ == "__main__":
    main()
