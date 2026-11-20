#!/usr/bin/env python3
"""Build train-owned gold correction rows from Rampart-like teacher conflicts.

The teacher ensemble review queue is full of high-value rows: multiple teachers
predicted PII but disagreed on labels or boundaries. When those rows come from a
training split with gold exact spans, we can safely turn the conflict into a
supervised correction slice for the next student instead of waiting on manual
review.

Do not point this at held-out eval/test gold if the output will be used for
training. The sidecar report records every input so leakage audits have a
concrete trail.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, Iterable, List, Sequence, Tuple


ReviewRow = Dict[str, Any]
GoldRow = Dict[str, Any]


def read_jsonl(path: Path) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as handle:
        for line_no, line in enumerate(handle, 1):
            if not line.strip():
                continue
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path}:{line_no}: invalid JSONL") from exc
    return rows


def write_jsonl(path: Path, rows: Iterable[Dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n")


def stable_id(*parts: object) -> str:
    payload = "\n".join(str(part) for part in parts)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:20]


def normalize_entity(text: str, raw: Dict[str, Any]) -> Dict[str, Any] | None:
    label = str(raw.get("label") or "").strip().upper().replace("-", "_").replace(" ", "_")
    start = raw.get("start")
    end = raw.get("end")
    if not label or not isinstance(start, int) or not isinstance(end, int):
        return None
    if start < 0 or end <= start or end > len(text):
        return None
    surface = text[start:end]
    if not surface.strip():
        return None
    return {"label": label, "text": surface, "start": start, "end": end}


def has_entity(row: GoldRow) -> bool:
    labels = row.get("labels")
    if isinstance(labels, list):
        return any(str(label) != "O" for label in labels)
    return bool(row.get("entities"))


def gold_exact_row(gold: GoldRow, row_id: str, review_kinds: Sequence[str], slice_name: str) -> GoldRow:
    text = str(gold.get("text") or "")
    entities = [
        entity
        for entity in (normalize_entity(text, raw) for raw in gold.get("entities", []))
        if entity is not None
    ]
    return {
        "id": f"{slice_name}.{row_id}",
        "source": f"teacher-conflict-gold-correction:{slice_name}",
        "originalId": row_id,
        "locale": gold.get("locale", "unknown"),
        "domain": gold.get("domain", "unknown"),
        "route": gold.get("route", "/unknown"),
        "labelProfile": gold.get("labelProfile", "rampart_like"),
        "text": text,
        "entities": entities,
        "reviewKinds": sorted(set(review_kinds)),
        "reviewStatus": "accepted-gold-train-owned",
        "requiresHumanAdjudication": False,
        "curationNote": "Gold exact-span row selected because teacher ensemble produced a conflict on this train-owned example.",
    }


def gold_compact_row(gold: GoldRow, row_id: str, review_kinds: Sequence[str], slice_name: str) -> GoldRow:
    compact = {
        key: gold[key]
        for key in (
            "source",
            "locale",
            "domain",
            "route",
            "labelProfile",
            "tokens",
            "labels",
        )
        if key in gold
    }
    compact["id"] = f"{slice_name}.{row_id}"
    compact["originalId"] = row_id
    compact["source"] = f"teacher-conflict-gold-correction:{slice_name}"
    compact["curriculumReason"] = "teacher-conflict-gold-correction"
    compact["reviewKinds"] = sorted(set(review_kinds))
    compact["reviewStatus"] = "accepted-gold-train-owned"
    return compact


def load_review_index(paths: Sequence[str]) -> Tuple[Dict[str, List[ReviewRow]], Counter[str]]:
    by_row_id: Dict[str, List[ReviewRow]] = defaultdict(list)
    stats: Counter[str] = Counter()
    for raw_path in paths:
        for row in read_jsonl(Path(raw_path)):
            row_id = str(row.get("rowId") or "")
            if not row_id:
                stats["missing_row_id"] += 1
                continue
            by_row_id[row_id].append(row)
            stats[f"kind:{row.get('kind', 'unknown')}"] += 1
            stats["review_items"] += 1
    stats["review_rows"] = len(by_row_id)
    return by_row_id, stats


def load_gold_index(paths: Sequence[str]) -> Dict[str, GoldRow]:
    gold_by_id: Dict[str, GoldRow] = {}
    for raw_path in paths:
        for row in read_jsonl(Path(raw_path)):
            row_id = str(row.get("id") or row.get("rowId") or "")
            if row_id and row_id not in gold_by_id:
                gold_by_id[row_id] = row
    return gold_by_id


def select_rows(
    review_by_id: Dict[str, List[ReviewRow]],
    gold_by_id: Dict[str, GoldRow],
    *,
    negative_cap_ratio: float,
    seed: int,
) -> Tuple[List[Tuple[str, GoldRow, List[ReviewRow]]], Counter[str]]:
    positives: List[Tuple[str, GoldRow, List[ReviewRow]]] = []
    negatives: List[Tuple[str, GoldRow, List[ReviewRow]]] = []
    stats: Counter[str] = Counter()

    for row_id, reviews in review_by_id.items():
        gold = gold_by_id.get(row_id)
        if gold is None:
            stats["missing_gold"] += 1
            continue
        if not isinstance(gold.get("tokens"), list) or not isinstance(gold.get("labels"), list):
            stats["gold_missing_compact_labels"] += 1
            continue
        if len(gold["tokens"]) != len(gold["labels"]):
            stats["gold_token_label_length_mismatch"] += 1
            continue
        target = positives if has_entity(gold) else negatives
        target.append((row_id, gold, reviews))

    rng = random.Random(seed)
    rng.shuffle(negatives)
    negative_cap = int(len(positives) * max(0.0, negative_cap_ratio))
    selected_negatives = negatives[:negative_cap]

    stats["positive_rows"] = len(positives)
    stats["negative_rows"] = len(negatives)
    stats["selected_negative_rows"] = len(selected_negatives)
    stats["selected_rows"] = len(positives) + len(selected_negatives)
    return [*positives, *selected_negatives], stats


def summarize(rows: Sequence[GoldRow]) -> Counter[str]:
    stats: Counter[str] = Counter()
    for row in rows:
        stats["rows"] += 1
        for label in row.get("labels", []):
            value = str(label)
            if value != "O":
                stats[f"label:{value.removeprefix('B-').removeprefix('I-')}"] += 1
        for kind in row.get("reviewKinds", []):
            stats[f"reviewKind:{kind}"] += 1
    return stats


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--review-queue", action="append", required=True)
    parser.add_argument("--gold-jsonl", action="append", required=True)
    parser.add_argument("--compact-output", required=True)
    parser.add_argument("--exact-output", required=True)
    parser.add_argument("--report", required=True)
    parser.add_argument("--slice-name", default="rampart-review-gold-corrections-v1")
    parser.add_argument("--negative-cap-ratio", type=float, default=0.35)
    parser.add_argument("--seed", type=int, default=17)
    args = parser.parse_args()

    review_by_id, review_stats = load_review_index(args.review_queue)
    gold_by_id = load_gold_index(args.gold_jsonl)
    selected, selection_stats = select_rows(
        review_by_id,
        gold_by_id,
        negative_cap_ratio=args.negative_cap_ratio,
        seed=args.seed,
    )

    compact_rows: List[GoldRow] = []
    exact_rows: List[GoldRow] = []
    for row_id, gold, reviews in sorted(selected, key=lambda item: item[0]):
        kinds = [str(review.get("kind") or "unknown") for review in reviews]
        compact_rows.append(gold_compact_row(gold, row_id, kinds, args.slice_name))
        exact_rows.append(gold_exact_row(gold, row_id, kinds, args.slice_name))

    write_jsonl(Path(args.compact_output), compact_rows)
    write_jsonl(Path(args.exact_output), exact_rows)

    report = {
        "kind": "veilstream-rampart-review-gold-corrections-v1",
        "sliceName": args.slice_name,
        "reviewQueues": args.review_queue,
        "goldJsonl": args.gold_jsonl,
        "compactOutput": args.compact_output,
        "exactOutput": args.exact_output,
        "negativeCapRatio": args.negative_cap_ratio,
        "review": dict(review_stats),
        "selection": dict(selection_stats),
        "summary": dict(summarize(compact_rows)),
        "leakageWarnings": [],
        "releaseUse": "Training use is allowed only for train-owned gold inputs; held-out gates must remain separate.",
        "fingerprint": stable_id(args.review_queue, args.gold_jsonl, len(compact_rows), len(exact_rows)),
    }
    Path(args.report).parent.mkdir(parents=True, exist_ok=True)
    Path(args.report).write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
