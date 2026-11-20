#!/usr/bin/env python3
"""Generate teacher exact-span PII labels for VeilStream distillation.

This script deliberately runs only as an offline model-building tool. It should
not be used in the browser or API runtime. The output is a normalized exact-span
JSONL that must be sampled/adjudicated before release training.

Supported backends:
- transformers-token-classification: any Hugging Face token-classification NER
  model that returns start/end offsets, e.g. a strong PER/LOC/ORG teacher.
- gliner: GLiNER-style local model if `gliner` is installed in the model-build
  environment.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence

from pii_labels import canonical_label


LABEL_ALIASES = {
    "PER": "PERSON",
    "PERSON": "PERSON",
    "PERSON_NAME": "PERSON",
    "NAME": "PERSON",
    "LOC": "LOCATION",
    "LOCATION": "LOCATION",
    "GPE": "LOCATION",
    "ORG": "ORG",
    "ORGANIZATION": "ORG",
}
TEACHER_LABELS = ["person", "location", "organization"]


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
    if isinstance(value, str):
        return value
    tokens = row.get("tokens")
    if isinstance(tokens, list):
        return detokenize(tokens)
    return None


def detokenize(tokens: Sequence[Any]) -> str:
    out: List[str] = []
    no_space_before = set(",.;:!?%)]}\"'")
    no_space_after = set("([{\"'")
    for token in tokens:
        piece = str(token)
        if piece.startswith("##"):
            out.append(piece[2:])
        elif not out or piece in no_space_before or (out[-1] and out[-1][-1] in no_space_after):
            out.append(piece)
        else:
            out.append(" " + piece)
    return "".join(out)


def normalize_label(raw: Any) -> Optional[str]:
    label = canonical_label(str(raw).replace("B-", "").replace("I-", ""))
    return LABEL_ALIASES.get(label)


def clean_entity(text: str, label: Any, start: Any, end: Any, score: Any) -> Optional[Dict[str, Any]]:
    normalized = normalize_label(label)
    if normalized is None:
        return None
    if not isinstance(start, int) or not isinstance(end, int):
        return None
    if start < 0 or end <= start or end > len(text):
        return None
    surface = text[start:end]
    if not surface.strip():
        return None
    entity = {
        "label": normalized,
        "text": surface,
        "start": start,
        "end": end,
    }
    if isinstance(score, (float, int)):
        entity["confidence"] = float(score)
    return entity


def label_with_transformers(model_id: str, rows: Sequence[Dict[str, Any]], threshold: float) -> List[Dict[str, Any]]:
    from transformers import pipeline

    pipe = pipeline(
        "token-classification",
        model=model_id,
        tokenizer=model_id,
        aggregation_strategy="simple",
    )
    out: List[Dict[str, Any]] = []
    for row in rows:
        text = row_text(row)
        if not text:
            continue
        predictions = pipe(text)
        entities = []
        for prediction in predictions:
            score = float(prediction.get("score", 0.0))
            if score < threshold:
                continue
            entity = clean_entity(
                text,
                prediction.get("entity_group") or prediction.get("entity"),
                prediction.get("start"),
                prediction.get("end"),
                score,
            )
            if entity:
                entities.append(entity)
        out.append(output_row(row, text, entities, model_id, "transformers-token-classification", threshold))
    return out


def label_with_gliner(model_id: str, rows: Sequence[Dict[str, Any]], threshold: float) -> List[Dict[str, Any]]:
    from gliner import GLiNER

    model = GLiNER.from_pretrained(model_id)
    out: List[Dict[str, Any]] = []
    for row in rows:
        text = row_text(row)
        if not text:
            continue
        predictions = model.predict_entities(text, TEACHER_LABELS, threshold=threshold)
        entities = []
        for prediction in predictions:
            entity = clean_entity(
                text,
                prediction.get("label"),
                prediction.get("start"),
                prediction.get("end"),
                prediction.get("score"),
            )
            if entity:
                entities.append(entity)
        out.append(output_row(row, text, entities, model_id, "gliner", threshold))
    return out


def output_row(
    row: Dict[str, Any],
    text: str,
    entities: List[Dict[str, Any]],
    model_id: str,
    backend: str,
    threshold: float,
) -> Dict[str, Any]:
    return {
        "id": str(row.get("id") or row.get("rowId") or f"teacher-{abs(hash(text))}"),
        "source": row.get("source", "teacher-input"),
        "locale": row.get("locale", "unknown"),
        "domain": row.get("domain", "unknown"),
        "route": row.get("route", "/unknown"),
        "labelNormalization": "piibench-style-canonical-v1",
        "text": text,
        "entities": entities,
        "teacher": {
            "backend": backend,
            "modelId": model_id,
            "threshold": threshold,
            "requiresHumanAdjudication": True,
        },
        "reviewStatus": "pending",
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--backend", choices=["transformers-token-classification", "gliner"], required=True)
    parser.add_argument("--model-id", required=True)
    parser.add_argument("--threshold", type=float, default=0.6)
    parser.add_argument("--limit", type=int, default=0)
    args = parser.parse_args()

    rows = read_jsonl(Path(args.input))
    if args.limit:
        rows = rows[: args.limit]

    if args.backend == "transformers-token-classification":
        labeled = label_with_transformers(args.model_id, rows, args.threshold)
    else:
        labeled = label_with_gliner(args.model_id, rows, args.threshold)

    write_jsonl(Path(args.output), labeled)
    report = {
        "rows": len(labeled),
        "entities": sum(len(row.get("entities", [])) for row in labeled),
        "output": args.output,
        "backend": args.backend,
        "modelId": args.model_id,
        "requiresHumanAdjudication": True,
    }
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
