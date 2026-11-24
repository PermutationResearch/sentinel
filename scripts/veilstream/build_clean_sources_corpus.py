#!/usr/bin/env python3
"""Build VeilStream PERSON/LOCATION/ORG sets from commercially usable sources only.

Inputs are the parquet files in data/veilstream/clean-sources (licences and credits in
SOURCES.md there): Nemotron-PII and MultiCoNER v2 English (CC BY 4.0), Gretel PII-masking
en v1 (Apache-2.0) and, only with --include-gretel-finance, Gretel synthetic finance
(Apache-2.0). Gretel finance is off by default because it labels no places: about 30% of
its English rows mention a known place name outside any labelled span (5% for the other
sources), which would teach the model that places are not personal data.

Text keeps its original case. A document is dropped, never kept with a missing label, when
one of its mapped entities cannot be located, fails the strict span checks in
semantic_ner_cleaning.py, or overlaps another entity. MultiCoNER is lower-case by design,
so its lower-case multi-word names are not rejected for being lower-case. Long documents
are cut into windows of whole sentences that never split an entity.

Outputs (in --output-dir):
  clean-{train,validation,test}.exact.jsonl  text + exact-span entities (the eval format)
  clean-{train,validation}.bio.jsonl         word tokens + BIO labels (train_ner.py format)
  clean-report.json                          counts, drops, options and input file hashes

Run with a Python that has pyarrow, for example:
  python3 scripts/veilstream/build_clean_sources_corpus.py
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, Iterator, List, Optional, Sequence, Tuple

from prepare_clean_semantic_ner import bio_tags, tokenize_with_offsets
from semantic_ner_cleaning import is_clean_semantic_surface, trim_span

Entity = Dict[str, Any]
Record = Dict[str, Any]

LABEL_NORMALIZATION = "clean-sources-v1"
SEMANTIC_CLEAN = "strict-semantic-ner-v1"
NAME_PARTS = {"first_name", "last_name"}
# Gretel puts the title inside 6% of its name spans ("Mr. Jennifer Garner"); Nemotron
# never does. Person spans start at the name so the sources agree on boundaries.
PERSON_TITLE_RE = re.compile(r"(?:Mr|Mrs|Ms|Miss|Mx|Dr|Prof)\.?\s+", re.IGNORECASE)

NEMOTRON_LABELS = {
    "first_name": "PERSON",
    "last_name": "PERSON",
    "city": "LOCATION",
    "state": "LOCATION",
    "country": "LOCATION",
    "county": "LOCATION",
    "company_name": "ORG",
}
GRETEL_PII_LABELS = {
    "name": "PERSON",
    "first_name": "PERSON",
    "last_name": "PERSON",
    "city": "LOCATION",
    "state": "LOCATION",
    "country": "LOCATION",
    "company_name": "ORG",
}
GRETEL_FINANCE_LABELS = {
    "name": "PERSON",
    "first_name": "PERSON",
    "last_name": "PERSON",
    "company": "ORG",
}
# MultiCoNER's own coarse groups: Person, Location and Group (organisations).
MULTICONER_LABELS = {
    **{t: "PERSON" for t in ("Artist", "Athlete", "Cleric", "OtherPER", "Politician", "Scientist", "SportsManager")},
    **{t: "LOCATION" for t in ("Facility", "HumanSettlement", "OtherLOC", "Station")},
    **{
        t: "ORG"
        for t in (
            "AerospaceManufacturer",
            "CarManufacturer",
            "MusicalGRP",
            "ORG",
            "PrivateCorp",
            "PublicCorp",
            "SportsGRP",
        )
    },
}

SOURCES = {
    "nemotron-pii": {"dataset": "nvidia/Nemotron-PII", "license": "CC-BY-4.0", "dir": "nvidia__Nemotron-PII"},
    "gretel-pii": {"dataset": "gretelai/gretel-pii-masking-en-v1", "license": "Apache-2.0", "dir": "gretelai__gretel-pii-masking-en-v1"},
    "gretel-finance": {
        "dataset": "gretelai/synthetic_pii_finance_multilingual",
        "license": "Apache-2.0",
        "dir": "gretelai__synthetic_pii_finance_multilingual",
    },
    "multiconer": {"dataset": "MultiCoNER/multiconer_v2 (English)", "license": "CC-BY-4.0", "dir": "MultiCoNER__multiconer_v2"},
}


class DropDocument(Exception):
    """A document that cannot be labelled completely; the reason is the message."""


# ── pure helpers ─────────────────────────────────────────────────────────────


def stable_key(value: str, salt: str) -> str:
    return hashlib.sha256(f"{salt}:{value}".encode("utf-8")).hexdigest()


def parse_list(raw: Any) -> List[Any]:
    """Span lists arrive as JSON, as Python literals (Nemotron) or already parsed."""
    if raw is None:
        return []
    if isinstance(raw, list):
        return raw
    try:
        return json.loads(raw)
    except (TypeError, ValueError):
        return ast.literal_eval(raw)


def locate_all(text: str, needle: str) -> List[Tuple[int, int]]:
    """Every whole-word occurrence of needle in text (case-sensitive)."""
    if not needle.strip():
        return []
    pattern = re.compile(r"(?<!\w)" + re.escape(needle) + r"(?!\w)")
    return [(m.start(), m.end()) for m in pattern.finditer(text)]


def merge_name_parts(text: str, entities: Sequence[Entity]) -> List[Entity]:
    """Join first/last-name parts separated only by whitespace into one PERSON span."""
    ordered = sorted(entities, key=lambda e: (e["start"], e["end"]))
    out: List[Entity] = []
    for entity in ordered:
        previous = out[-1] if out else None
        if (
            previous is not None
            and entity.get("part")
            and previous.get("part")
            and previous["label"] == entity["label"] == "PERSON"
            and previous["end"] <= entity["start"]
            and text[previous["end"] : entity["start"]].strip() == ""
        ):
            previous["end"] = entity["end"]
            previous["text"] = text[previous["start"] : previous["end"]]
            continue
        out.append(dict(entity))
    for entity in out:
        entity.pop("part", None)
    return out


def clean_entities(text: str, entities: Sequence[Entity], *, allow_lowercase_person: bool) -> List[Entity]:
    """Apply the strict semantic span checks; any rejection drops the whole document.

    A span inside another kept span (a first name inside the full name, a city inside a
    company name) gives way to the outer span. Spans that only partly overlap drop the
    document, because no single labelling of those words is right.
    """
    trimmed_entities: Dict[Tuple[str, int, int], Entity] = {}
    for entity in entities:
        trimmed = trim_span(text, int(entity["start"]), int(entity["end"]))
        if trimmed is None:
            raise DropDocument("invalid_span")
        if entity["label"] == "PERSON":
            title = PERSON_TITLE_RE.match(str(trimmed["text"]))
            if title and title.end() < len(str(trimmed["text"])):
                trimmed = trim_span(text, int(trimmed["start"]) + title.end(), int(trimmed["end"])) or trimmed
        ok, reason = is_clean_semantic_surface(entity["label"], str(trimmed["text"]))
        if not ok and not (allow_lowercase_person and reason == "person_lowercase_phrase"):
            raise DropDocument(f"span_check:{reason}")
        key = (entity["label"], int(trimmed["start"]), int(trimmed["end"]))
        trimmed_entities[key] = {"label": entity["label"], "start": key[1], "end": key[2], "text": trimmed["text"]}
    kept: List[Entity] = []
    for entity in sorted(trimmed_entities.values(), key=lambda e: (e["start"], -e["end"])):
        outer = kept[-1] if kept else None
        if outer is not None and entity["start"] < outer["end"]:
            if (entity["start"], entity["end"]) == (outer["start"], outer["end"]):
                raise DropDocument("conflicting_labels")
            if entity["end"] <= outer["end"]:
                continue
            raise DropDocument("overlapping_entities")
        kept.append(entity)
    return kept


def chunk_document(text: str, entities: Sequence[Entity], max_words: int) -> List[Tuple[str, List[Entity]]]:
    """Cut text into windows of at most max_words word tokens without splitting an entity.

    Cuts prefer sentence ends (., !, ? or a line break). A window only grows past max_words
    when no boundary inside it is free of entities.
    """
    tokens = tokenize_with_offsets(text)
    if len(tokens) <= max_words:
        return [(text, [dict(e) for e in entities])] if tokens else []

    def safe(index: int) -> bool:  # boundary just before tokens[index]
        cut = tokens[index][1]
        return not any(e["start"] < cut < e["end"] for e in entities)

    def sentence_end(index: int) -> bool:
        previous = tokens[index - 1]
        return previous[0] in {".", "!", "?"} or "\n" in text[previous[2] : tokens[index][1]]

    windows: List[Tuple[int, int]] = []
    start = 0
    while len(tokens) - start > max_words:
        candidates = [i for i in range(start + 1, start + max_words + 1) if safe(i)]
        sentences = [i for i in candidates if sentence_end(i)]
        if sentences:
            cut = sentences[-1]
        elif candidates:
            cut = candidates[-1]
        else:
            later = [i for i in range(start + max_words + 1, len(tokens)) if safe(i)]
            cut = later[0] if later else len(tokens)
        windows.append((start, cut))
        start = cut
    if start < len(tokens):
        windows.append((start, len(tokens)))

    chunks: List[Tuple[str, List[Entity]]] = []
    for first, last in windows:
        begin, end = tokens[first][1], tokens[last - 1][2]
        inside = [
            {**e, "start": e["start"] - begin, "end": e["end"] - begin}
            for e in entities
            if begin <= e["start"] and e["end"] <= end
        ]
        chunks.append((text[begin:end], inside))
    return chunks


def spans_from_bio(tokens: Sequence[str], tags: Sequence[str], mapping: Dict[str, str]) -> Tuple[str, List[Entity]]:
    """Join tokens with single spaces and turn mapped BIO tags into character spans."""
    text_parts: List[str] = []
    offsets: List[Tuple[int, int]] = []
    position = 0
    for index, token in enumerate(tokens):
        if index:
            position += 1
        offsets.append((position, position + len(token)))
        text_parts.append(token)
        position += len(token)
    text = " ".join(text_parts)

    entities: List[Entity] = []
    active: Optional[Entity] = None
    for (start, end), tag in zip(offsets, [*tags]):
        prefix, _, kind = str(tag).partition("-")
        label = mapping.get(kind) if prefix in {"B", "I"} else None
        if label and prefix == "I" and active and active["label"] == label:
            active["end"] = end
            continue
        if active:
            entities.append(active)
            active = None
        if label:
            active = {"label": label, "start": start, "end": end}
    if active:
        entities.append(active)
    for entity in entities:
        entity["text"] = text[entity["start"] : entity["end"]]
    return text, entities


# ── source readers ───────────────────────────────────────────────────────────


def _table(path: Path, columns: Sequence[str]):
    import pyarrow.parquet as pq  # imported here so the pure helpers need no pyarrow

    return pq.read_table(path, columns=list(columns))


def nemotron_document(uid: str, text: str, spans: Any) -> Record:
    entities = []
    for span in parse_list(spans):
        label = NEMOTRON_LABELS.get(span.get("label"))
        if not label:
            continue
        start, end = int(span["start"]), int(span["end"])
        # Some documents print a name in capitals ("ANN COHEN") while the span keeps
        # its usual case; the offsets are right, so only a real mismatch drops.
        if text[start:end].casefold() != str(span.get("text", "")).casefold():
            raise DropDocument("offset_mismatch")
        entities.append({"label": label, "start": start, "end": end, "text": text[start:end], "part": span["label"] in NAME_PARTS})
    return {"uid": uid, "text": text, "entities": entities, "locale": "en-US"}


def gretel_pii_document(uid: str, text: str, raw_entities: Any) -> Record:
    entities = []
    for item in parse_list(raw_entities):
        types = [t for t in item.get("types", []) if t in GRETEL_PII_LABELS]
        if not types:
            continue
        labels = {GRETEL_PII_LABELS[t] for t in types}
        if len(labels) > 1:
            raise DropDocument("conflicting_types")
        label = labels.pop()
        found = locate_all(text, str(item.get("entity", "")))
        if not found:
            raise DropDocument("entity_not_found")
        part = all(t in NAME_PARTS for t in types)
        for start, end in found:
            entities.append({"label": label, "start": start, "end": end, "text": text[start:end], "part": part})
    return {"uid": uid, "text": text, "entities": entities, "locale": "en"}


def gretel_finance_document(uid: str, text: str, spans: Any) -> Record:
    entities = []
    for span in parse_list(spans):
        label = GRETEL_FINANCE_LABELS.get(span.get("label"))
        if not label:
            continue
        start, end = int(span["start"]), int(span["end"])
        if not 0 <= start < end <= len(text):
            raise DropDocument("offset_out_of_range")
        entities.append({"label": label, "start": start, "end": end, "text": text[start:end], "part": span["label"] in NAME_PARTS})
    return {"uid": uid, "text": text, "entities": entities, "locale": "en"}


def multiconer_document(uid: str, tokens: Sequence[str], tags: Sequence[str]) -> Record:
    text, entities = spans_from_bio(tokens, tags, MULTICONER_LABELS)
    return {"uid": uid, "text": text, "entities": entities, "locale": "en"}


def iter_source(input_dir: Path, source: str, split: str) -> Iterator[Tuple[str, Callable[[], Record]]]:
    """Yield (uid, build) pairs; build() parses the document lazily."""
    folder = input_dir / SOURCES[source]["dir"]
    if source == "nemotron-pii":
        table = _table(folder / f"default-{split}.parquet", ["uid", "text", "spans"])
        uids, texts, spans = (table.column(c) for c in ("uid", "text", "spans"))
        for i in range(table.num_rows):
            uid = str(uids[i].as_py())
            yield uid, (lambda i=i, uid=uid: nemotron_document(uid, texts[i].as_py(), spans[i].as_py()))
    elif source == "gretel-pii":
        table = _table(folder / f"default-{split}.parquet", ["uid", "text", "entities"])
        uids, texts, ents = (table.column(c) for c in ("uid", "text", "entities"))
        for i in range(table.num_rows):
            uid = str(uids[i].as_py())
            yield uid, (lambda i=i, uid=uid: gretel_pii_document(uid, texts[i].as_py(), ents[i].as_py()))
    elif source == "gretel-finance":
        table = _table(folder / f"default-{split}.parquet", ["index", "language", "generated_text", "pii_spans"])
        idx, langs, texts, spans = (table.column(c) for c in ("index", "language", "generated_text", "pii_spans"))
        for i in range(table.num_rows):
            if langs[i].as_py() != "English":
                continue
            uid = f"{split}-{idx[i].as_py()}"
            yield uid, (lambda i=i, uid=uid: gretel_finance_document(uid, texts[i].as_py(), spans[i].as_py()))
    elif source == "multiconer":
        table = _table(folder / f"english-{split}.parquet", ["id", "tokens", "ner_tags"])
        ids, toks, tags = (table.column(c) for c in ("id", "tokens", "ner_tags"))
        for i in range(table.num_rows):
            uid = f"{split}-{ids[i].as_py()}"
            yield uid, (lambda i=i, uid=uid: multiconer_document(uid, toks[i].as_py(), tags[i].as_py()))
    else:
        raise ValueError(source)


# ── assembly ─────────────────────────────────────────────────────────────────


def document_rows(source: str, split_name: str, record: Record, max_words: int) -> List[Record]:
    text = record["text"]
    merged = merge_name_parts(text, record["entities"])
    entities = clean_entities(text, merged, allow_lowercase_person=source == "multiconer")
    rows = []
    for index, (chunk_text, chunk_entities) in enumerate(chunk_document(text, entities, max_words)):
        if not chunk_text.strip():
            continue
        rows.append(
            {
                "id": f"{source}:{split_name}:{record['uid']}#{index}",
                "source": source,
                "sourceLicense": SOURCES[source]["license"],
                "locale": record.get("locale", "en"),
                "domain": "clean-sources",
                "route": "/external/clean-sources",
                "labelNormalization": LABEL_NORMALIZATION,
                "text": chunk_text,
                "entities": chunk_entities,
                "semanticClean": SEMANTIC_CLEAN,
            },
        )
    return rows


def collect(
    input_dir: Path,
    source: str,
    raw_split: str,
    split_name: str,
    *,
    cap: int,
    max_words: int,
    negative_share: float,
    salt: str,
    keep: Callable[[str], bool] = lambda _uid: True,
) -> Tuple[List[Record], Counter[str]]:
    """Documents in stable-hash order, chunked, until cap rows; negatives limited to a share."""
    stats: Counter[str] = Counter()
    builders = sorted(
        ((stable_key(f"{source}:{uid}", salt), uid, build) for uid, build in iter_source(input_dir, source, raw_split) if keep(uid)),
        key=lambda item: item[0],
    )
    positives: List[Record] = []
    negatives: List[Record] = []
    max_negatives = int(cap * negative_share)
    for _key, _uid, build in builders:
        if len(positives) + min(len(negatives), max_negatives) >= cap:
            break
        stats["documents_read"] += 1
        try:
            rows = document_rows(source, split_name, build(), max_words)
        except DropDocument as reason:
            stats[f"dropped:{reason}"] += 1
            continue
        stats["documents_kept"] += 1
        for row in rows:
            (positives if row["entities"] else negatives).append(row)
    room = max(0, cap - len(positives))
    selected = positives[:cap] + negatives[: min(room, max_negatives)]
    stats["rows_with_entities"] = sum(1 for r in selected if r["entities"])
    stats["rows_without_entities"] = len(selected) - stats["rows_with_entities"]
    return selected, stats


def remove_leaks(rows: List[Record], seen_texts: set[str]) -> Tuple[List[Record], int]:
    kept = [r for r in rows if r["text"].casefold() not in seen_texts]
    return kept, len(rows) - len(kept)


def bio_row(row: Record) -> Record:
    tokens, labels = bio_tags(row["text"], row["entities"])
    return {
        "id": row["id"],
        "source": row["source"],
        "locale": row["locale"],
        "domain": row["domain"],
        "route": row["route"],
        "tokens": tokens,
        "labels": labels,
        "curriculumReason": LABEL_NORMALIZATION,
    }


def summarize(rows: Sequence[Record]) -> Dict[str, Any]:
    labels = Counter(e["label"] for r in rows for e in r["entities"])
    lower_person = sum(1 for r in rows for e in r["entities"] if e["label"] == "PERSON" and e["text"] == e["text"].lower())
    return {
        "rows": len(rows),
        "rowsWithEntities": sum(1 for r in rows if r["entities"]),
        "entities": dict(sorted(labels.items())),
        "lowercasePersonSpans": lower_person,
        "bySource": dict(sorted(Counter(r["source"] for r in rows).items())),
    }


def write_jsonl(path: Path, rows: Iterable[Record]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")


def parse_caps(raw: str) -> Dict[str, int]:
    out = {}
    for part in raw.split(","):
        if part.strip():
            name, _, value = part.partition("=")
            out[name.strip()] = int(value)
    return out


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--input-dir", default="data/veilstream/clean-sources")
    parser.add_argument("--output-dir", default="data/veilstream/clean")
    parser.add_argument("--max-words", type=int, default=80, help="word tokens per window (eval truncates at 160 subword tokens)")
    parser.add_argument("--train-cap", type=int, default=40000, help="training rows per source")
    parser.add_argument("--validation-cap", type=int, default=2000, help="validation rows per source")
    parser.add_argument("--test-caps", default="nemotron-pii=3000,gretel-pii=2000,multiconer=2000,gretel-finance=1000")
    parser.add_argument("--negative-share", type=float, default=0.3, help="most rows without any entity, as a share of the cap")
    parser.add_argument("--holdout-share", type=float, default=0.05, help="training documents held out for validation where a source has no validation split")
    parser.add_argument("--include-gretel-finance", action="store_true")
    parser.add_argument("--salt", default=LABEL_NORMALIZATION, help="changes the stable document order")
    args = parser.parse_args()

    input_dir, output_dir = Path(args.input_dir), Path(args.output_dir)
    sources = ["nemotron-pii", "gretel-pii", "multiconer"] + (["gretel-finance"] if args.include_gretel_finance else [])
    test_caps = parse_caps(args.test_caps)

    def held_out(source: str) -> Callable[[str], bool]:
        threshold = int(args.holdout_share * 2**32)
        return lambda uid: int(stable_key(f"holdout:{source}:{uid}", args.salt)[:8], 16) < threshold

    plan = {
        # source: (train split, validation split or None to hold out from train, test split)
        "nemotron-pii": ("train", None, "test"),
        "gretel-pii": ("train", "validation", "test"),
        "multiconer": ("train", "validation", "test"),
        "gretel-finance": ("train", None, "test"),
    }
    common = {"max_words": args.max_words, "negative_share": args.negative_share, "salt": args.salt}
    splits: Dict[str, List[Record]] = defaultdict(list)
    stats: Dict[str, Dict[str, Dict[str, int]]] = defaultdict(dict)
    for source in sources:
        train_split, validation_split, test_split = plan[source]
        hold = held_out(source)
        rows, s = collect(input_dir, source, train_split, "train", cap=args.train_cap,
                          keep=(lambda uid: not hold(uid)) if validation_split is None else (lambda _uid: True), **common)
        splits["train"] += rows
        stats["train"][source] = dict(s)
        if validation_split is None:
            rows, s = collect(input_dir, source, train_split, "validation", cap=args.validation_cap, keep=hold, **common)
        else:
            rows, s = collect(input_dir, source, validation_split, "validation", cap=args.validation_cap, **common)
        splits["validation"] += rows
        stats["validation"][source] = dict(s)
        rows, s = collect(input_dir, source, test_split, "test", cap=test_caps.get(source, 2000), **common)
        splits["test"] += rows
        stats["test"][source] = dict(s)

    train_texts = {r["text"].casefold() for r in splits["train"]}
    splits["validation"], leaks_validation = remove_leaks(splits["validation"], train_texts)
    splits["test"], leaks_test = remove_leaks(splits["test"], train_texts | {r["text"].casefold() for r in splits["validation"]})

    for name in ("train", "validation", "test"):
        write_jsonl(output_dir / f"clean-{name}.exact.jsonl", splits[name])
    for name in ("train", "validation"):
        write_jsonl(output_dir / f"clean-{name}.bio.jsonl", (bio_row(r) for r in splits[name]))

    manifest_path = input_dir / "MANIFEST.json"
    manifest = json.loads(manifest_path.read_text()) if manifest_path.exists() else {"files": []}
    used = {SOURCES[s]["dataset"].split(" ")[0] for s in sources}
    report = {
        "labelNormalization": LABEL_NORMALIZATION,
        "options": vars(args),
        "sources": {s: SOURCES[s] for s in sources},
        "inputFiles": [
            {k: f.get(k) for k in ("dataset", "config", "split", "file", "sha256", "revision", "license")}
            for f in manifest.get("files", [])
            if f.get("dataset") in used
        ],
        "documentStats": stats,
        "leakRowsRemoved": {"validation": leaks_validation, "test": leaks_test},
        "splits": {name: summarize(rows) for name, rows in splits.items()},
    }
    (output_dir / "clean-report.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    for name, summary in report["splits"].items():
        print(name, json.dumps(summary))
    print("leak rows removed:", report["leakRowsRemoved"])


if __name__ == "__main__":
    main()
