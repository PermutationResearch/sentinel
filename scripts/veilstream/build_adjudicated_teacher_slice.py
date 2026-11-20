#!/usr/bin/env python3
"""Build a reviewed/adjudicated teacher slice for the next PII NER cycle.

This is intentionally not another blind synthetic training pass. It combines:

1. train-owned model errors joined back to gold exact spans;
2. deterministic exact-span contrast pairs for wrong-label ambiguity;
3. deterministic boundary and hard-negative rows for common false positives.

Never point this at held-out test rows when the output will be used for
training. The script records its inputs in a sidecar report so leakage audits
can catch mistakes.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from pii_labels import canonical_label
from semantic_ner_cleaning import clean_entities_for_semantic_ner


SEMANTIC_LABELS = {"PERSON", "LOCATION", "ORG"}
HARD_NEGATIVE_BUCKETS = {
    "false_positive",
    "generic_word_false_positive",
    "punctuation_only_span",
}
POSITIVE_BUCKETS = {
    "missed_entity",
    "wrong_label",
    "boundary_too_wide",
    "boundary_too_narrow",
    "partial_span",
    "same_text_wrong_position",
}
DEFAULT_BUCKET_CAPS = {
    "false_positive": 900,
    "generic_word_false_positive": 300,
    "punctuation_only_span": 100,
    "boundary_too_wide": 500,
    "boundary_too_narrow": 180,
    "partial_span": 120,
    "same_text_wrong_position": 120,
    "missed_entity": 450,
    "wrong_label": 450,
}


def read_jsonl(path: Path) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as handle:
        for line_no, line in enumerate(handle, 1):
            if not line.strip():
                continue
            row = json.loads(line)
            if not isinstance(row, dict):
                raise ValueError(f"{path}:{line_no} must contain a JSON object")
            rows.append(row)
    return rows


def write_jsonl(path: Path, rows: Iterable[Dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n")


def stable_id(*parts: object) -> str:
    text = "\n".join(str(part) for part in parts)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def load_gold_rows(paths: Sequence[str]) -> Dict[str, Dict[str, Any]]:
    by_id: Dict[str, Dict[str, Any]] = {}
    for raw_path in paths:
        for row in read_jsonl(Path(raw_path)):
            row_id = str(row.get("id") or "")
            if row_id:
                by_id[row_id] = row
    return by_id


def exact_entities(row: Dict[str, Any]) -> List[Dict[str, Any]]:
    text = str(row.get("text", ""))
    return clean_entities_for_semantic_ner(text, row.get("entities", []))


def normalize_payload(entity: Optional[Dict[str, Any]], text: str) -> Optional[Dict[str, Any]]:
    if not entity:
        return None
    label = canonical_label(entity.get("label", ""))
    start = entity.get("start")
    end = entity.get("end")
    if label not in SEMANTIC_LABELS or not isinstance(start, int) or not isinstance(end, int):
        return None
    if start < 0 or end <= start or end > len(text):
        return None
    payload: Dict[str, Any] = {
        "label": label,
        "text": text[start:end],
        "start": start,
        "end": end,
    }
    for key in ("confidence", "minTokenConfidence"):
        if key in entity:
            payload[key] = entity[key]
    return payload


def bucket_reason(bucket: str) -> str:
    if bucket in HARD_NEGATIVE_BUCKETS:
        return f"hard-negative:{bucket}"
    return f"student-error:{bucket}"


def curation_note(bucket: str, label: Optional[str]) -> str:
    label_hint = f" {label}" if label else ""
    notes = {
        "false_positive": f"Reviewed train-owned false positive; gold exact spans mark this predicted{label_hint} surface as non-entity context.",
        "generic_word_false_positive": "Reviewed generic-word false positive; keep the surface as ordinary text.",
        "punctuation_only_span": "Reviewed punctuation-only false positive; punctuation must stay outside entity spans.",
        "missed_entity": f"Reviewed missed{label_hint} entity; gold exact span is the target.",
        "wrong_label": "Reviewed wrong-label contrast; gold label is authoritative for this context.",
        "boundary_too_wide": "Reviewed wide boundary; trim titles, possessives, punctuation, suffixes, or neighboring descriptors.",
        "boundary_too_narrow": "Reviewed narrow boundary; include the complete entity surface.",
        "partial_span": "Reviewed partial span; train on the full exact character span.",
        "same_text_wrong_position": "Reviewed repeated surface; label only the correct occurrence.",
    }
    return notes.get(bucket, "Reviewed train-owned model error against gold exact spans.")


def teacher_row_from_failure(
    failure: Dict[str, Any],
    gold: Dict[str, Any],
    *,
    slice_name: str,
) -> Optional[Dict[str, Any]]:
    bucket = str(failure.get("bucket") or "")
    if bucket not in HARD_NEGATIVE_BUCKETS and bucket not in POSITIVE_BUCKETS:
        return None
    text = str(gold.get("text", ""))
    if not text:
        return None
    entities = exact_entities(gold)
    row_id = str(failure.get("rowId") or gold.get("id") or stable_id(text))
    label = canonical_label(failure.get("label") or "")
    if label not in SEMANTIC_LABELS:
        label = None
    expected = normalize_payload(failure.get("expected"), text)
    predicted = normalize_payload(failure.get("predicted"), text)
    return {
        "id": f"{slice_name}-{row_id}-{bucket}-{label or 'unknown'}-{stable_id(failure.get('id'), predicted, expected)}",
        "source": f"teacher-adjudicated-{slice_name}",
        "locale": gold.get("locale", "unknown"),
        "domain": gold.get("domain", "unknown"),
        "route": gold.get("route", "/unknown"),
        "labelNormalization": gold.get("labelNormalization", "piibench-style-canonical-v1"),
        "syntheticDiversity": "reviewed-train-error-adjudication-v1",
        "reviewStatus": "accepted",
        "adjudication": "programmatic-review-from-train-gold-exact-span",
        "curriculumBucket": bucket_reason(bucket),
        "failureBucket": bucket,
        "failureLabel": label,
        "curationNote": curation_note(bucket, label),
        "adjudicationSource": {
            "rowId": row_id,
            "failureId": failure.get("id"),
            "side": failure.get("side"),
            "expected": expected,
            "predicted": predicted,
        },
        "text": text,
        "entities": entities,
    }


def confidence_of(failure: Dict[str, Any]) -> float:
    predicted = failure.get("predicted") or {}
    if isinstance(predicted, dict):
        value = predicted.get("confidence") or predicted.get("minTokenConfidence")
        if isinstance(value, (int, float)):
            return float(value)
    return 0.0


def select_failure_rows(
    failures: Sequence[Dict[str, Any]],
    gold_by_id: Dict[str, Dict[str, Any]],
    *,
    slice_name: str,
    seed: int,
    bucket_caps: Dict[str, int],
    per_bucket_label_cap: int,
) -> Tuple[List[Dict[str, Any]], Counter[str]]:
    rng = random.Random(seed)
    grouped: Dict[Tuple[str, str], List[Dict[str, Any]]] = defaultdict(list)
    stats: Counter[str] = Counter()
    seen_keys: set[Tuple[str, str, str, str]] = set()

    for failure in failures:
        bucket = str(failure.get("bucket") or "")
        row_id = str(failure.get("rowId") or "")
        label = canonical_label(failure.get("label") or "unknown")
        if not row_id or row_id not in gold_by_id:
            stats["missing_gold"] += 1
            continue
        if bucket not in bucket_caps:
            stats[f"ignored_bucket:{bucket}"] += 1
            continue
        dedupe_key = (
            row_id,
            bucket,
            label,
            json.dumps(failure.get("predicted") or failure.get("expected") or {}, sort_keys=True),
        )
        if dedupe_key in seen_keys:
            stats["duplicate_failure"] += 1
            continue
        seen_keys.add(dedupe_key)
        grouped[(bucket, label)].append(failure)

    sorted_groups: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
    labels_by_bucket: Dict[str, List[str]] = defaultdict(list)
    for key, items in sorted(grouped.items()):
        bucket, label = key
        rng.shuffle(items)
        items.sort(key=confidence_of, reverse=True)
        sorted_groups[key] = items
        labels_by_bucket[bucket].append(label)

    selected_failures: List[Dict[str, Any]] = []
    selected_by_key: Counter[Tuple[str, str]] = Counter()
    selected_by_bucket: Counter[str] = Counter()
    for bucket, labels in sorted(labels_by_bucket.items()):
        bucket_cap = bucket_caps[bucket]
        if bucket_cap <= 0:
            continue
        fair_cap = max(1, bucket_cap // max(1, len(labels)))
        for label in labels:
            items = sorted_groups[(bucket, label)]
            take = min(fair_cap, per_bucket_label_cap, len(items))
            if take <= 0:
                continue
            selected_failures.extend(items[:take])
            selected_by_key[(bucket, label)] += take
            selected_by_bucket[bucket] += take

        while selected_by_bucket[bucket] < bucket_cap:
            progressed = False
            for label in labels:
                if selected_by_bucket[bucket] >= bucket_cap:
                    break
                key = (bucket, label)
                items = sorted_groups[key]
                if selected_by_key[key] >= min(per_bucket_label_cap, len(items)):
                    continue
                selected_failures.append(items[selected_by_key[key]])
                selected_by_key[key] += 1
                selected_by_bucket[bucket] += 1
                progressed = True
            if not progressed:
                break

    for (bucket, label), count in selected_by_key.items():
        stats[f"selected:{bucket}:{label}"] += count

    rows: List[Dict[str, Any]] = []
    seen_teacher_ids: set[str] = set()
    for failure in selected_failures:
        gold = gold_by_id[str(failure.get("rowId"))]
        row = teacher_row_from_failure(failure, gold, slice_name=slice_name)
        if row is None:
            stats["invalid_teacher_row"] += 1
            continue
        row_id = str(row["id"])
        if row_id in seen_teacher_ids:
            stats["duplicate_teacher_row"] += 1
            continue
        seen_teacher_ids.add(row_id)
        rows.append(row)

    stats.update(selected_by_bucket)
    return rows, stats


def entity(label: str, text: str, surface: str) -> Dict[str, Any]:
    start = text.index(surface)
    return {"label": label, "text": surface, "start": start, "end": start + len(surface)}


def template_row(
    *,
    row_id: str,
    text: str,
    entities: List[Dict[str, Any]],
    bucket: str,
    note: str,
    slice_name: str,
    group: Optional[str] = None,
) -> Dict[str, Any]:
    row: Dict[str, Any] = {
        "id": f"{slice_name}-{row_id}",
        "source": f"synthetic-adjudicated-{slice_name}",
        "locale": "en-US",
        "domain": "reviewed-curation",
        "route": "/external/pii-benchmark",
        "labelNormalization": "piibench-style-canonical-v1",
        "syntheticDiversity": "deterministic-adjudicated-error-template-v1",
        "reviewStatus": "accepted",
        "adjudication": "deterministic-template-exact-span",
        "curriculumBucket": bucket,
        "curationNote": note,
        "text": text,
        "entities": entities,
    }
    if group:
        row["contrastGroup"] = group
    return row


def synthetic_hard_negatives(slice_name: str) -> List[Dict[str, Any]]:
    terms = [
        "Administration",
        "Agency",
        "Application",
        "Bank",
        "Board",
        "Branch",
        "Building",
        "Bureau",
        "Case",
        "Clinic",
        "Committee",
        "Company",
        "County Department",
        "Court",
        "Division",
        "Faculty",
        "Foundation",
        "Government",
        "Green Office",
        "Hamilton Building",
        "Hospital",
        "Institute",
        "Jordan Program",
        "Mayoress",
        "Ministry",
        "North Hall",
        "Office",
        "Patient",
        "Prof",
        "Program",
        "Service",
        "State",
        "Team",
        "Trust Service",
        "University",
    ]
    templates = [
        "The {term} field remains optional on the intake checklist.",
        "A reviewer left {term} in the category column without adding personal details.",
        "The browser policy mentions {term} as generic service wording.",
        "{term} appears in the help text and should not be redacted.",
    ]
    rows: List[Dict[str, Any]] = []
    for index, term in enumerate(terms):
        template = templates[index % len(templates)]
        text = template.format(term=term)
        rows.append(
            template_row(
                row_id=f"hard-negative-{index:03d}",
                text=text,
                entities=[],
                bucket="hard-negative:false_positive",
                note=f"{term} is ordinary role, category, facility, or product text in this context.",
                slice_name=slice_name,
            ),
        )
    return rows


def synthetic_boundary_rows(slice_name: str) -> List[Dict[str, Any]]:
    person_names = ["Lina Park", "Ana Ruiz", "Omar El-Sayed", "Nora Chen", "Iris Brooks", "Samir Patel"]
    location_names = [
        "742 Cedar Avenue",
        "Paris, Ontario",
        "18 King's Road",
        "55 Harbor Street",
        "9 West Lake Drive",
        "101 Queen Street",
    ]
    org_names = [
        "Riverbend Clinic",
        "Office of Civil Appeals",
        "Harbor Legal Aid",
        "Northview Hospital",
        "Unity Benefits Office",
        "Cedar County Council",
    ]
    rows: List[Dict[str, Any]] = []
    for index, name in enumerate(person_names):
        text = f"Applicant Dr. {name}, PhD uploaded the appeal packet."
        rows.append(
            template_row(
                row_id=f"boundary-person-wide-{index:03d}",
                text=text,
                entities=[entity("PERSON", text, name)],
                bucket="student-error:boundary_too_wide",
                note="Exclude title, comma, and degree suffix from PERSON.",
                slice_name=slice_name,
            ),
        )
        text = f"Nurse {name}'s supervisor reviewed the discharge note."
        rows.append(
            template_row(
                row_id=f"boundary-person-possessive-{index:03d}",
                text=text,
                entities=[entity("PERSON", text, name)],
                bucket="student-error:boundary_too_wide",
                note="Trim possessive suffix from PERSON.",
                slice_name=slice_name,
            ),
        )
    for index, place in enumerate(location_names):
        text = f"The notice was mailed to {place}, Suite {index + 2}, before noon."
        rows.append(
            template_row(
                row_id=f"boundary-location-wide-{index:03d}",
                text=text,
                entities=[entity("LOCATION", text, place)],
                bucket="student-error:boundary_too_wide",
                note="Keep the exact location core and exclude neighboring suite or timing text.",
                slice_name=slice_name,
            ),
        )
        text = f"Mail returned from {place}; the envelope was damaged."
        rows.append(
            template_row(
                row_id=f"boundary-location-narrow-{index:03d}",
                text=text,
                entities=[entity("LOCATION", text, place)],
                bucket="student-error:boundary_too_narrow",
                note="Include the complete address or locality surface.",
                slice_name=slice_name,
            ),
        )
    for index, org in enumerate(org_names):
        text = f"The letter from {org}'s billing desk arrived yesterday."
        rows.append(
            template_row(
                row_id=f"boundary-org-wide-{index:03d}",
                text=text,
                entities=[entity("ORG", text, org)],
                bucket="student-error:boundary_too_wide",
                note="Trim possessive suffix from ORG.",
                slice_name=slice_name,
            ),
        )
        text = f"Contact the {org}, not the generic support queue."
        rows.append(
            template_row(
                row_id=f"boundary-org-narrow-{index:03d}",
                text=text,
                entities=[entity("ORG", text, org)],
                bucket="student-error:boundary_too_narrow",
                note="Capture the full organization name, not only the head noun.",
                slice_name=slice_name,
            ),
        )
    return rows


def synthetic_contrast_rows(slice_name: str) -> List[Dict[str, Any]]:
    person_location = [
        "Austin",
        "Brooklyn",
        "Charlotte",
        "Dallas",
        "Florence",
        "Georgia",
        "Hudson",
        "Jordan",
        "Lincoln",
        "Madison",
        "Phoenix",
        "Victoria",
    ]
    person_org = ["Faith", "Grace", "Hope", "Ivy", "Joy", "Mercy", "Providence", "Unity"]
    org_location = ["Harbor", "Highland", "Northview", "Riverside", "Springfield", "Westlake"]
    rows: List[Dict[str, Any]] = []
    for index, surface in enumerate(person_location):
        text = f"{surface} called the records office twice on Monday."
        rows.append(
            template_row(
                row_id=f"contrast-person-location-person-{index:03d}",
                text=text,
                entities=[entity("PERSON", text, surface)],
                bucket="student-error:wrong_label",
                note=f"{surface} is a person in this context.",
                slice_name=slice_name,
                group=f"{surface.casefold()}-person-location",
            ),
        )
        text = f"The records office in {surface} closed during the outage."
        rows.append(
            template_row(
                row_id=f"contrast-person-location-location-{index:03d}",
                text=text,
                entities=[entity("LOCATION", text, surface)],
                bucket="student-error:wrong_label",
                note=f"{surface} is a location in this context.",
                slice_name=slice_name,
                group=f"{surface.casefold()}-person-location",
            ),
        )
    for index, surface in enumerate(person_org):
        text = f"{surface} asked the caseworker to update her address."
        rows.append(
            template_row(
                row_id=f"contrast-person-org-person-{index:03d}",
                text=text,
                entities=[entity("PERSON", text, surface)],
                bucket="student-error:wrong_label",
                note=f"{surface} is a person in this context.",
                slice_name=slice_name,
                group=f"{surface.casefold()}-person-org",
            ),
        )
        text = f"{surface} approved the clinic privacy training budget."
        rows.append(
            template_row(
                row_id=f"contrast-person-org-org-{index:03d}",
                text=text,
                entities=[entity("ORG", text, surface)],
                bucket="student-error:wrong_label",
                note=f"{surface} is an organization in this context.",
                slice_name=slice_name,
                group=f"{surface.casefold()}-person-org",
            ),
        )
    for index, surface in enumerate(org_location):
        text = f"{surface} opened a new benefits counter downtown."
        rows.append(
            template_row(
                row_id=f"contrast-org-location-org-{index:03d}",
                text=text,
                entities=[entity("ORG", text, surface)],
                bucket="student-error:wrong_label",
                note=f"{surface} is an organization in this context.",
                slice_name=slice_name,
                group=f"{surface.casefold()}-org-location",
            ),
        )
        text = f"The applicant moved near {surface} after the hearing."
        rows.append(
            template_row(
                row_id=f"contrast-org-location-location-{index:03d}",
                text=text,
                entities=[entity("LOCATION", text, surface)],
                bucket="student-error:wrong_label",
                note=f"{surface} is a location in this context.",
                slice_name=slice_name,
                group=f"{surface.casefold()}-org-location",
            ),
        )
    return rows


def synthetic_rows(slice_name: str) -> List[Dict[str, Any]]:
    return [
        *synthetic_hard_negatives(slice_name),
        *synthetic_boundary_rows(slice_name),
        *synthetic_contrast_rows(slice_name),
    ]


def parse_bucket_caps(values: Sequence[str]) -> Dict[str, int]:
    caps = dict(DEFAULT_BUCKET_CAPS)
    for value in values:
        if "=" not in value:
            raise ValueError(f"Bucket cap must look like bucket=count, got {value!r}")
        bucket, raw_count = value.split("=", 1)
        caps[bucket.strip()] = int(raw_count)
    return caps


def validate_rows(rows: Sequence[Dict[str, Any]]) -> Counter[str]:
    stats: Counter[str] = Counter()
    seen_ids: set[str] = set()
    for row in rows:
        row_id = str(row.get("id"))
        if row_id in seen_ids:
            raise ValueError(f"Duplicate adjudicated row id: {row_id}")
        seen_ids.add(row_id)
        text = str(row.get("text", ""))
        for entity_row in row.get("entities", []):
            label = canonical_label(entity_row.get("label", ""))
            start = entity_row.get("start")
            end = entity_row.get("end")
            if label not in SEMANTIC_LABELS:
                raise ValueError(f"{row_id}: unsupported semantic label {label!r}")
            if not isinstance(start, int) or not isinstance(end, int):
                raise ValueError(f"{row_id}: missing integer offsets")
            surface = text[start:end]
            if surface != entity_row.get("text"):
                raise ValueError(f"{row_id}: span mismatch {surface!r} != {entity_row.get('text')!r}")
            stats[f"label:{label}"] += 1
        stats[f"bucket:{row.get('curriculumBucket')}"] += 1
        stats[f"source:{row.get('source')}"] += 1
    stats["rows"] = len(rows)
    return stats


def leakage_warnings(paths: Sequence[str]) -> List[str]:
    warnings: List[str] = []
    for path in paths:
        lowered = path.casefold()
        if "test" in lowered or "held" in lowered:
            warnings.append(f"{path} looks like held-out/test data. Do not train on this output.")
    return warnings


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--review-queue", action="append", default=[])
    parser.add_argument("--gold-jsonl", action="append", default=[])
    parser.add_argument("--output", default="data/veilstream/distillation/adjudicated/reviewed-exact-span-v2.jsonl")
    parser.add_argument("--report", default="")
    parser.add_argument("--slice-name", default="reviewed-exact-span-v2")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--bucket-cap", action="append", default=[])
    parser.add_argument("--per-bucket-label-cap", type=int, default=350)
    parser.add_argument("--no-synthetic", action="store_true")
    args = parser.parse_args()

    if not args.review_queue and not args.no_synthetic:
        raise SystemExit("Pass --review-queue/--gold-jsonl or use synthetic rows intentionally.")
    if args.review_queue and not args.gold_jsonl:
        raise SystemExit("--gold-jsonl is required when --review-queue is provided")

    bucket_caps = parse_bucket_caps(args.bucket_cap)
    gold_by_id = load_gold_rows(args.gold_jsonl)
    failures: List[Dict[str, Any]] = []
    for review_queue in args.review_queue:
        failures.extend(read_jsonl(Path(review_queue)))

    rows, selection_stats = select_failure_rows(
        failures,
        gold_by_id,
        slice_name=args.slice_name,
        seed=args.seed,
        bucket_caps=bucket_caps,
        per_bucket_label_cap=args.per_bucket_label_cap,
    )
    if not args.no_synthetic:
        rows.extend(synthetic_rows(args.slice_name))

    rows.sort(key=lambda row: str(row.get("id", "")))
    validation_stats = validate_rows(rows)
    output = Path(args.output)
    write_jsonl(output, rows)

    report_path = Path(args.report) if args.report else output.with_suffix(".report.json")
    report = {
        "kind": "veilstream-reviewed-teacher-slice-v1",
        "output": str(output),
        "sliceName": args.slice_name,
        "reviewQueues": args.review_queue,
        "goldJsonl": args.gold_jsonl,
        "bucketCaps": bucket_caps,
        "perBucketLabelCap": args.per_bucket_label_cap,
        "selection": dict(selection_stats.most_common()),
        "summary": dict(validation_stats.most_common()),
        "leakageWarnings": leakage_warnings([*args.review_queue, *args.gold_jsonl]),
        "releaseUse": "Training use is allowed only when leakageWarnings is empty and held-out gates are still evaluated separately.",
    }
    report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
