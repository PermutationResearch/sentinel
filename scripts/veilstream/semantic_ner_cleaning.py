"""Strict semantic NER span cleaning for VeilStream model data."""

from __future__ import annotations

import re
from collections import Counter
from typing import Any, Dict, Iterable, List, Optional

from pii_labels import canonical_label


SEMANTIC_LABELS = {"PERSON", "LOCATION", "ORG"}
GENERIC_SEMANTIC_TERMS = {
    "a",
    "administration",
    "agency",
    "all events",
    "alla handelser",
    "alla händelser",
    "an",
    "and",
    "application",
    "applicant",
    "as",
    "at",
    "authority",
    "bank",
    "board",
    "branch",
    "building",
    "bureau",
    "case",
    "centre",
    "city",
    "clinic",
    "committee",
    "company",
    "contact",
    "council",
    "country",
    "county",
    "court",
    "department",
    "district",
    "division",
    "driver license",
    "email",
    "faculty",
    "for",
    "foundation",
    "from",
    "government",
    "group",
    "hospital",
    "in",
    "institute",
    "minister",
    "ministry",
    "mr",
    "mrs",
    "ms",
    "of",
    "office",
    "on",
    "or",
    "organization",
    "patient",
    "postcode",
    "prof",
    "program",
    "province",
    "school",
    "service",
    "services",
    "state",
    "street",
    "team",
    "the",
    "to",
    "trust",
    "university",
    "with",
    "without",
}

SPACE_RE = re.compile(r"\s+")
HTML_TAG_RE = re.compile(r"<[^>]+>")
FORBIDDEN_FRAGMENT_CHARS = set("{}[]<>")


def normalize_surface(value: object) -> str:
    return SPACE_RE.sub(" ", str(value or "")).strip().casefold()


def trim_span(text: str, start: int, end: int) -> Optional[Dict[str, Any]]:
    if start < 0 or end <= start or end > len(text):
        return None

    while start < end and text[start].isspace():
        start += 1
    while end > start and text[end - 1].isspace():
        end -= 1
    while start < end and not text[start].isalnum():
        start += 1
    while end > start and not text[end - 1].isalnum():
        end -= 1
    if end <= start:
        return None
    return {"start": start, "end": end, "text": text[start:end]}


def is_clean_semantic_surface(label: str, surface: str) -> tuple[bool, str]:
    value = surface.strip()
    normalized = normalize_surface(value)
    if not value:
        return False, "empty"
    if label not in SEMANTIC_LABELS:
        return False, "non_semantic_label"
    if not any(char.isalnum() for char in value):
        return False, "punctuation_only"
    if normalized in GENERIC_SEMANTIC_TERMS:
        return False, "generic_term"
    if any(char in value for char in FORBIDDEN_FRAGMENT_CHARS):
        return False, "markup_or_json_fragment"
    if '":"' in value or '","' in value or "://" in value:
        return False, "structured_fragment"
    if HTML_TAG_RE.search(value):
        return False, "markup_or_json_fragment"

    allowed_symbols = set(".&'`-/")
    if any(not (char.isalnum() or char.isspace() or char in allowed_symbols) for char in value):
        return False, "symbol_heavy"

    if label == "PERSON":
        if any(char.isdigit() for char in value):
            return False, "person_contains_digit"
        if len(value) > 80:
            return False, "person_too_long"
        if value.islower() and len(value.split()) > 1:
            return False, "person_lowercase_phrase"
    if label == "LOCATION" and len(value) > 100:
        return False, "location_too_long"
    if label == "ORG" and len(value) > 140:
        return False, "org_too_long"
    return True, "kept"


def clean_entities_for_semantic_ner(
    text: str,
    entities: Iterable[Dict[str, Any]],
    dropped: Counter[str] | None = None,
) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    seen: set[tuple[str, int, int]] = set()

    for raw in entities:
        label = canonical_label(raw.get("label", ""))
        if label not in SEMANTIC_LABELS:
            if dropped is not None:
                dropped["non_semantic_label"] += 1
            continue

        start = raw.get("start")
        end = raw.get("end")
        if not isinstance(start, int) or not isinstance(end, int):
            if dropped is not None:
                dropped["missing_offsets"] += 1
            continue

        trimmed = trim_span(text, start, end)
        if trimmed is None:
            if dropped is not None:
                dropped["invalid_offsets"] += 1
            continue

        kept, reason = is_clean_semantic_surface(label, str(trimmed["text"]))
        if not kept:
            if dropped is not None:
                dropped[reason] += 1
            continue

        key = (label, int(trimmed["start"]), int(trimmed["end"]))
        if key in seen:
            if dropped is not None:
                dropped["duplicate"] += 1
            continue
        seen.add(key)
        out.append(
            {
                "label": label,
                "text": trimmed["text"],
                "start": trimmed["start"],
                "end": trimmed["end"],
            },
        )

    return sorted(out, key=lambda item: (int(item["start"]), int(item["end"]), str(item["label"])))
