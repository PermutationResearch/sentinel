"""Label profiles and normalization for VeilStream PII model tooling."""

from __future__ import annotations

from typing import Dict, List, Tuple


LEGACY_ENTITY_LABELS: Dict[str, str] = {
    "PERSON": "PER",
    "LOCATION": "LOC",
    "ORG": "ORG",
}
MODEL_ENTITY_LABELS = LEGACY_ENTITY_LABELS

RAMPART_LIKE_ENTITY_LABELS: Dict[str, str] = {
    "GIVEN_NAME": "GIVEN_NAME",
    "SURNAME": "SURNAME",
    "PHONE": "PHONE",
    "TAX_ID": "TAX_ID",
    "BANK_ACCOUNT": "BANK_ACCOUNT",
    "ROUTING_NUMBER": "ROUTING_NUMBER",
    "GOVERNMENT_ID": "GOVERNMENT_ID",
    "PASSPORT": "PASSPORT",
    "DRIVERS_LICENSE": "DRIVERS_LICENSE",
    "BUILDING_NUMBER": "BUILDING_NUMBER",
    "STREET_NAME": "STREET_NAME",
    "SECONDARY_ADDRESS": "SECONDARY_ADDRESS",
    "CITY": "CITY",
    "STATE": "STATE",
    "ZIP_CODE": "ZIP_CODE",
    "USERNAME": "USERNAME",
    "MEDICAL_RECORD_NUMBER": "MEDICAL_RECORD_NUMBER",
}

LABEL_PROFILES: Dict[str, Dict[str, str]] = {
    "legacy_semantic": LEGACY_ENTITY_LABELS,
    "rampart_like": RAMPART_LIKE_ENTITY_LABELS,
}
MODEL_TO_CANONICAL = {value: key for key, value in MODEL_ENTITY_LABELS.items()}

DEFAULT_LABEL_PROFILE = "legacy_semantic"

CANONICAL_LABELS = tuple(
    sorted(
        {
            "ACCOUNT_NUMBER",
            "ADDRESS",
            "CREDIT_CARD",
            "DATE",
            "EMAIL",
            "GOV_ID",
            "IP_ADDRESS",
            "LOCATION",
            "ORG",
            "PERSON",
            "PHONE",
            "URL",
            *LEGACY_ENTITY_LABELS.keys(),
            *RAMPART_LIKE_ENTITY_LABELS.keys(),
        },
    ),
)

LABEL_ALIASES: Dict[str, str] = {
    "ACCT": "ACCOUNT_NUMBER",
    "ACCOUNT": "ACCOUNT_NUMBER",
    "ACCOUNT_ID": "ACCOUNT_NUMBER",
    "ACCOUNT_NUMBER": "ACCOUNT_NUMBER",
    "ADDR": "ADDRESS",
    "ADDRESS": "ADDRESS",
    "BANK": "BANK_ACCOUNT",
    "BANK_ACCOUNT": "BANK_ACCOUNT",
    "BANK_ACCOUNT_NUMBER": "BANK_ACCOUNT",
    "BUILDING": "BUILDING_NUMBER",
    "BUILDING_NUMBER": "BUILDING_NUMBER",
    "CARD": "CREDIT_CARD",
    "CC": "CREDIT_CARD",
    "CITY": "CITY",
    "CREDIT_CARD": "CREDIT_CARD",
    "CREDIT_CARD_NUMBER": "CREDIT_CARD",
    "DATE": "DATE",
    "DOB": "DATE",
    "DRIVER_LICENSE": "DRIVERS_LICENSE",
    "DRIVERS_LICENSE": "DRIVERS_LICENSE",
    "E_MAIL": "EMAIL",
    "EMAIL": "EMAIL",
    "EMAIL_ADDRESS": "EMAIL",
    "FIRST_NAME": "GIVEN_NAME",
    "GIVEN": "GIVEN_NAME",
    "GIVEN_NAME": "GIVEN_NAME",
    "GOVERNMENT_ID": "GOVERNMENT_ID",
    "GOV_ID": "GOVERNMENT_ID",
    "GPE": "LOCATION",
    "IP": "IP_ADDRESS",
    "IP_ADDRESS": "IP_ADDRESS",
    "LAST_NAME": "SURNAME",
    "LOC": "LOCATION",
    "LOCATION": "LOCATION",
    "MEDICAL_RECORD": "MEDICAL_RECORD_NUMBER",
    "MEDICAL_RECORD_NUMBER": "MEDICAL_RECORD_NUMBER",
    "MRN": "MEDICAL_RECORD_NUMBER",
    "NAME": "PERSON",
    "ORG": "ORG",
    "ORGANIZATION": "ORG",
    "PASSPORT": "PASSPORT",
    "PASSPORT_NUMBER": "PASSPORT",
    "PER": "PERSON",
    "PERSON": "PERSON",
    "PERSON_NAME": "PERSON",
    "PHONE": "PHONE",
    "PHONE_NUMBER": "PHONE",
    "POSTAL_CODE": "ZIP_CODE",
    "ROUTING": "ROUTING_NUMBER",
    "ROUTING_NUMBER": "ROUTING_NUMBER",
    "SECONDARY_ADDRESS": "SECONDARY_ADDRESS",
    "SOCIAL_SECURITY_NUMBER": "TAX_ID",
    "SSN": "TAX_ID",
    "STATE": "STATE",
    "STREET": "STREET_NAME",
    "STREET_ADDRESS": "ADDRESS",
    "STREET_NAME": "STREET_NAME",
    "SURNAME": "SURNAME",
    "TAX_ID": "TAX_ID",
    "TIN": "TAX_ID",
    "URL": "URL",
    "URI": "URL",
    "USER": "USERNAME",
    "USERNAME": "USERNAME",
    "ZIP": "ZIP_CODE",
    "ZIP_CODE": "ZIP_CODE",
}


def canonical_label(raw: object) -> str:
    label = str(raw or "").strip().upper().replace("-", "_")
    if not label:
        return "O"
    if label in {"O", "OUTSIDE"}:
        return "O"
    return LABEL_ALIASES.get(label, label)


def split_bio(raw: object) -> Tuple[str, str]:
    label = str(raw or "").strip()
    if not label or label.upper() in {"O", "OUTSIDE"}:
        return "O", "O"
    if "-" not in label:
        return "B", canonical_label(label)
    prefix, entity = label.split("-", 1)
    prefix = prefix.upper()
    if prefix not in {"B", "I"}:
        prefix = "B"
    return prefix, canonical_label(entity)


def entity_labels(profile: str = DEFAULT_LABEL_PROFILE) -> Dict[str, str]:
    try:
        return LABEL_PROFILES[profile]
    except KeyError as exc:
        known = ", ".join(sorted(LABEL_PROFILES))
        raise ValueError(f"Unknown VeilStream label profile {profile!r}; expected one of {known}") from exc


def label_space(profile: str = DEFAULT_LABEL_PROFILE) -> List[str]:
    labels = ["O"]
    for model_entity in entity_labels(profile).values():
        labels.extend([f"B-{model_entity}", f"I-{model_entity}"])
    return labels


def to_model_entity_label(
    raw: object,
    profile: str = DEFAULT_LABEL_PROFILE,
) -> str | None:
    canonical = canonical_label(raw)
    return entity_labels(profile).get(canonical)


def to_model_bio_label(
    raw: object,
    profile: str = DEFAULT_LABEL_PROFILE,
) -> str:
    prefix, entity = split_bio(raw)
    if prefix == "O" or entity == "O":
        return "O"
    model_entity = to_model_entity_label(entity, profile)
    if not model_entity:
        return "O"
    return f"{prefix}-{model_entity}"


def model_label_to_canonical(
    raw: object,
    profile: str = DEFAULT_LABEL_PROFILE,
) -> str:
    prefix, entity = split_bio(raw)
    if prefix == "O" or entity == "O":
        return "O"
    model_to_canonical = {value: key for key, value in entity_labels(profile).items()}
    canonical = model_to_canonical.get(entity, canonical_label(entity))
    return f"{prefix}-{canonical}"


def canonical_bio_label(raw: object) -> str:
    prefix, entity = split_bio(raw)
    if prefix == "O" or entity == "O":
        return "O"
    return f"{prefix}-{entity}"
