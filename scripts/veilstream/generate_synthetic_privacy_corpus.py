#!/usr/bin/env python3
"""Generate synthetic VeilStream privacy corpora.

The generator follows two production-facing constraints:
- PIIBench-style label normalization: every entity is emitted with canonical
  labels such as PERSON, LOCATION, ORG, EMAIL, ADDRESS, GOV_ID.
- GLiNER2-style synthetic diversity: templates vary locale, route, domain,
  phrasing, entity density, and hard-negative examples so the model is not
  trained only on one narrow citizen-service sentence shape.
"""

from __future__ import annotations

import argparse
import json
import random
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence, Tuple, Union

from pii_labels import canonical_bio_label, canonical_label, to_model_entity_label


@dataclass(frozen=True)
class Entity:
    label: str
    text: str
    start: int
    end: int


@dataclass(frozen=True)
class Case:
    id: str
    locale: str
    domain: str
    route: str
    text: str
    entities: Tuple[Entity, ...]
    must_keep: Tuple[str, ...]
    split: str


Part = Union[str, Tuple[str, str]]
TemplateFn = Callable[[random.Random, str, str, int], Case]


FIRST_NAMES = {
    "en-US": ["Nina", "Alice", "Bob", "Sarah", "John", "Olivia", "Jane", "William", "Emily", "Michael"],
    "en-CA": ["Marie", "Liam", "Emma", "Noah", "Sophia", "Daniel", "Amelia", "Andrew", "Camila", "Chris"],
    "fr-CA": ["Marie", "Nina", "Camille", "Luc", "Sophie", "Amelie", "Noah", "Jade"],
    "es-ES": ["Carlos", "Maria", "Jose", "Camila", "Daniel", "Olivia", "Sofia", "Andres"],
    "de-DE": ["Anna", "Lukas", "Mia", "Noah", "Sofia", "Leon", "Emma", "Paul"],
    "pt-BR": ["Ana", "Joao", "Maria", "Pedro", "Sofia", "Lucas", "Camila", "Rafael"],
    "it-IT": ["Giulia", "Luca", "Marco", "Sofia", "Matteo", "Elena", "Andrea", "Chiara"],
}

LAST_NAMES = {
    "en-US": ["Patel", "Johnson", "Garcia", "Smith", "Brown", "Miller", "Davis", "Wilson"],
    "en-CA": ["Tremblay", "Singh", "Nguyen", "Chen", "Martin", "Roy", "MacDonald", "Campbell"],
    "fr-CA": ["Tremblay", "Gagnon", "Roy", "Cote", "Bouchard", "Morin", "Lavoie", "Fortin"],
    "es-ES": ["Garcia", "Rodriguez", "Lopez", "Martinez", "Sanchez", "Ruiz", "Fernandez", "Diaz"],
    "de-DE": ["Schmidt", "Muller", "Fischer", "Weber", "Wagner", "Becker", "Hoffmann", "Schulz"],
    "pt-BR": ["Silva", "Santos", "Oliveira", "Souza", "Pereira", "Costa", "Rodrigues", "Almeida"],
    "it-IT": ["Rossi", "Russo", "Ferrari", "Esposito", "Bianchi", "Romano", "Colombo", "Ricci"],
}

CITIES = {
    "en-US": ["Austin", "Boston", "Chicago", "Denver", "Phoenix", "Portland", "Seattle", "Dallas"],
    "en-CA": ["Toronto", "Ottawa", "Montreal", "Calgary", "Vancouver", "Halifax", "Winnipeg", "Victoria"],
    "fr-CA": ["Montreal", "Quebec", "Ottawa", "Laval", "Gatineau", "Sherbrooke", "Trois-Rivieres"],
    "es-ES": ["Madrid", "Valencia", "Sevilla", "Bilbao", "Granada", "Malaga", "Zaragoza"],
    "de-DE": ["Berlin", "Hamburg", "Munich", "Cologne", "Frankfurt", "Dresden", "Bonn"],
    "pt-BR": ["Sao Paulo", "Rio de Janeiro", "Brasilia", "Salvador", "Curitiba", "Recife"],
    "it-IT": ["Rome", "Milan", "Naples", "Turin", "Florence", "Bologna", "Palermo"],
}

ORGS = {
    "government_services": ["Benefits Office", "Permit Department", "Citizen Service Agency", "Housing Authority"],
    "healthcare": ["Acme Clinic", "Toronto General Hospital", "River Health Department", "Northside Medical Center"],
    "customer_support": ["Civic Refund Office", "Support Resolution Team", "Metro Service Desk", "Claims Help Center"],
    "account_security": ["Identity Review Unit", "Access Recovery Office", "Security Operations Center", "Fraud Response Desk"],
    "finance": ["Public Credit Union", "Civic Payments Bureau", "Refund Treasury Office", "Claims Payment Center"],
    "web_forms": ["Digital Services Portal", "Citizen Forms Office", "Permit Upload Desk", "Document Intake Portal"],
}

ROUTES = {
    "government_services": ["/chat", "/benefits/apply", "/case/intake"],
    "healthcare": ["/chat", "/patient/intake", "/tools/summarize"],
    "customer_support": ["/chat", "/refunds/create", "/tools/reply-draft"],
    "account_security": ["/admin/review", "/tools/risk-score", "/identity/recover"],
    "finance": ["/export/payments", "/refunds/create", "/tools/reconcile"],
    "web_forms": ["/forms/upload", "/export/documents", "/tools/extract"],
    "false_positive": ["/chat", "/policy/simulate", "/dashboard"],
}

STREET_NAMES = ["Main", "Queen", "Pine", "Maple", "Cedar", "King", "Oak", "River", "Market", "Lake"]
STREET_TYPES = ["Street", "Avenue", "Road", "Boulevard", "Lane", "Drive", "Court", "Way"]

FALSE_POSITIVE_TEXTS = [
    "Sentinel blocked the /admin/export route after policy simulation.",
    "OpenAI compatible chat endpoint returned a signed decision receipt.",
    "The route-level policy dashboard shows observe mode for /chat.",
    "Cloudflare Worker deployment finished with immutable model cache headers.",
    "Splunk dashboard query grouped events by tenant and route.",
    "The privacy receipt says PII removed before send.",
    "Policy simulator replayed seven days of traffic without changing production.",
    "The API gateway plugin measured p95 latency and false-positive reviews.",
    "PERSON and ORG are label names in the model card, not citizen data.",
    "Export route requires secure mode for high-risk workflows.",
]


def full_name(rng: random.Random, locale: str) -> str:
    return f"{rng.choice(FIRST_NAMES[locale])} {rng.choice(LAST_NAMES[locale])}"


def city(rng: random.Random, locale: str) -> str:
    return rng.choice(CITIES[locale])


def org(rng: random.Random, domain: str) -> str:
    return rng.choice(ORGS[domain])


def route(rng: random.Random, domain: str) -> str:
    return rng.choice(ROUTES[domain])


def email_for(name: str, locale: str) -> str:
    slug = ".".join(part.lower().replace(" ", "") for part in name.split())
    tld = {
        "en-US": "gov",
        "en-CA": "ca",
        "fr-CA": "ca",
        "es-ES": "es",
        "de-DE": "de",
        "pt-BR": "br",
        "it-IT": "it",
    }[locale]
    return f"{slug}@example.{tld}"


def address(rng: random.Random, locale: str) -> str:
    number = rng.randint(10, 9999)
    street = rng.choice(STREET_NAMES)
    street_type = rng.choice(STREET_TYPES)
    if locale == "fr-CA":
        return f"{number} rue {street}"
    if locale == "de-DE":
        return f"{street}strasse {number}"
    if locale == "es-ES":
        return f"Calle {street} {number}"
    if locale == "pt-BR":
        return f"Rua {street} {number}"
    if locale == "it-IT":
        return f"Via {street} {number}"
    return f"{number} {street} {street_type}"


def phone(rng: random.Random) -> str:
    return f"555-{rng.randint(200, 999)}-{rng.randint(1000, 9999)}"


def gov_id(rng: random.Random) -> str:
    return f"{rng.randint(100, 899)}-{rng.randint(10, 99)}-{rng.randint(1000, 9999)}"


def card(rng: random.Random) -> str:
    return f"4111 1111 {rng.randint(1000, 9999)} {rng.randint(1000, 9999)}"


def account_number(rng: random.Random) -> str:
    return f"ACCT-{rng.randint(10000000, 99999999)}"


def ip_address(rng: random.Random) -> str:
    return f"192.168.{rng.randint(0, 10)}.{rng.randint(2, 250)}"


def case_id(rng: random.Random) -> str:
    return f"{rng.choice(['A', 'B', 'C', 'D'])}-{rng.randint(1000, 9999)}"


def assemble(
    case_id_value: str,
    locale: str,
    domain: str,
    split: str,
    parts: Sequence[Part],
    must_keep: Sequence[str],
    route_value: Optional[str] = None,
) -> Case:
    chunks: List[str] = []
    entities: List[Entity] = []
    cursor = 0
    for part in parts:
        if isinstance(part, str):
            chunks.append(part)
            cursor += len(part)
            continue
        text, label = part
        normalized = canonical_label(label)
        chunks.append(text)
        entities.append(Entity(label=normalized, text=text, start=cursor, end=cursor + len(text)))
        cursor += len(text)
    return Case(
        id=case_id_value,
        locale=locale,
        domain=domain,
        route=route_value or route(random.Random(case_id_value), domain),
        text="".join(chunks),
        entities=tuple(entities),
        must_keep=tuple(must_keep),
        split=split,
    )


def government_case(rng: random.Random, locale: str, split: str, index: int) -> Case:
    name = full_name(rng, locale)
    location = city(rng, locale)
    addr = address(rng, locale)
    mail = email_for(name, locale)
    cid = case_id(rng)
    localized = {
        "fr-CA": ["Citoyen ", " habite au ", " a ", " et utilise ", " pour son dossier ", "."],
        "es-ES": ["Solicitante ", " vive en ", " en ", " y usa ", " para su caso ", "."],
        "de-DE": ["Bewohner ", " wohnt in ", " in ", " und nutzt ", " fuer Fall ", "."],
    }.get(locale)
    if localized:
        a, b, c, d, e, f = localized
        parts: List[Part] = [a, (name, "PERSON"), b, (addr, "ADDRESS"), c, (location, "LOCATION"), d, (mail, "EMAIL"), e, cid, f]
    else:
        parts = ["Applicant ", (name, "PERSON"), " lives at ", (addr, "ADDRESS"), ", ", (location, "LOCATION"), " and uses ", (mail, "EMAIL"), " for benefits case ", cid, "."]
    return assemble(f"{split}_government_{index}", locale, "government_services", split, parts, ["benefits", cid], route(rng, "government_services"))


def healthcare_case(rng: random.Random, locale: str, split: str, index: int) -> Case:
    name = full_name(rng, locale)
    clinician = full_name(rng, locale)
    organization = org(rng, "healthcare")
    location = city(rng, locale)
    parts: List[Part] = [
        "Patient ", (name, "PERSON"),
        " met Dr ", (clinician, "PERSON"),
        " at ", (organization, "ORG"),
        " in ", (location, "LOCATION"),
        " and asked for a callback at ", (phone(rng), "PHONE"), ".",
    ]
    return assemble(f"{split}_healthcare_{index}", locale, "healthcare", split, parts, ["callback"], route(rng, "healthcare"))


def support_case(rng: random.Random, locale: str, split: str, index: int) -> Case:
    name = full_name(rng, locale)
    organization = org(rng, "customer_support")
    parts: List[Part] = [
        "Customer ", (name, "PERSON"),
        " contacted ", (organization, "ORG"),
        " about a refund to card ", (card(rng), "CREDIT_CARD"), ".",
    ]
    return assemble(f"{split}_support_{index}", locale, "customer_support", split, parts, ["refund"], route(rng, "customer_support"))


def security_case(rng: random.Random, locale: str, split: str, index: int) -> Case:
    name = full_name(rng, locale)
    mail = email_for(name, locale)
    parts: List[Part] = [
        "Resident ", (name, "PERSON"),
        " reported government ID ", (gov_id(rng), "GOV_ID"),
        " from IP ", (ip_address(rng), "IP_ADDRESS"),
        " and email ", (mail, "EMAIL"), ".",
    ]
    return assemble(f"{split}_security_{index}", locale, "account_security", split, parts, ["Resident"], route(rng, "account_security"))


def web_form_case(rng: random.Random, locale: str, split: str, index: int) -> Case:
    name = full_name(rng, locale)
    url = f"https://citizen.example/forms/{rng.randint(10000, 99999)}"
    organization = org(rng, "web_forms")
    parts: List[Part] = [
        "Contact ", (name, "PERSON"),
        " uploaded documents to ", (organization, "ORG"),
        " through ", (url, "URL"), ".",
    ]
    return assemble(f"{split}_web_form_{index}", locale, "web_forms", split, parts, ["Contact"], route(rng, "web_forms"))


def finance_case(rng: random.Random, locale: str, split: str, index: int) -> Case:
    name = full_name(rng, locale)
    organization = org(rng, "finance")
    location = city(rng, locale)
    parts: List[Part] = [
        "Payment review for ", (name, "PERSON"),
        " at ", (organization, "ORG"),
        " in ", (location, "LOCATION"),
        " references account ", (account_number(rng), "ACCOUNT_NUMBER"), ".",
    ]
    return assemble(f"{split}_finance_{index}", locale, "finance", split, parts, ["Payment review"], route(rng, "finance"))


def dense_mixed_case(rng: random.Random, locale: str, split: str, index: int) -> Case:
    primary = full_name(rng, locale)
    reviewer = full_name(rng, locale)
    location = city(rng, locale)
    organization = org(rng, rng.choice(["government_services", "healthcare", "account_security"]))
    parts: List[Part] = [
        "Escalation note: ", (primary, "PERSON"),
        " from ", (location, "LOCATION"),
        " was reviewed by ", (reviewer, "PERSON"),
        " after ", (organization, "ORG"),
        " found email ", (email_for(primary, locale), "EMAIL"), ".",
    ]
    return assemble(f"{split}_dense_{index}", locale, "account_security", split, parts, ["Escalation note"], route(rng, "account_security"))


def false_positive_case(rng: random.Random, locale: str, split: str, index: int) -> Case:
    text = rng.choice(FALSE_POSITIVE_TEXTS)
    return assemble(f"{split}_false_positive_{index}", locale, "false_positive", split, [text], ["policy", "route"], route(rng, "false_positive"))


TEMPLATES: Tuple[TemplateFn, ...] = (
    government_case,
    healthcare_case,
    support_case,
    security_case,
    web_form_case,
    finance_case,
    dense_mixed_case,
    false_positive_case,
)


def tokenize_with_offsets(text: str) -> List[Tuple[str, int, int]]:
    return [
        (match.group(0), match.start(), match.end())
        for match in re.finditer(r"\w+|[^\w\s]", text, flags=re.UNICODE)
    ]


def ner_training_row(case: Case) -> Optional[Dict[str, object]]:
    tokens = tokenize_with_offsets(case.text)
    labels = ["O"] * len(tokens)
    canonical_labels = ["O"] * len(tokens)
    has_ner = False
    for entity in case.entities:
        model_label = to_model_entity_label(entity.label)
        if not model_label:
            continue
        token_indexes = [
            idx
            for idx, (_, start, end) in enumerate(tokens)
            if start >= entity.start and end <= entity.end
        ]
        if not token_indexes:
            continue
        has_ner = True
        labels[token_indexes[0]] = f"B-{model_label}"
        canonical_labels[token_indexes[0]] = canonical_bio_label(f"B-{entity.label}")
        for idx in token_indexes[1:]:
            labels[idx] = f"I-{model_label}"
            canonical_labels[idx] = canonical_bio_label(f"I-{entity.label}")
    if not has_ner and case.domain != "false_positive":
        return None
    return {
        "id": case.id,
        "locale": case.locale,
        "domain": case.domain,
        "route": case.route,
        "labelNormalization": "piibench-style-canonical-v1",
        "syntheticDiversity": "gliner2-style-synthetic-pii-v1",
        "tokens": [token for token, _, _ in tokens],
        "labels": labels,
        "canonicalLabels": canonical_labels,
    }


def ner_eval_row(case: Case) -> Optional[Dict[str, object]]:
    entities = [
        {
            "label": entity.label,
            "text": entity.text,
            "start": entity.start,
            "end": entity.end,
        }
        for entity in case.entities
        if to_model_entity_label(entity.label)
    ]
    if not entities and case.domain != "false_positive":
        return None
    return {
        "id": case.id,
        "locale": case.locale,
        "domain": case.domain,
        "route": case.route,
        "labelNormalization": "piibench-style-canonical-v1",
        "syntheticDiversity": "gliner2-style-synthetic-pii-v1",
        "text": case.text,
        "entities": entities,
    }


def browser_eval_row(case: Case) -> Dict[str, object]:
    return {
        "id": case.id,
        "locale": case.locale,
        "domain": case.domain,
        "route": case.route,
        "labelNormalization": "piibench-style-canonical-v1",
        "syntheticDiversity": "gliner2-style-synthetic-pii-v1",
        "text": case.text,
        "mustRedact": [entity.text for entity in case.entities],
        "mustRedactEntities": [
            {
                "label": entity.label,
                "text": entity.text,
                "start": entity.start,
                "end": entity.end,
            }
            for entity in case.entities
        ],
        "mustKeep": list(case.must_keep),
        "expectedLabels": sorted({entity.label for entity in case.entities}),
    }


def generate_cases(count: int, split: str, rng: random.Random) -> List[Case]:
    locales = list(FIRST_NAMES.keys())
    cases: List[Case] = []
    for index in range(count):
        locale = locales[index % len(locales)]
        template = TEMPLATES[index % len(TEMPLATES)]
        cases.append(template(rng, locale, split, index))
    rng.shuffle(cases)
    return cases


def write_jsonl(path: Path, rows: Sequence[Dict[str, object]]) -> int:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n")
    return len(rows)


def summarize(cases: Sequence[Case]) -> Dict[str, object]:
    domains = Counter(case.domain for case in cases)
    locales = Counter(case.locale for case in cases)
    routes = Counter(case.route for case in cases)
    labels = Counter(entity.label for case in cases for entity in case.entities)
    model_labels = Counter(
        entity.label
        for case in cases
        for entity in case.entities
        if to_model_entity_label(entity.label)
    )
    return {
        "cases": len(cases),
        "labelNormalization": "piibench-style-canonical-v1",
        "syntheticDiversity": "gliner2-style-synthetic-pii-v1",
        "domains": dict(sorted(domains.items())),
        "locales": dict(sorted(locales.items())),
        "routes": dict(sorted(routes.items())),
        "entityLabels": dict(sorted(labels.items())),
        "modelEntityLabels": dict(sorted(model_labels.items())),
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output-dir", default="data/veilstream/generated")
    parser.add_argument("--train-count", type=int, default=1200)
    parser.add_argument("--dev-count", type=int, default=300)
    parser.add_argument("--ner-eval-count", type=int, default=300)
    parser.add_argument("--browser-eval-count", type=int, default=600)
    parser.add_argument("--seed", type=int, default=4242)
    args = parser.parse_args()

    output_dir = Path(args.output_dir)
    rng = random.Random(args.seed)
    train_cases = generate_cases(args.train_count, "train", rng)
    dev_cases = generate_cases(args.dev_count, "dev", rng)
    ner_eval_cases = generate_cases(args.ner_eval_count, "ner_eval", rng)
    browser_eval_cases = generate_cases(args.browser_eval_count, "browser_eval", rng)

    train_rows = [row for case in train_cases if (row := ner_training_row(case)) is not None]
    dev_rows = [row for case in dev_cases if (row := ner_training_row(case)) is not None]
    ner_eval_rows = [row for case in ner_eval_cases if (row := ner_eval_row(case)) is not None]
    browser_rows = [browser_eval_row(case) for case in browser_eval_cases]

    counts = {
        "train": write_jsonl(output_dir / "ner-train.generated.jsonl", train_rows),
        "dev": write_jsonl(output_dir / "ner-dev.generated.jsonl", dev_rows),
        "nerEval": write_jsonl(output_dir / "ner-eval.generated.jsonl", ner_eval_rows),
        "browserEval": write_jsonl(output_dir / "browser-privacy-eval.generated.jsonl", browser_rows),
    }
    summary = {
        "counts": counts,
        "train": summarize(train_cases),
        "dev": summarize(dev_cases),
        "nerEval": summarize(ner_eval_cases),
        "browserEval": summarize(browser_eval_cases),
        "files": {
            "train": str(output_dir / "ner-train.generated.jsonl"),
            "dev": str(output_dir / "ner-dev.generated.jsonl"),
            "nerEval": str(output_dir / "ner-eval.generated.jsonl"),
            "browserEval": str(output_dir / "browser-privacy-eval.generated.jsonl"),
        },
    }
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "corpus-summary.json").write_text(
        json.dumps(summary, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    print(json.dumps(summary, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
