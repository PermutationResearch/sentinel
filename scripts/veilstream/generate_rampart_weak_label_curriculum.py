#!/usr/bin/env python3
"""Generate targeted Rampart-like PII rows for weak exact-span labels.

This is not general synthetic filler. It creates a compact curriculum for the
labels that failed the external exact-span gate hardest: passport, driver's
license, bank account, routing number, and username. Rows include hard negatives
with nearby identifier-looking strings so the model learns restraint as well as
recall.
"""

from __future__ import annotations

import argparse
import json
import random
import re
from collections import Counter
from pathlib import Path
from typing import Any, Dict, Iterable, List, Sequence, Tuple

from pii_labels import label_space


Span = Tuple[str, str]
TOKEN_RE = re.compile(r"@[A-Za-z0-9_.-]+|[A-Za-z0-9]+(?:[-_./][A-Za-z0-9]+)*|[^\s]")

PASSPORT_CONTEXTS = (
    "Passport number {value} was checked before boarding.",
    "Use passport no. {value} for the travel document field.",
    "The guest wrote Passport: {value} on the intake form.",
    "Document type passport, identifier {value}, country {country}.",
    "Border services asked for passport id {value}.",
    "The KYC record lists passport_number={value}.",
    "Traveler passport # {value} expires next year.",
    "The passport value is {value}; do not include the label.",
)

DRIVERS_LICENSE_CONTEXTS = (
    "Driver license number {value} was copied from the card.",
    "Use DL# {value} for the motor vehicle record.",
    "The rental desk recorded driver's licence {value}.",
    "License class G, driver id {value}, province {region}.",
    "The traffic report lists drivers_license={value}.",
    "Operator license no. {value} matched the identity document.",
    "The license value is {value}; keep the state prefix out of the span.",
    "DMV lookup returned driver_license_number {value}.",
)

BANK_ACCOUNT_CONTEXTS = (
    "Bank account number {value} receives payroll deposits.",
    "Send the refund to acct no. {value}.",
    "The ACH form lists account={value}.",
    "Direct deposit account number {value} was verified.",
    "Wire instructions show beneficiary account {value}.",
    "The bank account value is {value}; routing is separate.",
    "Checking account # {value} belongs to the customer.",
    "For settlement, use account number {value}.",
)

ROUTING_CONTEXTS = (
    "Routing number {value} appears above the account number.",
    "ACH routing transit number {value} was validated.",
    "The wire form lists routing_number={value}.",
    "Bank routing # {value} belongs to the receiving bank.",
)

USERNAME_CONTEXTS = (
    "Username {value} signed in from a new device.",
    "The account handle is {value}.",
    "Login id {value} was used for support.",
    "Set username={value} on the customer record.",
    "The forum profile lists user name {value}.",
    "Invite {value} to the workspace.",
    "The social handle {value} posted the receipt.",
    "Operator {value} approved the change.",
)

MIXED_CONTEXTS = (
    "KYC review: passport {passport}, bank account {bank_account}, username {username}.",
    "Rental intake listed driver license {drivers_license} and account handle {username}.",
    "Wire setup for {username}: routing {routing_number}, account {bank_account}.",
    "Travel profile {username} has passport no. {passport} and DL {drivers_license}.",
)

NEGATIVE_TEMPLATES = (
    "The passport office closes at 5 and does not accept walk-ins.",
    "Passport renewal instructions mention form DS-82 as an example only.",
    "Driver license requirements vary by state and age.",
    "The driver license field accepts letters and numbers.",
    "Use the sample DL-000-000 only in screenshots.",
    "The account number field is required on the form.",
    "Do not paste a real bank account into the demo textbox.",
    "The bank account help page shows 000000000 as placeholder text.",
    "Routing numbers are nine digits in the United States.",
    "The routing guide includes example 000000000 for documentation.",
    "The username must be between 6 and 30 characters.",
    "Enter your username in the login field.",
    "The string @media appears in the stylesheet.",
    "Contact support@example.com rather than using a username.",
    "The ticket number TK-{digits} is not a passport.",
    "Order id {digits} should not be treated as a bank account.",
    "Invoice {digits} was created for a non-financial document.",
    "Serial number SN-{digits} belongs to a device.",
    "Tracking code 1Z{digits} is a shipment identifier.",
    "The placeholder user_name column is empty.",
)

COUNTRIES = ("US", "CA", "GB", "DE", "FR", "IN", "JP", "AU", "BR", "MX")
REGIONS = ("CA", "NY", "TX", "ON", "BC", "QC", "FL", "IL", "WA", "AZ")


def letters(rng: random.Random, count: int) -> str:
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    return "".join(rng.choice(alphabet) for _ in range(count))


def digits(rng: random.Random, count: int) -> str:
    return "".join(rng.choice("0123456789") for _ in range(count))


def grouped_digits(rng: random.Random, groups: Sequence[int], sep: str) -> str:
    return sep.join(digits(rng, count) for count in groups)


def passport_value(rng: random.Random) -> str:
    pattern = rng.choice((
        lambda: letters(rng, 1) + digits(rng, 8),
        lambda: letters(rng, 2) + digits(rng, 6),
        lambda: digits(rng, 2) + letters(rng, 2) + digits(rng, 5),
        lambda: letters(rng, 1) + digits(rng, 7),
        lambda: letters(rng, 2) + "-" + digits(rng, 7),
        lambda: letters(rng, 1) + digits(rng, 3) + "-" + digits(rng, 4),
        lambda: "P" + digits(rng, 7),
    ))
    return pattern()


def drivers_license_value(rng: random.Random) -> str:
    pattern = rng.choice((
        lambda: letters(rng, 1) + digits(rng, 7),
        lambda: letters(rng, 1) + digits(rng, 3) + "-" + digits(rng, 3) + "-" + digits(rng, 3),
        lambda: digits(rng, 1) + letters(rng, 1) + digits(rng, 6),
        lambda: letters(rng, 2) + "-" + digits(rng, 4) + "-" + digits(rng, 5),
        lambda: letters(rng, 1) + digits(rng, 4) + "-" + digits(rng, 5) + "-" + digits(rng, 5),
        lambda: digits(rng, 3) + "-" + digits(rng, 3) + "-" + digits(rng, 3),
        lambda: letters(rng, 1) + digits(rng, 12),
    ))
    return pattern()


def bank_account_value(rng: random.Random) -> str:
    pattern = rng.choice((
        lambda: digits(rng, rng.randint(8, 12)),
        lambda: grouped_digits(rng, (4, 4, 4), " "),
        lambda: grouped_digits(rng, (3, 6, 3), "-"),
        lambda: letters(rng, 2) + digits(rng, 2) + " " + grouped_digits(rng, (4, 4, 4), " "),
        lambda: digits(rng, 2) + "-" + digits(rng, 7) + "-" + digits(rng, 2),
    ))
    return pattern()


def routing_number_value(rng: random.Random) -> str:
    return digits(rng, 9)


def username_value(rng: random.Random) -> str:
    first = rng.choice(("alex", "sam", "nina", "river", "morgan", "casey", "taylor", "avery", "jordan", "maya"))
    tail = rng.choice((
        rng.choice(("_", ".", "-")) + rng.choice(("ops", "dev", "payroll", "admin", "travels")),
        str(rng.randint(17, 999)),
        rng.choice(("_", ".")) + letters(rng, 2).lower(),
        "",
    ))
    value = first + tail
    if rng.random() < 0.35:
        value = "@" + value
    return value


def tokenize(text: str) -> Tuple[List[str], List[Tuple[int, int]]]:
    matches = list(TOKEN_RE.finditer(text))
    return [match.group(0) for match in matches], [(match.start(), match.end()) for match in matches]


def labels_for(tokens: Sequence[str], offsets: Sequence[Tuple[int, int]], spans: Sequence[Tuple[str, int, int]]) -> List[str]:
    labels = ["O"] * len(tokens)
    for entity, start, end in spans:
        first = True
        for index, (token_start, token_end) in enumerate(offsets):
            if token_start >= start and token_end <= end:
                prefix = "B" if first else "I"
                labels[index] = f"{prefix}-{entity}"
                first = False
    return labels


def make_row(row_id: str, text: str, values: Sequence[Span], source: str) -> Dict[str, Any]:
    spans: List[Tuple[str, int, int]] = []
    search_from = 0
    for entity, value in values:
        start = text.find(value, search_from)
        if start < 0:
            start = text.find(value)
        if start < 0:
            raise ValueError(f"Value {value!r} not found in {text!r}")
        end = start + len(value)
        spans.append((entity, start, end))
        search_from = end

    tokens, offsets = tokenize(text)
    labels = labels_for(tokens, offsets, spans)
    entities = [
        {"label": entity, "text": text[start:end], "start": start, "end": end}
        for entity, start, end in spans
    ]
    return {
        "id": row_id,
        "source": source,
        "locale": "synthetic-pii-curriculum",
        "domain": "weak-label-hard-negative-curriculum",
        "route": "/synthetic/rampart-like/weak-label-curriculum",
        "labelProfile": "rampart_like",
        "text": text,
        "entities": entities,
        "tokens": tokens,
        "labels": labels,
    }


def positive_rows(rng: random.Random, label: str, count: int, prefix: str) -> Iterable[Dict[str, Any]]:
    if label == "PASSPORT":
        contexts = PASSPORT_CONTEXTS
        make_value = passport_value
        extras = lambda: {"country": rng.choice(COUNTRIES)}
    elif label == "DRIVERS_LICENSE":
        contexts = DRIVERS_LICENSE_CONTEXTS
        make_value = drivers_license_value
        extras = lambda: {"region": rng.choice(REGIONS)}
    elif label == "BANK_ACCOUNT":
        contexts = BANK_ACCOUNT_CONTEXTS
        make_value = bank_account_value
        extras = dict
    elif label == "ROUTING_NUMBER":
        contexts = ROUTING_CONTEXTS
        make_value = routing_number_value
        extras = dict
    elif label == "USERNAME":
        contexts = USERNAME_CONTEXTS
        make_value = username_value
        extras = dict
    else:
        raise ValueError(f"Unsupported curriculum label {label}")

    for index in range(count):
        value = make_value(rng)
        fields = {"value": value, **extras()}
        text = rng.choice(contexts).format(**fields)
        if rng.random() < 0.25:
            text = f"{text} Reference {rng.choice(('invoice', 'ticket', 'case'))} {digits(rng, 6)} is not PII."
        yield make_row(f"{prefix}_{label.lower()}_{index}", text, [(label, value)], "rampart-weak-label-positive")


def mixed_rows(rng: random.Random, count: int, prefix: str) -> Iterable[Dict[str, Any]]:
    for index in range(count):
        values = {
            "passport": passport_value(rng),
            "drivers_license": drivers_license_value(rng),
            "bank_account": bank_account_value(rng),
            "routing_number": routing_number_value(rng),
            "username": username_value(rng),
        }
        text = rng.choice(MIXED_CONTEXTS).format(**values)
        spans = [
            ("PASSPORT", values["passport"]),
            ("DRIVERS_LICENSE", values["drivers_license"]),
            ("BANK_ACCOUNT", values["bank_account"]),
            ("ROUTING_NUMBER", values["routing_number"]),
            ("USERNAME", values["username"]),
        ]
        present = [(entity, value) for entity, value in spans if value in text]
        yield make_row(f"{prefix}_mixed_{index}", text, present, "rampart-weak-label-mixed")


def negative_rows(rng: random.Random, count: int, prefix: str) -> Iterable[Dict[str, Any]]:
    for index in range(count):
        text = rng.choice(NEGATIVE_TEMPLATES).format(digits=digits(rng, rng.randint(6, 10)))
        if rng.random() < 0.35:
            text += f" Example token {rng.choice((passport_value, drivers_license_value, bank_account_value))(rng)} is synthetic."
        yield make_row(f"{prefix}_negative_{index}", text, [], "rampart-weak-label-hard-negative")


def summarize(rows: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    mentions = Counter(
        label[2:]
        for row in rows
        for label in row["labels"]
        if isinstance(label, str) and label.startswith("B-")
    )
    return {
        "rows": len(rows),
        "rowsWithEntities": sum(any(label != "O" for label in row["labels"]) for row in rows),
        "tokens": sum(len(row["tokens"]) for row in rows),
        "entityMentions": dict(sorted(mentions.items())),
        "labelSpace": label_space("rampart_like"),
    }


def write_jsonl(path: Path, rows: Iterable[Dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", required=True)
    parser.add_argument("--report", default="")
    parser.add_argument("--seed", type=int, default=9301)
    parser.add_argument("--passport", type=int, default=1200)
    parser.add_argument("--drivers-license", type=int, default=1200)
    parser.add_argument("--bank-account", type=int, default=1400)
    parser.add_argument("--routing-number", type=int, default=500)
    parser.add_argument("--username", type=int, default=1400)
    parser.add_argument("--mixed", type=int, default=700)
    parser.add_argument("--negative", type=int, default=2200)
    args = parser.parse_args()

    rng = random.Random(args.seed)
    rows: List[Dict[str, Any]] = []
    prefix = f"weak_curriculum_{args.seed}"
    rows.extend(positive_rows(rng, "PASSPORT", args.passport, prefix))
    rows.extend(positive_rows(rng, "DRIVERS_LICENSE", args.drivers_license, prefix))
    rows.extend(positive_rows(rng, "BANK_ACCOUNT", args.bank_account, prefix))
    rows.extend(positive_rows(rng, "ROUTING_NUMBER", args.routing_number, prefix))
    rows.extend(positive_rows(rng, "USERNAME", args.username, prefix))
    rows.extend(mixed_rows(rng, args.mixed, prefix))
    rows.extend(negative_rows(rng, args.negative, prefix))
    rng.shuffle(rows)

    write_jsonl(Path(args.output), rows)
    report = {
        "seed": args.seed,
        "recipe": {
            "passport": args.passport,
            "driversLicense": args.drivers_license,
            "bankAccount": args.bank_account,
            "routingNumber": args.routing_number,
            "username": args.username,
            "mixed": args.mixed,
            "negative": args.negative,
        },
        **summarize(rows),
    }
    print(json.dumps(report, indent=2))
    if args.report:
        report_path = Path(args.report)
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
