#!/usr/bin/env python3
"""Download clean bounded PIIBench rows from Hugging Face.

The datasets server can return truncated cells for long rows. Prefer
`--transport raw-file` for larger slices; it streams the repository JSONL file
directly and avoids row-cell truncation. In both modes we keep only rows whose
token/label arrays are complete and aligned.
"""

from __future__ import annotations

import argparse
import json
import time
import urllib.parse
import urllib.request
from urllib.error import HTTPError, URLError
from pathlib import Path
from typing import Any, Dict, List


def fetch_page(
    dataset: str,
    split: str,
    offset: int,
    length: int,
    retries: int,
    backoff: float,
) -> Dict[str, Any]:
    query = urllib.parse.urlencode(
        {
            "dataset": dataset,
            "config": "default",
            "split": split,
            "offset": str(offset),
            "length": str(length),
        },
    )
    url = f"https://datasets-server.huggingface.co/rows?{query}"
    for attempt in range(retries + 1):
        try:
            request = urllib.request.Request(
                url,
                headers={"User-Agent": "sentinel-veilstream-eval/0.1"},
            )
            with urllib.request.urlopen(request, timeout=30) as response:
                return json.loads(response.read().decode("utf-8"))
        except HTTPError as error:
            if error.code != 429 or attempt >= retries:
                raise
            retry_after = error.headers.get("Retry-After")
            delay = float(retry_after) if retry_after else backoff * (2 ** attempt)
            time.sleep(delay)
        except URLError:
            if attempt >= retries:
                raise
            time.sleep(backoff * (2 ** attempt))
    raise RuntimeError("unreachable retry state")


def split_file_name(split: str) -> str:
    if split == "validation":
        return "validation.jsonl"
    return f"{split}.jsonl"


def raw_file_url(dataset: str, split: str) -> str:
    quoted_dataset = urllib.parse.quote(dataset, safe="/")
    return f"https://huggingface.co/datasets/{quoted_dataset}/resolve/main/data/{split_file_name(split)}"


def is_clean_row(wrapper: Dict[str, Any]) -> bool:
    if wrapper.get("truncated_cells"):
        return False
    row = wrapper.get("row")
    if not isinstance(row, dict):
        return False
    tokens = row.get("tokens")
    labels = row.get("labels")
    return isinstance(tokens, list) and isinstance(labels, list) and len(tokens) == len(labels)


def is_clean_payload(row: Dict[str, Any]) -> bool:
    tokens = row.get("tokens")
    labels = row.get("labels")
    return isinstance(tokens, list) and isinstance(labels, list) and len(tokens) == len(labels)


def download_from_raw_file(args: argparse.Namespace) -> Dict[str, Any]:
    rows: List[Dict[str, Any]] = []
    skipped_misaligned = 0
    seen = 0
    request = urllib.request.Request(
        raw_file_url(args.dataset, args.split),
        headers={"User-Agent": "sentinel-veilstream-eval/0.1"},
    )
    with urllib.request.urlopen(request, timeout=60) as response:
        for raw_line in response:
            if len(rows) >= args.target:
                break
            line = raw_line.decode("utf-8").strip()
            if not line:
                continue
            seen += 1
            row = json.loads(line)
            if not isinstance(row, dict) or not is_clean_payload(row):
                skipped_misaligned += 1
                continue
            rows.append(row)

    write_rows(Path(args.output), rows)
    return {
        "dataset": args.dataset,
        "split": args.split,
        "transport": "raw-file",
        "output": args.output,
        "target": args.target,
        "rows": len(rows),
        "seen": seen,
        "skippedMisaligned": skipped_misaligned,
    }


def write_rows(path: Path, rows: List[Dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, separators=(",", ":")))
            handle.write("\n")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--split", required=True)
    parser.add_argument("--output", required=True)
    parser.add_argument("--target", type=int, required=True)
    parser.add_argument("--dataset", default="Pritesh-2711/pii-bench")
    parser.add_argument("--transport", choices=["dataset-server", "raw-file"], default="dataset-server")
    parser.add_argument("--page-size", type=int, default=100)
    parser.add_argument("--start-offset", type=int, default=0)
    parser.add_argument("--max-offset", type=int, default=100000)
    parser.add_argument("--sleep", type=float, default=0.1)
    parser.add_argument("--retries", type=int, default=6)
    parser.add_argument("--backoff", type=float, default=2.0)
    args = parser.parse_args()

    if args.transport == "raw-file":
        report = download_from_raw_file(args)
        print(json.dumps(report, indent=2))
        if report["rows"] < args.target:
            raise SystemExit(f"Only collected {report['rows']} clean rows; target was {args.target}")
        return

    rows: List[Dict[str, Any]] = []
    offset = args.start_offset
    fetched = 0
    skipped_truncated = 0
    skipped_misaligned = 0

    while len(rows) < args.target and offset < args.max_offset:
        page = fetch_page(
            args.dataset,
            args.split,
            offset,
            args.page_size,
            retries=args.retries,
            backoff=args.backoff,
        )
        fetched_rows = page.get("rows", [])
        if not fetched_rows:
            break
        fetched += len(fetched_rows)

        for wrapper in fetched_rows:
            if wrapper.get("truncated_cells"):
                skipped_truncated += 1
                continue
            row = wrapper.get("row")
            if not isinstance(row, dict):
                skipped_misaligned += 1
                continue
            tokens = row.get("tokens")
            labels = row.get("labels")
            if not isinstance(tokens, list) or not isinstance(labels, list) or len(tokens) != len(labels):
                skipped_misaligned += 1
                continue
            rows.append(row)
            if len(rows) >= args.target:
                break

        offset += args.page_size
        time.sleep(args.sleep)

    output_path = Path(args.output)
    write_rows(output_path, rows)

    report = {
        "dataset": args.dataset,
        "split": args.split,
        "transport": "dataset-server",
        "output": str(output_path),
        "target": args.target,
        "rows": len(rows),
        "fetched": fetched,
        "lastOffset": offset,
        "skippedTruncated": skipped_truncated,
        "skippedMisaligned": skipped_misaligned,
    }
    print(json.dumps(report, indent=2))
    if len(rows) < args.target:
        raise SystemExit(f"Only collected {len(rows)} clean rows; target was {args.target}")


if __name__ == "__main__":
    main()
