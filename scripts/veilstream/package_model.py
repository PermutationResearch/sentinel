#!/usr/bin/env python3
"""Package VeilStream browser model assets with hash-named immutable files."""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
from pathlib import Path
from typing import Dict, Optional, Tuple

from pii_labels import canonical_label


TOKENIZER_FILES = (
    "tokenizer.json",
    "tokenizer_config.json",
    "special_tokens_map.json",
    "vocab.txt",
    "spm.model",
    "labels.json",
)

DEFAULT_THRESHOLDS = {
	"PERSON": 0.82,
	"LOCATION": 0.90,
	"ORG": 0.92,
}
DEFAULT_ENTITY_THRESHOLD = 0.5


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def copy_hashed(src: Path, output_dir: Path, stem: str, suffix: str) -> Path:
    digest = sha256_file(src)[:12]
    dest = output_dir / f"{stem}.{digest}{suffix}"
    shutil.copy2(src, dest)
    return dest


def maybe_copy_hashed(
    src: Optional[str],
    output_dir: Path,
    stem: str,
    suffix: str,
) -> Optional[Path]:
    if not src:
        return None
    return copy_hashed(Path(src), output_dir, stem, suffix)


def prefixed(url_prefix: str, path: Path) -> str:
    return f"{url_prefix.rstrip('/')}/{path.name}"


def parse_threshold(value: str) -> Tuple[str, float]:
    if "=" not in value:
        raise argparse.ArgumentTypeError("threshold must be LABEL=VALUE")
    label, raw_threshold = value.split("=", 1)
    normalized = canonical_label(label)
    threshold = float(raw_threshold)
    if threshold < 0 or threshold > 1:
        raise argparse.ArgumentTypeError("threshold must be between 0 and 1")
    return normalized, threshold


def manifest_labels(tokenizer_dir: Path) -> list[str]:
    labels_path = tokenizer_dir / "labels.json"
    if not labels_path.exists():
        return ["PERSON", "LOCATION", "ORG"]

    payload = json.loads(labels_path.read_text(encoding="utf-8"))
    raw_labels = payload.get("labels")
    if not raw_labels:
        raw_labels = [
            label
            for _, label in sorted(
                payload.get("id2label", {}).items(),
                key=lambda item: int(item[0]),
            )
        ]
    labels: list[str] = []
    seen: set[str] = set()
    for raw_label in raw_labels:
        label = str(raw_label)
        if label == "O":
            continue
        if label.startswith(("B-", "I-")):
            label = label[2:]
        label = label.replace("PER", "PERSON").replace("LOC", "LOCATION")
        if label not in seen:
            seen.add(label)
            labels.append(label)
    return labels or ["PERSON", "LOCATION", "ORG"]


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--onnx", default="models/veilstream-browser/onnx/model.int8.onnx")
    parser.add_argument("--tokenizer-dir", default="models/veilstream-browser/onnx")
    parser.add_argument(
        "--adapter",
        default="packages/veilstream-browser/model-artifacts/ort-token-classification-adapter.js",
    )
    parser.add_argument("--ort-js")
    parser.add_argument("--ort-wasm")
    parser.add_argument("--output-dir", default="models/veilstream-browser/public")
    parser.add_argument("--url-prefix", default="/models/veilstream")
    parser.add_argument("--name", default="veilstream-ner-int8")
    parser.add_argument("--version", default="0.2.0")
    parser.add_argument("--language", default="multilingual-lite")
    parser.add_argument("--threshold", action="append", type=parse_threshold, default=[])
    parser.add_argument("--thresholds-json", default="")
    parser.add_argument("--label-normalization", default="piibench-style-canonical-v1")
    parser.add_argument("--synthetic-diversity", default="gliner2-style-synthetic-pii-v1")
    args = parser.parse_args()

    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    onnx_path = Path(args.onnx)
    packaged_model = copy_hashed(onnx_path, output_dir, args.name, ".onnx")
    model_size = packaged_model.stat().st_size

    runtime: Dict[str, str] = {
        "adapterUrl": prefixed(args.url_prefix, copy_hashed(Path(args.adapter), output_dir, "ort-token-classification-adapter", ".js")),
        "modelUrl": prefixed(args.url_prefix, packaged_model),
    }

    ort_js = maybe_copy_hashed(args.ort_js, output_dir, "ort-runtime", ".mjs")
    if ort_js:
        runtime["ortJsUrl"] = prefixed(args.url_prefix, ort_js)

    ort_wasm = maybe_copy_hashed(args.ort_wasm, output_dir, "ort-wasm", ".wasm")
    if ort_wasm:
        runtime["wasmUrl"] = prefixed(args.url_prefix, ort_wasm)

    tokenizer_dir = Path(args.tokenizer_dir)
    labels = manifest_labels(tokenizer_dir)
    for file_name in TOKENIZER_FILES:
        src = tokenizer_dir / file_name
        if not src.exists():
            continue
        dest = copy_hashed(src, output_dir, Path(file_name).stem, Path(file_name).suffix)
        if file_name == "vocab.txt":
            runtime["vocabUrl"] = prefixed(args.url_prefix, dest)
        if file_name == "tokenizer.json":
            runtime["tokenizerUrl"] = prefixed(args.url_prefix, dest)
        if file_name == "labels.json":
            runtime["labelsUrl"] = prefixed(args.url_prefix, dest)

    thresholds = {
        label: DEFAULT_THRESHOLDS.get(label, DEFAULT_ENTITY_THRESHOLD)
        for label in labels
    }
    if args.thresholds_json:
        payload = json.loads(Path(args.thresholds_json).read_text(encoding="utf-8"))
        for label, threshold in payload.items():
            thresholds[canonical_label(label)] = float(threshold)
    for label, threshold in args.threshold:
        thresholds[label] = threshold

    manifest = {
        "format": "sentinel.veilstream.wasm-nlp.v1",
        "name": args.name,
        "version": args.version,
        "sizeBytes": model_size,
        "sha256": sha256_file(packaged_model),
        "labels": labels,
        "language": args.language,
        "labelNormalization": args.label_normalization,
        "syntheticDiversity": args.synthetic_diversity,
        "runtime": runtime,
        "thresholds": thresholds,
        "tokenizer": {
            "lowercase": True,
            "maxLength": 160,
        },
        "description": "Browser-local quantized NER model for VeilStream PII detection.",
    }

    manifest_path = output_dir / f"{args.name}.{args.version}.manifest.json"
    with manifest_path.open("w", encoding="utf-8") as handle:
        json.dump(manifest, handle, indent=2)
        handle.write("\n")
    print(f"Packaged {manifest_path}")


if __name__ == "__main__":
    main()
