#!/usr/bin/env python3
"""Run the repeatable VeilStream student-model candidate gate.

The command intentionally chains the boring release steps:
train -> export -> quantize -> calibrate -> external exact-span eval -> errors.

Use `--dry-run` to print the commands before starting a potentially long local
training job.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import List


def run(command: List[str], *, dry_run: bool) -> None:
    print(" ".join(command))
    if not dry_run:
        subprocess.run(command, check=True)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--train-jsonl", required=True)
    parser.add_argument("--validation-jsonl", required=True)
    parser.add_argument(
        "--calibration-jsonl",
        default="",
        help="Exact-span validation JSONL for threshold calibration. Defaults to --validation-jsonl.",
    )
    parser.add_argument("--external-eval-jsonl", required=True)
    parser.add_argument("--model-id", default="sentence-transformers/all-MiniLM-L6-v2")
    parser.add_argument(
        "--label-profile",
        choices=["legacy_semantic", "rampart_like"],
        default="rampart_like",
    )
    parser.add_argument("--output-root", default="models/veilstream-browser/candidates/distilled")
    parser.add_argument("--epochs", type=float, default=6)
    parser.add_argument("--batch-size", type=int, default=16)
    parser.add_argument("--eval-batch-size", type=int, default=32)
    parser.add_argument("--learning-rate", default="5e-5")
    parser.add_argument("--class-weighting", choices=["none", "balanced"], default="none")
    parser.add_argument("--entity-weight-multiplier", default="1.0")
    parser.add_argument("--early-stopping-patience", type=int, default=2)
    parser.add_argument("--early-stopping-threshold", default="0.001")
    parser.add_argument("--threshold-candidates", default="0,0.2,0.4,0.6,0.7,0.8,0.9")
    parser.add_argument("--python", default=sys.executable)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    root = Path(args.output_root)
    model_dir = root / "student"
    onnx_dir = root / "onnx"
    reports_dir = root / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)
    calibration_jsonl = args.calibration_jsonl or args.validation_jsonl

    commands = [
        [
            args.python,
            "scripts/veilstream/train_ner.py",
            "--model-id",
            args.model_id,
            "--label-profile",
            args.label_profile,
            "--train-jsonl",
            args.train_jsonl,
            "--eval-jsonl",
            args.validation_jsonl,
            "--output-dir",
            str(model_dir),
            "--epochs",
            str(args.epochs),
            "--batch-size",
            str(args.batch_size),
            "--eval-batch-size",
            str(args.eval_batch_size),
            "--learning-rate",
            str(args.learning_rate),
            "--class-weighting",
            args.class_weighting,
            "--entity-weight-multiplier",
            str(args.entity_weight_multiplier),
            "--early-stopping-patience",
            str(args.early_stopping_patience),
            "--early-stopping-threshold",
            str(args.early_stopping_threshold),
            "--report",
            str(reports_dir / "training-report.json"),
        ],
        [
            args.python,
            "scripts/veilstream/export_onnx.py",
            "--model-dir",
            str(model_dir),
            "--output-dir",
            str(onnx_dir),
        ],
        [
            args.python,
            "scripts/veilstream/quantize_onnx.py",
            "--input",
            str(onnx_dir / "model.fp32.onnx"),
            "--output",
            str(onnx_dir / "model.int8.onnx"),
        ],
        [
            args.python,
            "scripts/veilstream/calibrate_ner_thresholds.py",
            "--onnx",
            str(onnx_dir / "model.int8.onnx"),
            "--tokenizer-dir",
            str(onnx_dir),
            "--eval-jsonl",
            calibration_jsonl,
            "--thresholds-output",
            str(onnx_dir / "thresholds.validation.json"),
            "--report",
            str(reports_dir / "threshold-calibration-report.json"),
            "--candidates",
            args.threshold_candidates,
        ],
        [
            args.python,
            "scripts/veilstream/eval_ner_model.py",
            "--onnx",
            str(onnx_dir / "model.int8.onnx"),
            "--tokenizer-dir",
            str(onnx_dir),
            "--eval-jsonl",
            args.external_eval_jsonl,
            "--thresholds-json",
            str(onnx_dir / "thresholds.validation.json"),
            "--report",
            str(reports_dir / "external-exact-span-eval.json"),
            "--iterations",
            "1",
        ],
        [
            args.python,
            "scripts/veilstream/analyze_ner_errors.py",
            "--onnx",
            str(onnx_dir / "model.int8.onnx"),
            "--tokenizer-dir",
            str(onnx_dir),
            "--eval-jsonl",
            args.external_eval_jsonl,
            "--thresholds-json",
            str(onnx_dir / "thresholds.validation.json"),
            "--report",
            str(reports_dir / "external-error-analysis.json"),
            "--review-queue",
            str(reports_dir / "external-review-queue.jsonl"),
            "--privacy-safe-review",
        ],
    ]

    for command in commands:
        run(command, dry_run=args.dry_run)

    manifest = {
        "kind": "veilstream-candidate-gate-v1",
        "outputRoot": str(root),
        "trainJsonl": args.train_jsonl,
        "labelProfile": args.label_profile,
        "validationJsonl": args.validation_jsonl,
        "calibrationJsonl": calibration_jsonl,
        "externalEvalJsonl": args.external_eval_jsonl,
        "dryRun": args.dry_run,
    }
    (reports_dir / "candidate-gate-manifest.json").write_text(
        json.dumps(manifest, indent=2) + "\n",
        encoding="utf-8",
    )


if __name__ == "__main__":
    main()
