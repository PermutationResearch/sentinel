#!/usr/bin/env python3
"""Run one repeatable VeilStream PII distillation cycle.

This is the production model-building loop, deliberately split-safe:

1. mine errors on train-owned exact-span rows with the current candidate;
2. build the next distilled training/validation corpus;
3. run the normal candidate gate against a held-out exact-span eval.

Optional teacher exact-span files may be included, but by default only reviewed
teacher rows are accepted by build_distillation_corpus.py.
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


def append_arg(command: List[str], flag: str, values: List[str]) -> None:
    for value in values:
        command.extend([flag, value])


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--cycle-name", default="piibench-clean-semantic-v2")
    parser.add_argument("--seed-model-onnx", required=True)
    parser.add_argument("--seed-tokenizer-dir", required=True)
    parser.add_argument("--seed-thresholds-json", required=True)
    parser.add_argument("--train-exact", action="append", default=[])
    parser.add_argument("--train-compact", action="append", default=[])
    parser.add_argument("--validation-exact", action="append", default=[])
    parser.add_argument("--validation-compact", action="append", default=[])
    parser.add_argument("--teacher-exact", action="append", default=[])
    parser.add_argument("--accept-unreviewed-teacher", action="store_true")
    parser.add_argument("--external-eval-jsonl", required=True)
    parser.add_argument("--data-root", default="data/veilstream/distillation")
    parser.add_argument("--model-root", default="models/veilstream-browser/candidates")
    parser.add_argument("--error-root", default="data/veilstream/distillation/error-mining")
    parser.add_argument("--epochs", type=float, default=8)
    parser.add_argument("--batch-size", type=int, default=16)
    parser.add_argument("--eval-batch-size", type=int, default=32)
    parser.add_argument("--learning-rate", default="4e-5")
    parser.add_argument("--entity-weight-multiplier", default="1.8")
    parser.add_argument("--early-stopping-patience", type=int, default=2)
    parser.add_argument("--early-stopping-threshold", default="0.001")
    parser.add_argument("--org-boost", type=int, default=4)
    parser.add_argument("--person-boost", type=int, default=1)
    parser.add_argument("--location-boost", type=int, default=3)
    parser.add_argument("--positive-error-repeat", type=int, default=3)
    parser.add_argument("--hard-negative-repeat", type=int, default=2)
    parser.add_argument("--negative-cap-ratio", type=float, default=0.35)
    parser.add_argument("--python", default=sys.executable)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    if not args.train_exact:
        raise SystemExit("--train-exact is required so mined errors can map back to gold spans")
    if not (args.train_compact or args.train_exact):
        raise SystemExit("At least one training corpus is required")
    if not (args.validation_compact or args.validation_exact):
        raise SystemExit("At least one validation corpus is required")

    data_dir = Path(args.data_root) / args.cycle_name
    model_dir = Path(args.model_root) / args.cycle_name
    error_dir = Path(args.error_root) / args.cycle_name
    review_queue = error_dir / "train-review-queue.jsonl"
    error_report = error_dir / "train-error-analysis.json"
    manifest_path = data_dir / "distillation-cycle-manifest.json"

    if not args.dry_run:
        data_dir.mkdir(parents=True, exist_ok=True)
        error_dir.mkdir(parents=True, exist_ok=True)

    mine_command = [
        args.python,
        "scripts/veilstream/analyze_ner_errors.py",
        "--onnx",
        args.seed_model_onnx,
        "--tokenizer-dir",
        args.seed_tokenizer_dir,
        "--eval-jsonl",
        args.train_exact[0],
        "--thresholds-json",
        args.seed_thresholds_json,
        "--report",
        str(error_report),
        "--review-queue",
        str(review_queue),
        "--privacy-safe-review",
    ]

    build_command = [
        args.python,
        "scripts/veilstream/build_distillation_corpus.py",
        "--output-dir",
        str(data_dir),
        "--org-boost",
        str(args.org_boost),
        "--person-boost",
        str(args.person_boost),
        "--location-boost",
        str(args.location_boost),
        "--positive-error-repeat",
        str(args.positive_error_repeat),
        "--hard-negative-repeat",
        str(args.hard_negative_repeat),
        "--negative-cap-ratio",
        str(args.negative_cap_ratio),
        "--error-queue",
        str(review_queue),
    ]
    append_arg(build_command, "--train-exact", args.train_exact)
    append_arg(build_command, "--train-compact", args.train_compact)
    append_arg(build_command, "--validation-exact", args.validation_exact)
    append_arg(build_command, "--validation-compact", args.validation_compact)
    append_arg(build_command, "--teacher-exact", args.teacher_exact)
    append_arg(build_command, "--error-gold-jsonl", args.train_exact)
    if args.accept_unreviewed_teacher:
        build_command.append("--accept-unreviewed-teacher")

    gate_command = [
        args.python,
        "scripts/veilstream/run_candidate_gate.py",
        "--train-jsonl",
        str(data_dir / "ner-train.distilled.jsonl"),
        "--validation-jsonl",
        str(data_dir / "ner-validation.distilled.jsonl"),
        "--calibration-jsonl",
        args.validation_exact[0] if args.validation_exact else str(data_dir / "ner-validation.distilled.jsonl"),
        "--external-eval-jsonl",
        args.external_eval_jsonl,
        "--output-root",
        str(model_dir),
        "--epochs",
        str(args.epochs),
        "--batch-size",
        str(args.batch_size),
        "--eval-batch-size",
        str(args.eval_batch_size),
        "--learning-rate",
        str(args.learning_rate),
        "--entity-weight-multiplier",
        str(args.entity_weight_multiplier),
        "--early-stopping-patience",
        str(args.early_stopping_patience),
        "--early-stopping-threshold",
        str(args.early_stopping_threshold),
    ]

    for command in [mine_command, build_command, gate_command]:
        run(command, dry_run=args.dry_run)

    manifest = {
        "kind": "veilstream-distillation-cycle-v1",
        "cycleName": args.cycle_name,
        "dataDir": str(data_dir),
        "modelDir": str(model_dir),
        "trainExact": args.train_exact,
        "trainCompact": args.train_compact,
        "validationExact": args.validation_exact,
        "validationCompact": args.validation_compact,
        "teacherExact": args.teacher_exact,
        "acceptUnreviewedTeacher": args.accept_unreviewed_teacher,
        "externalEvalJsonl": args.external_eval_jsonl,
        "seedModelOnnx": args.seed_model_onnx,
        "seedTokenizerDir": args.seed_tokenizer_dir,
        "seedThresholdsJson": args.seed_thresholds_json,
        "trainErrorReport": str(error_report),
        "trainReviewQueue": str(review_queue),
        "dryRun": args.dry_run,
    }
    if not args.dry_run:
        manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    else:
        print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()
