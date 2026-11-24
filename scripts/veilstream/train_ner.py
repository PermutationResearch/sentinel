#!/usr/bin/env python3
"""Fine-tune a compact token-classification model for VeilStream NER.

Input JSONL rows:
  {"tokens": ["Patient", "Nina", "Patel"], "labels": ["O", "B-PER", "I-PER"]}

The default base model is intentionally small enough to quantize into the
browser-local 14 MB-ish target. Production claims require broader external
training data, class balancing, threshold calibration, and held-out exact-span
evaluation.
"""

from __future__ import annotations

import argparse
import inspect
import json
from collections import Counter
from pathlib import Path
from typing import Any, Dict, Iterable, List, Sequence

import numpy as np
import torch
from datasets import Dataset
from transformers import (
    AutoModelForTokenClassification,
    AutoTokenizer,
    DataCollatorForTokenClassification,
    EarlyStoppingCallback,
    Trainer,
    TrainingArguments,
)

from pii_labels import DEFAULT_LABEL_PROFILE, label_space, to_model_bio_label


LABEL_PROFILE = DEFAULT_LABEL_PROFILE
LABELS = label_space(LABEL_PROFILE)
LABEL_TO_ID = {label: idx for idx, label in enumerate(LABELS)}
ID_TO_LABEL = {idx: label for label, idx in LABEL_TO_ID.items()}
EntitySpan = tuple[str, int, int]


def configure_label_profile(profile: str) -> None:
    global LABEL_PROFILE, LABELS, LABEL_TO_ID, ID_TO_LABEL
    LABEL_PROFILE = profile
    LABELS = label_space(profile)
    LABEL_TO_ID = {label: idx for idx, label in enumerate(LABELS)}
    ID_TO_LABEL = {idx: label for label, idx in LABEL_TO_ID.items()}


def load_jsonl(path: Path) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as handle:
        for line_no, line in enumerate(handle, 1):
            if not line.strip():
                continue
            row = json.loads(line)
            tokens = row.get("tokens")
            labels = row.get("labels")
            if not isinstance(tokens, list) or not isinstance(labels, list):
                raise ValueError(f"{path}:{line_no} must contain tokens and labels arrays")
            if len(tokens) != len(labels):
                raise ValueError(f"{path}:{line_no} tokens/labels length mismatch")
            normalized_labels = [
                to_model_bio_label(label, profile=LABEL_PROFILE)
                for label in labels
            ]
            unknown = [label for label in normalized_labels if label not in LABEL_TO_ID]
            if unknown:
                raise ValueError(
                    f"{path}:{line_no} has labels outside compact NER set: {unknown}",
                )
            rows.append({
                "tokens": [str(token) for token in tokens],
                "labels": [LABEL_TO_ID[label] for label in normalized_labels],
            })
    return rows


def load_dataset(paths: Sequence[str]) -> Dataset:
    rows: List[Dict[str, Any]] = []
    for raw_path in paths:
        rows.extend(load_jsonl(Path(raw_path)))
    if not rows:
        raise ValueError(f"No training rows found in {paths}")
    return Dataset.from_list(rows)


def tokenize_and_align_labels(tokenizer: Any, max_length: int):
    def inner(batch: Dict[str, Any]) -> Dict[str, Any]:
        tokenized = tokenizer(
            batch["tokens"],
            is_split_into_words=True,
            truncation=True,
            max_length=max_length,
        )
        aligned_labels: List[List[int]] = []
        for batch_index, labels in enumerate(batch["labels"]):
            word_ids = tokenized.word_ids(batch_index=batch_index)
            previous_word_id = None
            label_ids: List[int] = []
            for word_id in word_ids:
                if word_id is None:
                    label_ids.append(-100)
                elif word_id != previous_word_id:
                    label_ids.append(labels[word_id])
                else:
                    label = ID_TO_LABEL[labels[word_id]]
                    if label.startswith("B-"):
                        label = "I-" + label[2:]
                    label_ids.append(LABEL_TO_ID[label])
                previous_word_id = word_id
            aligned_labels.append(label_ids)
        tokenized["labels"] = aligned_labels
        return tokenized

    return inner


def iter_aligned_labels(dataset: Dataset) -> Iterable[int]:
    for row in dataset:
        for label in row["labels"]:
            if int(label) != -100:
                yield int(label)


def class_weights(
    dataset: Dataset,
    mode: str,
    max_weight: float,
    entity_multiplier: float,
) -> torch.Tensor | None:
    if mode == "none":
        return None
    counts = Counter(iter_aligned_labels(dataset))
    total = sum(counts.values())
    weights: List[float] = []
    for label_id in range(len(LABELS)):
        count = counts.get(label_id, 0)
        weight = total / (len(LABELS) * max(count, 1))
        if label_id != LABEL_TO_ID["O"]:
            weight *= entity_multiplier
        weights.append(min(weight, max_weight))
    return torch.tensor(weights, dtype=torch.float32)


class WeightedTokenClassificationTrainer(Trainer):
    def __init__(self, *args: Any, class_weight: torch.Tensor | None = None, **kwargs: Any):
        super().__init__(*args, **kwargs)
        self.class_weight = class_weight

    def compute_loss(
        self,
        model: torch.nn.Module,
        inputs: Dict[str, Any],
        return_outputs: bool = False,
        **kwargs: Any,
    ) -> Any:
        labels = inputs.get("labels")
        outputs = model(**inputs)
        logits = outputs.get("logits")
        weight = self.class_weight.to(logits.device) if self.class_weight is not None else None
        loss_fct = torch.nn.CrossEntropyLoss(weight=weight, ignore_index=-100)
        loss = loss_fct(logits.view(-1, self.model.config.num_labels), labels.view(-1))
        return (loss, outputs) if return_outputs else loss


def bio_entities(labels: Sequence[str]) -> set[EntitySpan]:
    entities: set[EntitySpan] = set()
    active_label: str | None = None
    active_start = 0

    for index, label in enumerate([*labels, "O"]):
        if label == "O" or "-" not in label:
            if active_label is not None:
                entities.add((active_label, active_start, index))
                active_label = None
            continue

        prefix, entity = label.split("-", 1)
        if prefix == "B" or active_label != entity:
            if active_label is not None:
                entities.add((active_label, active_start, index))
            active_label = entity
            active_start = index

    return entities


def compute_token_metrics(eval_pred: Any) -> Dict[str, float]:
    logits, labels = eval_pred
    predictions = np.argmax(logits, axis=-1)
    true_positive = 0
    predicted_positive = 0
    actual_positive = 0
    entity_true_positive = 0
    entity_predicted = 0
    entity_actual = 0
    by_label: Dict[str, Counter[str]] = {
        label: Counter()
        for label in LABELS
        if label != "O" and label.startswith("B-")
    }
    entity_by_label: Dict[str, Counter[str]] = {
        label[2:]: Counter()
        for label in LABELS
        if label != "O" and label.startswith("B-")
    }

    for pred_row, label_row in zip(predictions, labels):
        pred_sequence: List[str] = []
        true_sequence: List[str] = []
        for pred, label in zip(pred_row, label_row):
            if label == -100:
                continue
            pred_label = ID_TO_LABEL[int(pred)]
            true_label = ID_TO_LABEL[int(label)]
            pred_sequence.append(pred_label)
            true_sequence.append(true_label)
            pred_is_entity = pred_label != "O"
            label_is_entity = true_label != "O"
            if pred_is_entity:
                predicted_positive += 1
            if label_is_entity:
                actual_positive += 1
            if pred_is_entity and label_is_entity and int(pred) == int(label):
                true_positive += 1

            if true_label.startswith("B-"):
                by_label[true_label]["actual"] += 1
            if pred_label.startswith("B-"):
                by_label[pred_label]["predicted"] += 1
            if true_label.startswith("B-") and pred_label == true_label:
                by_label[true_label]["matched"] += 1

        pred_entities = bio_entities(pred_sequence)
        true_entities = bio_entities(true_sequence)
        matched_entities = pred_entities & true_entities
        entity_true_positive += len(matched_entities)
        entity_predicted += len(pred_entities)
        entity_actual += len(true_entities)

        for label in entity_by_label:
            label_predicted = {entity for entity in pred_entities if entity[0] == label}
            label_actual = {entity for entity in true_entities if entity[0] == label}
            counts = entity_by_label[label]
            counts["predicted"] += len(label_predicted)
            counts["actual"] += len(label_actual)
            counts["matched"] += len(label_predicted & label_actual)

    precision = true_positive / predicted_positive if predicted_positive else 0.0
    recall = true_positive / actual_positive if actual_positive else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    entity_precision = entity_true_positive / entity_predicted if entity_predicted else 0.0
    entity_recall = entity_true_positive / entity_actual if entity_actual else 0.0
    entity_f1 = (
        2 * entity_precision * entity_recall / (entity_precision + entity_recall)
        if entity_precision + entity_recall
        else 0.0
    )
    metrics = {
        "token_precision": precision,
        "token_recall": recall,
        "token_f1": f1,
        "entity_precision": entity_precision,
        "entity_recall": entity_recall,
        "entity_f1": entity_f1,
    }
    for label, counts in by_label.items():
        actual = counts["actual"]
        predicted = counts["predicted"]
        matched = counts["matched"]
        label_precision = matched / predicted if predicted else 0.0
        label_recall = matched / actual if actual else 0.0
        label_f1 = (
            2 * label_precision * label_recall / (label_precision + label_recall)
            if label_precision + label_recall
            else 0.0
        )
        metrics[f"{label.lower()}_token_f1"] = label_f1
    for label, counts in entity_by_label.items():
        actual = counts["actual"]
        predicted = counts["predicted"]
        matched = counts["matched"]
        label_precision = matched / predicted if predicted else 0.0
        label_recall = matched / actual if actual else 0.0
        label_f1 = (
            2 * label_precision * label_recall / (label_precision + label_recall)
            if label_precision + label_recall
            else 0.0
        )
        metrics[f"{label.lower()}_entity_precision"] = label_precision
        metrics[f"{label.lower()}_entity_recall"] = label_recall
        metrics[f"{label.lower()}_entity_f1"] = label_f1
    return metrics


def training_args_kwargs(args: argparse.Namespace) -> Dict[str, Any]:
    kwargs: Dict[str, Any] = {
        "output_dir": args.output_dir,
        "learning_rate": args.learning_rate,
        "per_device_train_batch_size": args.batch_size,
        "per_device_eval_batch_size": args.eval_batch_size or args.batch_size,
        "num_train_epochs": args.epochs,
        "save_strategy": "epoch",
        "load_best_model_at_end": True,
        "metric_for_best_model": args.best_model_metric,
        "greater_is_better": True,
        "report_to": [],
        "seed": args.seed,
        "save_total_limit": args.save_total_limit,
        "weight_decay": args.weight_decay,
    }
    signature = inspect.signature(TrainingArguments.__init__)
    if "eval_strategy" in signature.parameters:
        kwargs["eval_strategy"] = "epoch"
    else:
        kwargs["evaluation_strategy"] = "epoch"
    return kwargs


def trainer_tokenizer_kwargs(tokenizer: Any) -> Dict[str, Any]:
    """transformers 5 renamed Trainer's `tokenizer` argument to `processing_class`."""
    if "processing_class" in inspect.signature(Trainer.__init__).parameters:
        return {"processing_class": tokenizer}
    return {"tokenizer": tokenizer}


def write_training_report(path: Path, payload: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--model-id", default="prajjwal1/bert-mini")
    parser.add_argument(
        "--label-profile",
        choices=["legacy_semantic", "rampart_like"],
        default=DEFAULT_LABEL_PROFILE,
        help="BIO label profile. rampart_like trains a 17-entity private-term model.",
    )
    parser.add_argument("--train-jsonl", action="append", default=[])
    parser.add_argument("--extra-train-jsonl", action="append", default=[])
    parser.add_argument("--eval-jsonl", default="data/veilstream/ner-train-seed.jsonl")
    parser.add_argument("--output-dir", default="models/veilstream-browser/ner-finetuned")
    parser.add_argument("--epochs", type=float, default=8)
    parser.add_argument("--batch-size", type=int, default=8)
    parser.add_argument("--eval-batch-size", type=int, default=0)
    parser.add_argument("--learning-rate", type=float, default=5e-5)
    parser.add_argument("--weight-decay", type=float, default=0.0)
    parser.add_argument("--max-length", type=int, default=160)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--save-total-limit", type=int, default=2)
    parser.add_argument("--class-weighting", choices=["none", "balanced"], default="none")
    parser.add_argument("--max-class-weight", type=float, default=12.0)
    parser.add_argument("--entity-weight-multiplier", type=float, default=1.0)
    parser.add_argument("--best-model-metric", default="entity_f1")
    parser.add_argument("--early-stopping-patience", type=int, default=0)
    parser.add_argument("--early-stopping-threshold", type=float, default=0.0)
    parser.add_argument("--report", default="")
    args = parser.parse_args()
    configure_label_profile(args.label_profile)

    train_paths = args.train_jsonl or ["data/veilstream/ner-train-seed.jsonl"]
    train_paths = [*train_paths, *args.extra_train_jsonl]

    tokenizer = AutoTokenizer.from_pretrained(args.model_id, use_fast=True)
    model = AutoModelForTokenClassification.from_pretrained(
        args.model_id,
        num_labels=len(LABELS),
        id2label=ID_TO_LABEL,
        label2id=LABEL_TO_ID,
    )

    train_ds = load_dataset(train_paths)
    eval_ds = load_dataset([args.eval_jsonl])
    align = tokenize_and_align_labels(tokenizer, args.max_length)
    train_ds = train_ds.map(align, batched=True)
    eval_ds = eval_ds.map(align, batched=True)

    weights = class_weights(
        train_ds,
        mode=args.class_weighting,
        max_weight=args.max_class_weight,
        entity_multiplier=args.entity_weight_multiplier,
    )

    training_args = TrainingArguments(**training_args_kwargs(args))

    callbacks = []
    if args.early_stopping_patience > 0:
        callbacks.append(
            EarlyStoppingCallback(
                early_stopping_patience=args.early_stopping_patience,
                early_stopping_threshold=args.early_stopping_threshold,
            ),
        )

    trainer = WeightedTokenClassificationTrainer(
        model=model,
        args=training_args,
        train_dataset=train_ds,
        eval_dataset=eval_ds,
        **trainer_tokenizer_kwargs(tokenizer),
        data_collator=DataCollatorForTokenClassification(tokenizer),
        compute_metrics=compute_token_metrics,
        class_weight=weights,
        callbacks=callbacks,
    )
    trainer.train()
    metrics = trainer.evaluate()
    trainer.save_model(args.output_dir)
    tokenizer.save_pretrained(args.output_dir)

    labels_payload = {
        "labelProfile": args.label_profile,
        "labels": LABELS,
        "id2label": ID_TO_LABEL,
        "label2id": LABEL_TO_ID,
    }
    with Path(args.output_dir, "labels.json").open("w", encoding="utf-8") as handle:
        json.dump(labels_payload, handle, indent=2)

    report = {
        "modelId": args.model_id,
        "labelProfile": args.label_profile,
        "trainJsonl": train_paths,
        "evalJsonl": args.eval_jsonl,
        "outputDir": args.output_dir,
        "epochs": args.epochs,
        "batchSize": args.batch_size,
        "learningRate": args.learning_rate,
        "weightDecay": args.weight_decay,
        "maxLength": args.max_length,
        "classWeighting": args.class_weighting,
        "classWeights": weights.tolist() if weights is not None else None,
        "bestModelMetric": args.best_model_metric,
        "earlyStoppingPatience": args.early_stopping_patience,
        "earlyStoppingThreshold": args.early_stopping_threshold,
        "metrics": metrics,
    }
    report_path = Path(args.report or Path(args.output_dir, "training-report.json"))
    write_training_report(report_path, report)


if __name__ == "__main__":
    main()
