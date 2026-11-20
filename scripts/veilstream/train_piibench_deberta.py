#!/usr/bin/env python3
"""Train a DeBERTa token classifier for PIIBench.

This is the "quality first" path for chasing the public PIIBench DeBERTa
baseline, separate from the compact browser-local VeilStream model. It trains
directly on PIIBench-style token/BIO rows and can optionally export an fp32 ONNX
artifact for downstream benchmarking.
"""

from __future__ import annotations

import argparse
import inspect
import json
import math
from collections import Counter
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

import numpy as np
import torch
from datasets import Dataset, DatasetDict, load_dataset
from transformers import (
    AutoConfig,
    AutoModelForTokenClassification,
    AutoTokenizer,
    DataCollatorForTokenClassification,
    EarlyStoppingCallback,
    Trainer,
    TrainingArguments,
    set_seed,
)


LABEL_ALIASES = {
    "OUTSIDE": "O",
    "PER": "PERSON",
    "PERSON_NAME": "PERSON",
    "NAME": "PERSON",
    "LOC": "LOCATION",
    "GPE": "LOCATION",
    "ORGANIZATION": "ORG",
    "E_MAIL": "EMAIL",
    "EMAIL_ADDRESS": "EMAIL",
    "PHONE_NUMBER": "PHONE",
    "CREDIT_CARD_NUMBER": "CREDIT_CARD",
    "CARD": "CREDIT_CARD",
    "SSN": "TAX_ID",
    "SOCIAL_SECURITY_NUMBER": "TAX_ID",
    "GOV_ID": "GOVERNMENT_ID",
    "DRIVER_LICENSE": "DRIVERS_LICENSE",
    "PASSPORT_NUMBER": "PASSPORT",
    "IP": "IP_ADDRESS",
    "URI": "URL",
}

LABEL_SPACE_ALIASES = {
    "LOCATION": ["LOC", "CITY", "COUNTRY", "COUNTY"],
    "LOC": ["LOCATION"],
    "COMPANY": ["ORG", "COMPANY_NAME"],
    "COMPANY_NAME": ["ORG", "COMPANY"],
    "ORG": ["COMPANY", "COMPANY_NAME"],
    "PHONE": ["PHONE_NUMBER"],
    "PHONE_NUMBER": ["PHONE"],
    "CREDIT_CARD": ["CREDIT_CARD_NUMBER", "CREDIT_DEBIT_CARD"],
    "CREDIT_CARD_NUMBER": ["CREDIT_CARD", "CREDIT_DEBIT_CARD"],
    "DRIVERS_LICENSE": ["DRIVER_LICENSE_NUMBER"],
    "DRIVER_LICENSE_NUMBER": ["DRIVERS_LICENSE"],
    "TAX_ID": ["SSN", "NATIONAL_ID"],
    "GOVERNMENT_ID": ["NATIONAL_ID", "PASSPORT_NUMBER"],
}


def canonical_entity(raw: object) -> str:
    value = str(raw or "").strip().upper().replace("-", "_").replace(" ", "_")
    return LABEL_ALIASES.get(value, value)


def normalize_bio(
    raw: object,
    label_names: Optional[Sequence[str]] = None,
    label_normalization: str = "exact",
) -> str:
    if isinstance(raw, (int, np.integer)):
        if label_names is None:
            raise ValueError(f"Integer label {raw!r} requires Hugging Face label names")
        raw = label_names[int(raw)]

    value = str(raw or "").strip()
    if not value or value.upper() in {"O", "OUTSIDE"}:
        return "O"

    if "-" in value:
        prefix, entity = value.split("-", 1)
        prefix = prefix.upper()
        if prefix not in {"B", "I"}:
            prefix = "B"
    else:
        prefix = "B"
        entity = value

    if label_normalization == "canonical":
        entity = canonical_entity(entity)
    if not entity or entity == "O":
        return "O"
    return f"{prefix}-{entity}"


def label_names_for(dataset: Dataset) -> Optional[List[str]]:
    feature = dataset.features.get("labels") or dataset.features.get("ner_tags")
    if feature is None or not hasattr(feature, "feature"):
        return None
    names = getattr(feature.feature, "names", None)
    return list(names) if names else None


def read_jsonl(path: Path) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as handle:
        for line_no, line in enumerate(handle, 1):
            if not line.strip():
                continue
            row = json.loads(line)
            tokens = row.get("tokens")
            labels = row.get("labels") or row.get("ner_tags") or row.get("tags")
            if not isinstance(tokens, list) or not isinstance(labels, list):
                raise ValueError(f"{path}:{line_no} must contain tokens and labels arrays")
            if len(tokens) != len(labels):
                raise ValueError(f"{path}:{line_no} tokens/labels length mismatch")
            rows.append({"tokens": [str(token) for token in tokens], "labels": labels})
    return rows


def limit_rows(rows: List[Dict[str, Any]], limit: Optional[int]) -> List[Dict[str, Any]]:
    return rows[:limit] if limit and limit > 0 else rows


def local_dataset(paths: Sequence[str], limit: Optional[int]) -> Dataset:
    rows: List[Dict[str, Any]] = []
    for raw_path in paths:
        rows.extend(read_jsonl(Path(raw_path)))
    rows = limit_rows(rows, limit)
    if not rows:
        raise ValueError(f"No rows loaded from {paths}")
    return Dataset.from_list(rows)


def hf_split(dataset_name: str, split: str, limit: Optional[int]) -> Dataset:
    suffix = f"[:{limit}]" if limit and limit > 0 else ""
    return load_dataset(dataset_name, split=f"{split}{suffix}")


def normalize_dataset(dataset: Dataset, label_normalization: str) -> Dataset:
    label_names = label_names_for(dataset)

    def normalize_row(row: Dict[str, Any]) -> Dict[str, Any]:
        labels = row.get("labels") or row.get("ner_tags") or row.get("tags")
        if labels is None:
            raise ValueError("Row missing labels/ner_tags/tags")
        return {
            "tokens": [str(token) for token in row["tokens"]],
            "labels": [
                normalize_bio(label, label_names, label_normalization) for label in labels
            ],
        }

    return dataset.map(normalize_row, remove_columns=dataset.column_names)


def entity_order(datasets: Iterable[Dataset]) -> List[str]:
    seen: List[str] = []
    known = set()
    for dataset in datasets:
        for row in dataset:
            for label in row["labels"]:
                if label == "O" or "-" not in label:
                    continue
                entity = label.split("-", 1)[1]
                if entity not in known:
                    known.add(entity)
                    seen.append(entity)
    return seen


def build_label_space(datasets: Iterable[Dataset]) -> Tuple[List[str], Dict[str, int], Dict[int, str]]:
    labels = ["O"]
    for entity in entity_order(datasets):
        labels.extend([f"B-{entity}", f"I-{entity}"])
    label_to_id = {label: index for index, label in enumerate(labels)}
    id_to_label = {index: label for label, index in label_to_id.items()}
    return labels, label_to_id, id_to_label


def config_label_space(model_id: str) -> Optional[Tuple[List[str], Dict[str, int], Dict[int, str]]]:
    config = AutoConfig.from_pretrained(model_id)
    raw_id_to_label = getattr(config, "id2label", None) or {}
    if not raw_id_to_label:
        return None

    id_to_label = {int(index): str(label) for index, label in raw_id_to_label.items()}
    labels = [id_to_label[index] for index in sorted(id_to_label)]
    if not labels or all(label.startswith("LABEL_") for label in labels):
        return None
    if "O" not in labels or not any(label.startswith("B-") for label in labels):
        return None

    label_to_id = {label: index for index, label in id_to_label.items()}
    return labels, label_to_id, id_to_label


def label_id_for_space(label: str, label_to_id: Dict[str, int]) -> int:
    if label in label_to_id:
        return label_to_id[label]
    if label == "O" or "-" not in label:
        return label_to_id["O"]
    prefix, entity = label.split("-", 1)
    for alias in LABEL_SPACE_ALIASES.get(entity, []):
        candidate = f"{prefix}-{alias}"
        if candidate in label_to_id:
            return label_to_id[candidate]
    return label_to_id["O"]


def encode_labels(dataset: Dataset, label_to_id: Dict[str, int]) -> Dataset:
    def encode(row: Dict[str, Any]) -> Dict[str, Any]:
        return {"tokens": row["tokens"], "labels": [label_id_for_space(label, label_to_id) for label in row["labels"]]}

    return dataset.map(encode)


def tokenize_and_align(tokenizer: Any, id_to_label: Dict[int, str], label_to_id: Dict[str, int], max_length: int):
    def inner(batch: Dict[str, Any]) -> Dict[str, Any]:
        tokenized = tokenizer(
            batch["tokens"],
            is_split_into_words=True,
            truncation=True,
            max_length=max_length,
        )
        aligned: List[List[int]] = []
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
                    label = id_to_label[int(labels[word_id])]
                    if label.startswith("B-"):
                        label = "I-" + label[2:]
                    label_ids.append(label_to_id[label])
                previous_word_id = word_id
            aligned.append(label_ids)
        tokenized["labels"] = aligned
        return tokenized

    return inner


def aligned_label_counts(dataset: Dataset) -> Counter[int]:
    counts: Counter[int] = Counter()
    for row in dataset:
        counts.update(int(label) for label in row["labels"] if int(label) != -100)
    return counts


def class_weights(
    dataset: Dataset,
    num_labels: int,
    outside_id: int,
    max_weight: float,
    entity_multiplier: float,
) -> torch.Tensor:
    counts = aligned_label_counts(dataset)
    total = sum(counts.values())
    weights: List[float] = []
    for label_id in range(num_labels):
        count = max(counts.get(label_id, 0), 1)
        weight = math.sqrt(total / (num_labels * count))
        if label_id != outside_id:
            weight *= entity_multiplier
        weights.append(min(weight, max_weight))
    return torch.tensor(weights, dtype=torch.float32)


class WeightedTrainer(Trainer):
    def __init__(self, *args: Any, class_weight: Optional[torch.Tensor] = None, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.class_weight = class_weight

    def compute_loss(
        self,
        model: torch.nn.Module,
        inputs: Dict[str, Any],
        return_outputs: bool = False,
        **kwargs: Any,
    ) -> Any:
        labels = inputs["labels"]
        outputs = model(**inputs)
        logits = outputs.logits
        weight = self.class_weight.to(logits.device) if self.class_weight is not None else None
        loss_fct = torch.nn.CrossEntropyLoss(weight=weight, ignore_index=-100)
        loss = loss_fct(logits.view(-1, model.config.num_labels), labels.view(-1))
        return (loss, outputs) if return_outputs else loss


def compute_metrics_factory(id_to_label: Dict[int, str]):
    def bio_entities(labels: Sequence[str]) -> set[Tuple[str, int, int]]:
        entities: set[Tuple[str, int, int]] = set()
        active_label: Optional[str] = None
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

    def compute_metrics(eval_pred: Any) -> Dict[str, float]:
        logits, labels = eval_pred
        predictions = np.argmax(logits, axis=-1)
        token_correct = 0
        token_total = 0
        true_positive = 0
        predicted_positive = 0
        actual_positive = 0

        for pred_row, label_row in zip(predictions, labels):
            seq_labels: List[str] = []
            seq_predictions: List[str] = []
            for pred, label in zip(pred_row, label_row):
                if int(label) == -100:
                    continue
                pred_label = id_to_label[int(pred)]
                true_label = id_to_label[int(label)]
                seq_predictions.append(pred_label)
                seq_labels.append(true_label)
                token_total += 1
                if pred_label == true_label:
                    token_correct += 1

            predicted_entities = bio_entities(seq_predictions)
            actual_entities = bio_entities(seq_labels)
            true_positive += len(predicted_entities & actual_entities)
            predicted_positive += len(predicted_entities)
            actual_positive += len(actual_entities)

        precision = true_positive / predicted_positive if predicted_positive else 0.0
        recall = true_positive / actual_positive if actual_positive else 0.0
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0

        return {
            "precision": precision,
            "recall": recall,
            "f1": f1,
            "token_accuracy": token_correct / token_total if token_total else 0.0,
        }

    return compute_metrics


class TokenClassificationWrapper(torch.nn.Module):
    def __init__(self, model: torch.nn.Module, include_token_type_ids: bool) -> None:
        super().__init__()
        self.model = model
        self.include_token_type_ids = include_token_type_ids

    def forward(
        self,
        input_ids: torch.Tensor,
        attention_mask: torch.Tensor,
        token_type_ids: Optional[torch.Tensor] = None,
    ) -> torch.Tensor:
        kwargs: Dict[str, torch.Tensor] = {"input_ids": input_ids, "attention_mask": attention_mask}
        if self.include_token_type_ids and token_type_ids is not None:
            kwargs["token_type_ids"] = token_type_ids
        return self.model(**kwargs).logits


def export_onnx(model_dir: Path, output_dir: Path, max_length: int, opset: int) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)
    tokenizer = AutoTokenizer.from_pretrained(model_dir, use_fast=True)
    model = AutoModelForTokenClassification.from_pretrained(model_dir)
    model.eval()

    encoded = tokenizer(
        "Patient Nina Patel visited Montreal.",
        return_tensors="pt",
        truncation=True,
        max_length=max_length,
    )
    input_names = ["input_ids", "attention_mask"]
    inputs: List[torch.Tensor] = [encoded["input_ids"], encoded["attention_mask"]]
    include_token_type_ids = "token_type_ids" in encoded
    if include_token_type_ids:
        input_names.append("token_type_ids")
        inputs.append(encoded["token_type_ids"])

    dynamic_axes = {name: {0: "batch", 1: "sequence"} for name in input_names}
    dynamic_axes["logits"] = {0: "batch", 1: "sequence"}

    torch.onnx.export(
        TokenClassificationWrapper(model, include_token_type_ids),
        tuple(inputs),
        output_dir / "model.fp32.onnx",
        input_names=input_names,
        output_names=["logits"],
        dynamic_axes=dynamic_axes,
        opset_version=opset,
        do_constant_folding=True,
    )
    tokenizer.save_pretrained(output_dir)
    with (output_dir / "labels.json").open("w", encoding="utf-8") as handle:
        json.dump({"id2label": model.config.id2label, "label2id": model.config.label2id}, handle, indent=2)


def load_splits(args: argparse.Namespace) -> Tuple[Dataset, Dataset, Optional[Dataset]]:
    if args.train_jsonl:
        train = local_dataset(args.train_jsonl, args.train_limit)
        eval_dataset = local_dataset(args.eval_jsonl, args.eval_limit)
        test = local_dataset(args.test_jsonl, args.test_limit) if args.test_jsonl else None
    else:
        train = hf_split(args.dataset_name, args.train_split, args.train_limit)
        eval_dataset = hf_split(args.dataset_name, args.eval_split, args.eval_limit)
        test = hf_split(args.dataset_name, args.test_split, args.test_limit) if args.test_split else None

    train = normalize_dataset(train, args.label_normalization)
    eval_dataset = normalize_dataset(eval_dataset, args.label_normalization)
    test = normalize_dataset(test, args.label_normalization) if test is not None else None
    return train, eval_dataset, test


def bool_if_cuda() -> bool:
    return torch.cuda.is_available()


def training_arguments(**kwargs: Any) -> TrainingArguments:
    parameters = inspect.signature(TrainingArguments.__init__).parameters
    if "evaluation_strategy" not in parameters and "eval_strategy" in parameters:
        kwargs["eval_strategy"] = kwargs.pop("evaluation_strategy")
    device = kwargs.pop("device", "auto")
    if device == "cpu":
        if "use_cpu" in parameters:
            kwargs["use_cpu"] = True
        elif "no_cuda" in parameters:
            kwargs["no_cuda"] = True
    elif device == "mps" and "use_mps_device" in parameters:
        kwargs["use_mps_device"] = True
    return TrainingArguments(**kwargs)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--dataset-name", default="Pritesh-2711/pii-bench")
    parser.add_argument("--model-id", default="microsoft/deberta-v3-base")
    parser.add_argument("--train-split", default="train")
    parser.add_argument("--eval-split", default="validation")
    parser.add_argument("--test-split", default="test")
    parser.add_argument("--no-test", action="store_true")
    parser.add_argument("--train-jsonl", nargs="*")
    parser.add_argument("--eval-jsonl", nargs="*")
    parser.add_argument("--test-jsonl", nargs="*")
    parser.add_argument("--train-limit", type=int)
    parser.add_argument("--eval-limit", type=int)
    parser.add_argument("--test-limit", type=int)
    parser.add_argument("--output-dir", default="models/veilstream-piibench/deberta-v3-base")
    parser.add_argument("--onnx-output-dir")
    parser.add_argument("--export-onnx", action="store_true")
    parser.add_argument("--eval-only", action="store_true")
    parser.add_argument("--save-model", action="store_true")
    parser.add_argument(
        "--label-normalization",
        choices=["exact", "canonical"],
        default="exact",
        help="Use exact PIIBench labels, or collapse aliases for non-PIIBench experiments.",
    )
    parser.add_argument(
        "--label-space",
        choices=["auto", "data", "model"],
        default="auto",
        help="Use dataset-derived labels or a checkpoint's config labels. Auto uses model labels in eval-only mode when available.",
    )
    parser.add_argument("--max-length", type=int, default=256)
    parser.add_argument("--learning-rate", type=float, default=2e-5)
    parser.add_argument("--weight-decay", type=float, default=0.01)
    parser.add_argument("--epochs", type=float, default=3.0)
    parser.add_argument("--batch-size", type=int, default=8)
    parser.add_argument("--eval-batch-size", type=int, default=16)
    parser.add_argument("--gradient-accumulation-steps", type=int, default=2)
    parser.add_argument("--warmup-ratio", type=float, default=0.1)
    parser.add_argument("--max-weight", type=float, default=12.0)
    parser.add_argument("--entity-multiplier", type=float, default=1.5)
    parser.add_argument("--no-class-weights", action="store_true")
    parser.add_argument("--gradient-checkpointing", action="store_true")
    parser.add_argument("--resume-from-checkpoint")
    parser.add_argument("--eval-strategy", choices=["no", "epoch", "steps"], default="epoch")
    parser.add_argument("--eval-steps", type=int)
    parser.add_argument("--save-strategy", choices=["no", "epoch", "steps"], default="epoch")
    parser.add_argument("--save-steps", type=int)
    parser.add_argument("--save-total-limit", type=int, default=1)
    parser.add_argument("--device", choices=["auto", "cpu", "cuda", "mps"], default="auto")
    parser.add_argument("--seed", type=int, default=17)
    parser.add_argument("--early-stopping-patience", type=int, default=2)
    parser.add_argument("--opset", type=int, default=17)
    args = parser.parse_args()

    if args.train_jsonl and not args.eval_jsonl:
        raise SystemExit("--eval-jsonl is required when --train-jsonl is used")

    set_seed(args.seed)
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    if args.no_test:
        args.test_split = ""
        args.test_jsonl = None

    train_raw, eval_raw, test_raw = load_splits(args)
    label_source = [train_raw, eval_raw] + ([test_raw] if test_raw is not None else [])
    if args.eval_only:
        config = AutoConfig.from_pretrained(args.model_id)
        id_to_label = {
            int(index): str(label)
            for index, label in getattr(config, "id2label", {}).items()
        }
        labels = [
            id_to_label[index]
            for index in range(len(id_to_label))
        ]
        label_to_id = {label: index for index, label in id_to_label.items()}
    else:
        labels, label_to_id, id_to_label = build_label_space(label_source)

    train = encode_labels(train_raw, label_to_id)
    eval_dataset = encode_labels(eval_raw, label_to_id)
    test = encode_labels(test_raw, label_to_id) if test_raw is not None else None

    tokenizer = AutoTokenizer.from_pretrained(args.model_id, use_fast=True)
    tokenized = DatasetDict({
        "train": train,
        "validation": eval_dataset,
        **({"test": test} if test is not None else {}),
    }).map(
        tokenize_and_align(tokenizer, id_to_label, label_to_id, args.max_length),
        batched=True,
        remove_columns=["tokens"],
    )

    model_kwargs = {
        "num_labels": len(labels),
        "id2label": {index: label for index, label in id_to_label.items()},
        "label2id": label_to_id,
    }
    if args.eval_only:
        model_kwargs["ignore_mismatched_sizes"] = True
    model = AutoModelForTokenClassification.from_pretrained(args.model_id, **model_kwargs)
    if args.gradient_checkpointing and hasattr(model, "gradient_checkpointing_enable"):
        model.gradient_checkpointing_enable()

    weights = None
    if not args.no_class_weights:
        weights = class_weights(
            tokenized["train"],
            num_labels=len(labels),
            outside_id=label_to_id["O"],
            max_weight=args.max_weight,
            entity_multiplier=args.entity_multiplier,
        )

    load_best_model_at_end = args.save_strategy != "no" and args.save_strategy == args.eval_strategy
    training_args = training_arguments(
        output_dir=str(output_dir),
        learning_rate=args.learning_rate,
        per_device_train_batch_size=args.batch_size,
        per_device_eval_batch_size=args.eval_batch_size,
        gradient_accumulation_steps=args.gradient_accumulation_steps,
        num_train_epochs=args.epochs,
        weight_decay=args.weight_decay,
        warmup_ratio=args.warmup_ratio,
        evaluation_strategy=args.eval_strategy,
        eval_steps=args.eval_steps,
        save_strategy=args.save_strategy,
        save_steps=args.save_steps,
        load_best_model_at_end=load_best_model_at_end,
        metric_for_best_model="f1",
        greater_is_better=True,
        fp16=bool_if_cuda(),
        logging_steps=100,
        report_to=[],
        save_total_limit=args.save_total_limit,
        dataloader_pin_memory=False,
        device=args.device,
    )

    trainer = WeightedTrainer(
        model=model,
        args=training_args,
        train_dataset=tokenized["train"],
        eval_dataset=tokenized["validation"],
        data_collator=DataCollatorForTokenClassification(tokenizer),
        tokenizer=tokenizer,
        compute_metrics=compute_metrics_factory(id_to_label),
        class_weight=weights,
        callbacks=(
            [EarlyStoppingCallback(early_stopping_patience=args.early_stopping_patience)]
            if load_best_model_at_end and args.early_stopping_patience > 0
            else []
        ),
    )
    train_metrics = None
    if not args.eval_only:
        train_metrics = trainer.train(resume_from_checkpoint=args.resume_from_checkpoint).metrics
    eval_metrics = trainer.evaluate(tokenized["validation"])
    trainer.remove_callback(EarlyStoppingCallback)
    test_metrics = trainer.evaluate(tokenized["test"], metric_key_prefix="test") if test is not None else None

    if not args.eval_only or args.save_model:
        trainer.save_model(output_dir)
        tokenizer.save_pretrained(output_dir)
    with (output_dir / "labels.json").open("w", encoding="utf-8") as handle:
        json.dump({"labels": labels, "label2id": label_to_id, "id2label": id_to_label}, handle, indent=2)

    report = {
        "dataset": args.dataset_name if not args.train_jsonl else "local-jsonl",
        "baseModel": args.model_id,
        "rows": {
            "train": len(train_raw),
            "validation": len(eval_raw),
            "test": len(test_raw) if test_raw is not None else 0,
        },
        "labels": labels,
        "train": train_metrics,
        "eval": eval_metrics,
        "test": test_metrics,
        "targetReference": {
            "model": "Pritesh-2711/piibench-deberta-base",
            "testF1": 0.6455,
            "testPrecision": 0.6277,
            "testRecall": 0.6645,
        },
    }
    with (output_dir / "training-report.json").open("w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2)
    print(json.dumps(report, indent=2))

    if args.export_onnx:
        onnx_dir = Path(args.onnx_output_dir or str(output_dir / "onnx"))
        export_onnx(output_dir, onnx_dir, max_length=args.max_length, opset=args.opset)
        print(f"ONNX exported to {onnx_dir / 'model.fp32.onnx'}")


if __name__ == "__main__":
    main()
