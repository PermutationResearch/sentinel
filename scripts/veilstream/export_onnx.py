#!/usr/bin/env python3
"""Export a VeilStream token-classification model to ONNX."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Optional

import torch
from transformers import AutoModelForTokenClassification, AutoTokenizer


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
        kwargs = {"input_ids": input_ids, "attention_mask": attention_mask}
        if self.include_token_type_ids and token_type_ids is not None:
            kwargs["token_type_ids"] = token_type_ids
        return self.model(**kwargs).logits


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--model-dir", default="models/veilstream-browser/ner-finetuned")
    parser.add_argument("--output-dir", default="models/veilstream-browser/onnx")
    parser.add_argument("--opset", type=int, default=17)
    parser.add_argument("--max-length", type=int, default=160)
    args = parser.parse_args()

    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    tokenizer = AutoTokenizer.from_pretrained(args.model_dir, use_fast=True)
    model = AutoModelForTokenClassification.from_pretrained(args.model_dir)
    model.eval()

    encoded = tokenizer(
        "Patient Nina Patel visited Montreal.",
        return_tensors="pt",
        truncation=True,
        max_length=args.max_length,
    )
    include_token_type_ids = "token_type_ids" in encoded
    input_names = ["input_ids", "attention_mask"]
    inputs = [encoded["input_ids"], encoded["attention_mask"]]
    if include_token_type_ids:
        input_names.append("token_type_ids")
        inputs.append(encoded["token_type_ids"])

    dynamic_axes = {
        name: {0: "batch", 1: "sequence"}
        for name in input_names
    }
    dynamic_axes["logits"] = {0: "batch", 1: "sequence"}

    wrapper = TokenClassificationWrapper(model, include_token_type_ids)
    torch.onnx.export(
        wrapper,
        tuple(inputs),
        output_dir / "model.fp32.onnx",
        input_names=input_names,
        output_names=["logits"],
        dynamic_axes=dynamic_axes,
        opset_version=args.opset,
        do_constant_folding=True,
    )

    tokenizer.save_pretrained(output_dir)
    labels = {
        "id2label": model.config.id2label,
        "label2id": model.config.label2id,
    }
    with (output_dir / "labels.json").open("w", encoding="utf-8") as handle:
        json.dump(labels, handle, indent=2)

    print(f"ONNX exported to {output_dir / 'model.fp32.onnx'}")


if __name__ == "__main__":
    main()
