#!/usr/bin/env python3
"""Quantize an ONNX token-classification model to int8."""

from __future__ import annotations

import argparse
from pathlib import Path

import onnx
from onnxruntime.quantization import QuantType, quantize_dynamic


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--input", default="models/veilstream-browser/onnx/model.fp32.onnx")
    parser.add_argument("--output", default="models/veilstream-browser/onnx/model.int8.onnx")
    args = parser.parse_args()

    input_path = Path(args.input)
    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    quantize_dynamic(
        model_input=str(input_path),
        model_output=str(output_path),
        weight_type=QuantType.QInt8,
    )
    model = onnx.load(str(output_path))
    onnx.checker.check_model(model)
    print(f"Quantized model written to {output_path} ({output_path.stat().st_size} bytes)")


if __name__ == "__main__":
    main()
