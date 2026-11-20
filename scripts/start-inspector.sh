#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
cd "$root"
if [[ ! -x .venv/bin/python || ! -f models/deberta-injection/model.safetensors || ! -f models/llama-prompt-guard/model.safetensors ]]; then
  printf 'Inspector runtime or model files are missing. Check .venv and the models mount.\n' >&2
  exit 1
fi
export INSPECTOR_DISABLE_MMAP="${INSPECTOR_DISABLE_MMAP:-true}"
export OMP_NUM_THREADS="${OMP_NUM_THREADS:-1}"
export MKL_NUM_THREADS="${MKL_NUM_THREADS:-1}"
export TOKENIZERS_PARALLELISM="${TOKENIZERS_PARALLELISM:-false}"
exec .venv/bin/python src/inspector.py
