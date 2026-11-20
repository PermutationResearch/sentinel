#!/usr/bin/env bash
set -u

cd /Users/cno/reputation-api || exit 1

OUTPUT_DIR="models/veilstream-piibench/reference-full-test-cpu"
LOG_FILE="$OUTPUT_DIR/run.log"

mkdir -p "$OUTPUT_DIR"
{
  echo "START $(date)"
  echo "PWD $(pwd)"
  echo "COMMAND npm run veilstream:piibench:reference-eval -- --train-limit 1 --eval-limit 1 --eval-batch-size 8 --output-dir $OUTPUT_DIR --device cpu"
} > "$LOG_FILE"

export PYTHONUNBUFFERED=1

npm run veilstream:piibench:reference-eval -- \
  --train-limit 1 \
  --eval-limit 1 \
  --eval-batch-size 8 \
  --output-dir "$OUTPUT_DIR" \
  --device cpu >> "$LOG_FILE" 2>&1

code=$?
echo "EXIT_CODE:$code END $(date)" >> "$LOG_FILE"
exit "$code"
