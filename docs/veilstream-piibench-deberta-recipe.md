# VeilStream PIIBench DeBERTa Recipe

This is the quality-first model path for getting near the current public
PIIBench DeBERTa result. It is separate from `veilstream-ner-int8`, which is a
small browser-local artifact and should not be expected to match a full
DeBERTa-v3-base leaderboard model.

Important: PIIBench leaderboard comparability depends on the exact 82-entity
taxonomy used by the dataset and public checkpoint. The trainer defaults to
`--label-normalization exact` for that reason. Only use
`--label-normalization canonical` for non-leaderboard experiments where alias
collapse is intentional.

## Target

The public reference is `Pritesh-2711/piibench-deberta-base`, a
`microsoft/deberta-v3-base` token classifier trained directly on PIIBench. Its
model card reports:

| Split | Precision | Recall | F1 |
|---|---:|---:|---:|
| Test, 100,002 records | 0.6277 | 0.6645 | 0.6455 |

Use that as the near-top-rank target, not the earlier compact ONNX browser
baseline.

## Train

Install the optional model-build dependencies in a training environment:

```bash
python3 -m pip install -r requirements-veilstream-model.txt
```

Then train the full DeBERTa recipe. This is the smaller smoke-to-real recipe
for this repo:

```bash
npm run veilstream:piibench:deberta -- \
  --dataset-name Pritesh-2711/pii-bench \
  --model-id microsoft/deberta-v3-base \
  --output-dir models/veilstream-piibench/deberta-v3-base \
  --max-length 256 \
  --learning-rate 2e-5 \
  --epochs 3 \
  --batch-size 8 \
  --eval-batch-size 16 \
  --gradient-accumulation-steps 2
```

To be genuinely competitive with the public reference, use a CUDA GPU and the
heavier public-project style settings: effective batch near 64, warmup `0.06`,
weight decay `0.01`, up to 10 epochs, and early stopping. This is the run to
start with on a 24 GB GPU, reducing per-device batch size and increasing
gradient accumulation if VRAM is tight:

```bash
npm run veilstream:piibench:deberta -- \
  --dataset-name Pritesh-2711/pii-bench \
  --model-id microsoft/deberta-v3-base \
  --output-dir models/veilstream-piibench/deberta-v3-base-full \
  --max-length 256 \
  --learning-rate 2e-5 \
  --epochs 10 \
  --batch-size 16 \
  --eval-batch-size 32 \
  --gradient-accumulation-steps 4 \
  --warmup-ratio 0.06 \
  --weight-decay 0.01 \
  --eval-strategy steps \
  --eval-steps 2000 \
  --save-strategy steps \
  --save-steps 2000 \
  --save-total-limit 1 \
  --no-test
```

Evaluate the test split after the checkpoint/final model exists:

```bash
npm run veilstream:piibench:deberta -- \
  --model-id models/veilstream-piibench/deberta-v3-base-full \
  --eval-only \
  --train-limit 1 \
  --output-dir models/veilstream-piibench/deberta-v3-base-full-test-eval \
  --save-strategy no
```

For a quick smoke run:

```bash
npm run veilstream:piibench:deberta -- \
  --train-limit 256 \
  --eval-limit 128 \
  --test-limit 128 \
  --epochs 1 \
  --output-dir /private/tmp/veilstream-piibench-smoke
```

## Reference Checkpoint

Use the public checkpoint as the reference baseline:

```bash
npm run veilstream:piibench:reference-eval -- \
  --train-limit 1 \
  --eval-limit 1000 \
  --test-limit 1000 \
  --eval-batch-size 16 \
  --output-dir models/veilstream-piibench/piibench-deberta-reference-eval-1000 \
  --device cpu
```

On a CUDA machine, run the official full-test comparison without `--test-limit`.
This is the number to compare against the model card because PIIBench's public
test split has 100,002 rows:

```bash
npm run veilstream:piibench:reference-eval -- \
  --train-limit 1 \
  --eval-limit 5000 \
  --eval-batch-size 64 \
  --output-dir models/veilstream-piibench/piibench-deberta-reference-full-test \
  --device cuda
```

For a 150k-row GPU stress eval, keep the full 100,002-row test split and add
49,998 validation rows. Treat the test metrics as the official comparison and
the combined runtime as a throughput/stability check:

```bash
npm run veilstream:piibench:reference-eval -- \
  --train-limit 1 \
  --eval-limit 49998 \
  --eval-batch-size 64 \
  --output-dir models/veilstream-piibench/piibench-deberta-reference-150k-gpu \
  --device cuda
```

Local verification on this workspace succeeded for the public checkpoint on the
first 1,000 validation/test rows with an older canonical-label path:

| Slice | Precision | Recall | F1 |
|---|---:|---:|---:|
| Validation 1,000 | 0.3112 | 0.5453 | 0.3963 |
| Test 1,000 | 0.2996 | 0.5393 | 0.3852 |

Those numbers are not the public model-card score; they are a local sanity
check on a prefix slice using this repo's metric and label-normalization path.
The public model card remains the target reference: `0.6277` precision,
`0.6645` recall, `0.6455` F1 on the full 100,002-record test split.

After switching the trainer to exact PIIBench labels and checkpoint label-space
loading, a 200-row prefix smoke of the public checkpoint produced:

| Slice | Precision | Recall | F1 |
|---|---:|---:|---:|
| Validation 200 | 0.3121 | 0.5509 | 0.3985 |
| Test 200 | 0.3387 | 0.5604 | 0.4222 |

This is still a tiny prefix-slice token-classifier sanity check, not the
published full-test benchmark. It is useful because it confirms that exact
label-space alignment matters and avoids the artificial penalty from collapsing
labels like `LOC`, `SSN`, and `PHONE_NUMBER`.

## Local Hardware Notes

This Mac workspace is not sufficient for full DeBERTa training:

- MPS reached real optimizer steps but OOM'd even at `--batch-size 1`.
- CPU reached real optimizer steps, but projected runtime for 3 epochs was
  multiple days.
- Full preprocessing creates several GiB of Hugging Face dataset cache, so keep
  at least 15-20 GiB free before full runs.

For a competitive training run, use a CUDA GPU machine and keep the local Mac for
smoke tests, reference evals, and packaging.

This Mac is useful for validating code paths, but it is not a realistic place
to create the competitive artifact. Expect the full run to need tens of GiB of
disk for dataset/model/checkpoint cache and hours on a CUDA GPU. On CPU here,
the observed projection was multiple days.

## Export ONNX

Add `--export-onnx` when you need an fp32 ONNX artifact for latency or serving
experiments:

```bash
npm run veilstream:piibench:deberta -- \
  --dataset-name Pritesh-2711/pii-bench \
  --output-dir models/veilstream-piibench/deberta-v3-base \
  --export-onnx \
  --onnx-output-dir models/veilstream-piibench/deberta-v3-base-onnx
```

Quantization and browser packaging are deliberately not automatic here. A full
DeBERTa-v3-base model is the right move for ranking quality, while the browser
SDK still needs a smaller distilled model for production local use.
