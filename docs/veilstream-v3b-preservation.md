# VeilStream v3b preservation record

`piibench-clean-semantic-v3b` is the strongest saved compact browser candidate. It remains a developer-preview baseline, not a production-approved model.

## Preserve

- The canonical student model and best checkpoint at step `8820`.
- FP32 and INT8 ONNX exports with tokenizer, labels, and calibrated thresholds.
- Training, calibration, external evaluation, error-analysis, and lineage reports.
- Distilled training and validation datasets.
- Separate external calibration and held-out test datasets.
- Training and external error-review queues.

The canonical student model and checkpoint `8820` have the same SHA-256 digest. The later checkpoint at step `12348` is not the best checkpoint, is intentionally not protected, and can be considered for archival or removal during a separately approved cleanup.

## Cleanup boundary

Nothing listed in [`veilstream-v3b-preservation.json`](./veilstream-v3b-preservation.json) may be removed by model cleanup. Superseded candidate binaries and non-best checkpoints can be considered separately, but require an archive or explicit deletion decision first.

Verify the preserved lineage before and after any cleanup:

```bash
npm run veilstream:v3b:verify
```

The verifier checks existence, byte size, SHA-256 integrity, path containment, and the canonical-model/best-checkpoint equivalence.

## 2026-07-17 candidate cleanup

Disk pressure required the previously approved cleanup boundary to be applied.
The complete `piibench-clean-semantic-v3b` directory, its student checkpoint,
FP32 and INT8 ONNX exports, tokenizer, thresholds, reports and review queue were
retained. Reports and review queues from eleven superseded candidates were
moved without copying into
`models/veilstream-browser/candidate-report-archive/<candidate>/`. Only the
superseded candidates' model binaries, ONNX exports and training checkpoints
were removed. Datasets outside those candidate directories were not changed.
