#!/usr/bin/env python3
"""
Download ML models required by src/inspector.py and src/pii_detector.py.

Models are saved under ./models/ relative to the repo root.
Run once before starting the Python sidecars:

    python3 scripts/download_models.py

Requirements:
    pip install huggingface_hub

For Llama-Prompt-Guard-2-86M you need a HuggingFace account with access to
the Meta Llama gated repository.  Export your token before running:

    export HF_TOKEN=hf_...
    python3 scripts/download_models.py

DeBERTa injection model is public — no token needed.
spaCy model for pii_detector.py is downloaded via spaCy's own CLI:

    python -m spacy download en_core_web_lg
"""

import os
import sys
import argparse

MODELS = [
    {
        "repo_id":   "protectai/deberta-v3-base-prompt-injection-v2",
        "local_dir": "models/deberta-injection",
        "gated":     False,
        "used_by":   "src/inspector.py (injection scanner)",
    },
    {
        "repo_id":   "meta-llama/Llama-Prompt-Guard-2-86M",
        "local_dir": "models/llama-prompt-guard",
        "gated":     True,
        "used_by":   "src/inspector.py (multilingual jailbreak scanner)",
    },
]

def main() -> None:
    parser = argparse.ArgumentParser(description="Download inference models")
    parser.add_argument("--skip-gated", action="store_true",
                        help="Skip models that require HF authentication")
    parser.add_argument("--force", action="store_true",
                        help="Re-download even if the target directory exists")
    args = parser.parse_args()

    try:
        from huggingface_hub import snapshot_download, login
    except ImportError:
        print("ERROR: huggingface_hub not installed. Run: pip install huggingface_hub", file=sys.stderr)
        sys.exit(1)

    hf_token = os.environ.get("HF_TOKEN") or os.environ.get("HUGGING_FACE_HUB_TOKEN")

    errors: list[str] = []

    for model in MODELS:
        repo   = model["repo_id"]
        target = model["local_dir"]
        gated  = model["gated"]

        if gated and args.skip_gated:
            print(f"[skip-gated] {repo}")
            continue

        if gated and not hf_token:
            print(
                f"\n⚠️  {repo} is a gated model.\n"
                f"   Request access at: https://huggingface.co/{repo}\n"
                "   Then set HF_TOKEN=hf_... and re-run.\n"
                "   Skipping for now — the heuristic fallback will be used instead.\n"
            )
            errors.append(repo)
            continue

        if os.path.isdir(target) and not args.force:
            print(f"[exists]   {target}  ({model['used_by']})")
            continue

        print(f"[download] {repo} → {target}  ({model['used_by']})")
        try:
            snapshot_download(
                repo_id=repo,
                local_dir=target,
                token=hf_token or None,
                ignore_patterns=["*.msgpack", "rust_model.ot", "tf_model.h5"],
            )
            print(f"[done]     {target}")
        except Exception as exc:
            print(f"[error]    {repo}: {exc}", file=sys.stderr)
            errors.append(repo)

    # spaCy model reminder
    print(
        "\n── spaCy (for src/pii_detector.py) ──────────────────────────────────\n"
        "If you haven't already, download the spaCy NLP model:\n"
        "  python -m spacy download en_core_web_lg   (recommended — best recall)\n"
        "  python -m spacy download en_core_web_sm   (fallback — lower RAM)\n"
    )

    if errors:
        print(f"\n⚠️  {len(errors)} model(s) skipped — see output above.", file=sys.stderr)
        sys.exit(1)

    print("All models ready.")


if __name__ == "__main__":
    main()
