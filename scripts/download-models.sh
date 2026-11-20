#!/usr/bin/env bash
# Download ML inference models required by the Python sidecars.
#
# Usage:
#   ./scripts/download-models.sh                 # download all models
#   ./scripts/download-models.sh --skip-gated    # skip gated HF models
#   ./scripts/download-models.sh --force         # re-download existing models
#
# Gated models (Llama-Prompt-Guard-2-86M) require a HuggingFace token:
#   export HF_TOKEN=hf_...
#   ./scripts/download-models.sh
#
# The Python dependencies needed here are minimal:
#   pip install huggingface_hub
# The inspector.py sidecar requirements are in requirements.txt (root).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

# Ensure we're running from the repo root so relative model paths are correct
cd "${REPO_ROOT}"

# Verify Python is available
if ! command -v python3 &>/dev/null; then
  echo "ERROR: python3 is required but not found." >&2
  exit 1
fi

# Check for huggingface_hub
if ! python3 -c "import huggingface_hub" 2>/dev/null; then
  echo "[install] Installing huggingface_hub …"
  python3 -m pip install --quiet huggingface_hub
fi

# Delegate to the Python script, forwarding all arguments
exec python3 scripts/download_models.py "$@"
