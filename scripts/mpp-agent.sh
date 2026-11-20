#!/usr/bin/env bash
# ─── MPP agent quickstart ─────────────────────────────────────────────────────
# Implements https://mpp.dev/quickstart/agent against this server's
# /mpp/score resource (https://mpp.dev/quickstart/server).
#
# The agent never holds a long-lived key — `mppx account create` provisions a
# local test account; `mppx <url>` performs the 402 challenge → pay → retry
# flow automatically over the Tempo USDC rail.
#
# Prereqs:
#   - Server running with FEATURE_MPP_ACTIVE=true
#   - npx available (mppx is resolved on demand)
#
# Usage:
#   PORT=8000 ./scripts/mpp-agent.sh
#   MPP_TARGET=https://your-host/mpp/score ./scripts/mpp-agent.sh

set -euo pipefail

PORT="${PORT:-8000}"
TARGET="${MPP_TARGET:-http://localhost:${PORT}/mpp/score}"

echo "→ Ensuring a test MPP account exists…"
# Idempotent: re-running create when an account exists is a no-op / harmless.
npx --yes mppx account create || true

echo "→ Paying for protected resource: ${TARGET}"
echo "  (mppx handles the HTTP 402 challenge/credential round-trip)"
npx --yes mppx "${TARGET}"

echo "✓ Done. A 200 with the reputation.score payload above means the"
echo "  402 → pay → retry flow succeeded end-to-end."
