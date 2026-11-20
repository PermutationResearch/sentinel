# ─── Stage 1: Node build ──────────────────────────────────────────────────────
FROM node:22-alpine AS builder

WORKDIR /app

COPY package*.json ./
COPY tsconfig.json tsconfig.build.json ./
RUN npm ci

COPY src ./src
RUN npm run build

# ─── Stage 2: Python sidecar (inspector + pii_detector) ──────────────────────
# Built separately so the large Python/torch layer is cached independently of
# Node code changes.
FROM python:3.11-slim AS sidecar-deps

WORKDIR /app

# Install Python dependencies for both sidecars
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

# Download public (non-gated) ML models at build time.
# Gated models (Llama-Prompt-Guard-2-86M) are skipped unless HF_TOKEN is
# provided as a build argument — operators should supply them via a volume or
# by running scripts/download-models.sh before deployment.
COPY scripts/download_models.py scripts/
ARG HF_TOKEN=""
RUN HF_TOKEN="${HF_TOKEN}" \
    python3 scripts/download_models.py --skip-gated || true

# ─── Stage 3: Runtime ─────────────────────────────────────────────────────────
FROM node:22-alpine

WORKDIR /app

# Node production dependencies
COPY package*.json ./
RUN npm ci --omit=dev && npm cache clean --force

# Compiled JS
COPY --from=builder /app/dist ./dist

# Python runtime and sidecar dependencies
RUN apk add --no-cache python3 py3-pip
COPY --from=sidecar-deps /usr/local/lib/python3.11/site-packages /usr/local/lib/python3.11/site-packages
COPY --from=sidecar-deps /usr/local/bin/python3 /usr/local/bin/python3

# Python sidecar source
COPY src/inspector.py   ./dist/inspector.py
COPY src/pii_detector.py ./dist/pii_detector.py

# ML model weights — copied from sidecar-deps build stage.
# To include gated models, build with:
#   docker build --build-arg HF_TOKEN=hf_... -t reputation-api .
# or mount a models/ volume at runtime.
COPY --from=sidecar-deps /app/models ./models

# Scripts (download helper for model refresh in running containers)
COPY scripts/download_models.py  ./scripts/
COPY scripts/download-models.sh  ./scripts/

ENV NODE_ENV=production
ENV PORT=8000
ENV INSPECTOR_URL=http://localhost:8001
ENV PII_DETECTOR_URL=http://localhost:8002

RUN addgroup -S app && adduser -S app -G app \
    && chown -R app:app /app
USER app

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
    CMD wget -qO- http://127.0.0.1:8000/health || exit 1

# Start the Node API and Python detector sidecars.
# The inspector starts on port 8001 and the PII detector starts on port 8002.
# In production you may prefer to run them as separate containers and wire
# INSPECTOR_URL / PII_DETECTOR_URL to the Python service addresses.
CMD ["sh", "-c", "python3 dist/inspector.py & python3 dist/pii_detector.py & node dist/index.js"]
