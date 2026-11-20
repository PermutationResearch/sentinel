"""
NLP PII detection microservice using Microsoft Presidio.
Runs on port 8002.

Catches what RegexDetector misses:
  - Arbitrary person names (no keyword trigger needed)
  - Street / mailing addresses
  - Organisation names
  - Location names (cities, countries)
  - Medical / financial terms associated with individuals

Falls back gracefully: if a language has no analyser it returns an empty span
list so the regex layer still runs.

Run:
  pip install presidio-analyzer presidio-anonymizer spacy fastapi uvicorn
  python -m spacy download en_core_web_lg   # or en_core_web_sm for lower RAM
  python3 src/pii_detector.py
"""

import time
from typing import Optional
from fastapi import FastAPI
from pydantic import BaseModel
from presidio_analyzer import AnalyzerEngine, RecognizerRegistry
from presidio_analyzer.nlp_engine import NlpEngineProvider

app = FastAPI()

# ── Build NLP engine (spaCy) ──────────────────────────────────────────────────

_SPACY_MODEL = "en_core_web_lg"
try:
    import spacy
    spacy.load(_SPACY_MODEL)
except OSError:
    # Fall back to small model if large is not downloaded
    _SPACY_MODEL = "en_core_web_sm"

provider = NlpEngineProvider(nlp_configuration={
    "nlp_engine_name": "spacy",
    "models": [{"lang_code": "en", "model_name": _SPACY_MODEL}],
})
nlp_engine = provider.create_engine()

registry = RecognizerRegistry()
registry.load_predefined_recognizers(nlp_engine=nlp_engine)

analyzer = AnalyzerEngine(
    nlp_engine=nlp_engine,
    registry=registry,
    supported_languages=["en"],
)

print(f"[pii-detector] Presidio ready with spaCy model '{_SPACY_MODEL}'")

# ── Label normalisation ───────────────────────────────────────────────────────
# Map Presidio entity types to the same labels used by RegexDetector so the
# TypeScript side has one unified vocabulary.

_LABEL_MAP: dict[str, str] = {
    "PERSON":              "PERSON",
    "EMAIL_ADDRESS":       "EMAIL",
    "PHONE_NUMBER":        "PHONE",
    "URL":                 "URL",
    "IP_ADDRESS":          "IP_ADDRESS",
    "DATE_TIME":           "DATE",
    "CREDIT_CARD":         "CREDIT_CARD",
    "US_SSN":              "SSN",
    "US_BANK_NUMBER":      "ACCOUNT_NUMBER",
    "IBAN_CODE":           "ACCOUNT_NUMBER",
    "LOCATION":            "LOCATION",
    "ORG":                 "ORG",
    "NRP":                 "NRP",          # nationality, religious, political group
    "MEDICAL_LICENSE":     "MEDICAL_LICENSE",
    "US_PASSPORT":         "PASSPORT",
    "US_DRIVER_LICENSE":   "DRIVER_LICENSE",
}

# Entities we intentionally suppress (too noisy / low signal)
_SUPPRESS = {"DATE_TIME"}   # regex already handles dates; Presidio over-fires here

# ── Schema ────────────────────────────────────────────────────────────────────

class DetectRequest(BaseModel):
    text: str
    language: str = "en"
    score_threshold: float = 0.6

class SpanResult(BaseModel):
    start: int
    end:   int
    label: str
    text:  str
    score: float

class DetectResponse(BaseModel):
    spans:     list[SpanResult]
    latencyMs: int

# ── Routes ────────────────────────────────────────────────────────────────────

@app.get("/health")
def health():
    return {"status": "ok", "model": _SPACY_MODEL}

_SUPPORTED_LANGUAGES = {"en", "es", "de", "fr", "it", "pt", "nl", "pl", "cs", "zh", "ja", "ko", "ar", "he", "ru"}

@app.post("/detect", response_model=DetectResponse)
def detect(req: DetectRequest):
    t0 = time.time()
    language = req.language if req.language in _SUPPORTED_LANGUAGES else "en"

    try:
        results = analyzer.analyze(
            text=req.text,
            language=language,
            score_threshold=req.score_threshold,
        )
    except Exception:
        # Unknown language or analyser error — return empty so regex fallback runs
        return DetectResponse(spans=[], latencyMs=int((time.time() - t0) * 1000))

    spans: list[SpanResult] = []
    for r in results:
        if r.entity_type in _SUPPRESS:
            continue
        label = _LABEL_MAP.get(r.entity_type, r.entity_type)
        spans.append(SpanResult(
            start=r.start,
            end=r.end,
            label=label,
            text=req.text[r.start:r.end],
            score=round(r.score, 4),
        ))

    # Sort by start position so the TypeScript deduplication logic works correctly
    spans.sort(key=lambda s: s.start)

    return DetectResponse(
        spans=spans,
        latencyMs=int((time.time() - t0) * 1000),
    )

# ── Entry point ───────────────────────────────────────────────────────────────

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=8002)
