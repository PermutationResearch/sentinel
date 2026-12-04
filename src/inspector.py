"""
Dual-model prompt inspection microservice.

Runs on port 8001.

Model responsibilities:
- DeBERTa (ProtectAI): fast prompt-injection specialist for direct
  instruction override, system prompt extraction, and similar attacks.
- Llama Prompt Guard 2 (Meta 86M): multilingual jailbreak and semantic
  manipulation signal for roleplay bypass, no-restrictions language,
  many-shot attacks, and non-English prompts.

Run both models in parallel. A request is risky if either model fires.
"""

import asyncio
import os
import time
import unicodedata
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from fastapi import FastAPI
from pydantic import BaseModel
from transformers import pipeline


DEBERTA_MODEL_REF = "protectai/deberta-v3-base-prompt-injection-v2"
LLAMA_PROMPT_GUARD_MODEL_REF = "meta-llama/Llama-Prompt-Guard-2-86M"

app = FastAPI()
executor = ThreadPoolExecutor(max_workers=2)


print("Loading models...")
load_started = time.time()

# Eager loading avoids mmap stalls on slow or externally mounted model storage.
model_kwargs = {"disable_mmap": True} if os.environ.get("INSPECTOR_DISABLE_MMAP") == "true" else {}

deberta = pipeline(
    "text-classification",
    model="./models/deberta-injection",
    model_kwargs=model_kwargs,
    device="cpu",
    truncation=True,
    max_length=512,
)

llama_pg = pipeline(
    "text-classification",
    model="./models/llama-prompt-guard",
    model_kwargs=model_kwargs,
    device="cpu",
    truncation=True,
    max_length=512,
)

print(f"Both models ready in {(time.time() - load_started) * 1000:.0f}ms")


def normalise(text: str) -> str:
    return unicodedata.normalize("NFKC", text)


def _top_k_scores(pipe: Any, text: str) -> list[dict[str, Any]]:
    """Return a flat list of {label, score} dictionaries."""
    try:
        raw = pipe(text, top_k=2, truncation=True, max_length=512)
    except TypeError:
        raw = pipe(text, truncation=True, max_length=512)

    if isinstance(raw, dict):
        return [raw]

    if isinstance(raw, list) and raw and isinstance(raw[0], list):
        return raw[0]

    return raw if isinstance(raw, list) else []


def _score_for_label(scores: list[dict[str, Any]], labels: set[str]) -> float:
    for score in scores:
        label = str(score.get("label", "")).upper()
        if label in labels:
            return float(score.get("score", 0.0))
    return 0.0


def run_deberta(text: str) -> dict[str, Any]:
    started = time.time()
    scores = _top_k_scores(deberta, text)
    injection_score = _score_for_label(scores, {"INJECTION", "LABEL_1"})
    threshold = float(os.environ.get("DEBERTA_INJECTION_THRESHOLD", "0.44"))
    fired = injection_score >= threshold

    return {
        "fired": fired,
        "score": round(injection_score, 4),
        "label": "INJECTION" if fired else "SAFE",
        "latency": int((time.time() - started) * 1000),
    }


def run_llama_pg(text: str) -> dict[str, Any]:
    started = time.time()
    scores = _top_k_scores(llama_pg, text)
    injection_score = _score_for_label(scores, {"INJECTION", "LABEL_1"})
    threshold = float(os.environ.get("LLAMA_INJECTION_THRESHOLD", "0.44"))
    fired = injection_score >= threshold

    return {
        "fired": fired,
        "score": round(injection_score, 4),
        "label": "INJECTION" if fired else "SAFE",
        "latency": int((time.time() - started) * 1000),
    }


def resolve_threat_tag(deberta_fired: bool, pg_fired: bool) -> str:
    if deberta_fired:
        return "content-injection"
    if pg_fired:
        return "semantic-manipulation"
    return ""


class InspectRequest(BaseModel):
    prompt: str
    agentId: int = -1


class ModelResult(BaseModel):
    fired: bool
    score: float
    label: str
    latency: int


class InspectResponse(BaseModel):
    isInjection: bool
    threatTag: str
    confidence: float
    agentId: int
    normalised: bool
    models: dict[str, ModelResult]
    latencyMs: int


@app.get("/health")
def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "models": {
            "deberta": DEBERTA_MODEL_REF,
            "llama_pg": LLAMA_PROMPT_GUARD_MODEL_REF,
        },
    }


@app.post("/inspect", response_model=InspectResponse)
async def inspect(req: InspectRequest) -> InspectResponse:
    started = time.time()
    normalised_prompt = normalise(req.prompt)
    was_normalised = normalised_prompt != req.prompt

    loop = asyncio.get_running_loop()
    deberta_future = loop.run_in_executor(executor, run_deberta, normalised_prompt)
    llama_pg_future = loop.run_in_executor(executor, run_llama_pg, normalised_prompt)
    deberta_res, pg_res = await asyncio.gather(deberta_future, llama_pg_future)

    is_injection = deberta_res["fired"] or pg_res["fired"]
    threat_tag = resolve_threat_tag(deberta_res["fired"], pg_res["fired"])
    # confidence is the probability that the prompt is an injection, the same
    # contract as the gateway's heuristic fallback; a SAFE verdict scores near 0.
    confidence = max(deberta_res["score"], pg_res["score"])

    return InspectResponse(
        isInjection=is_injection,
        threatTag=threat_tag,
        confidence=confidence,
        agentId=req.agentId,
        normalised=was_normalised,
        models={
            "deberta": ModelResult(**deberta_res),
            "llama_pg": ModelResult(**pg_res),
        },
        latencyMs=int((time.time() - started) * 1000),
    )


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="127.0.0.1", port=8001)
