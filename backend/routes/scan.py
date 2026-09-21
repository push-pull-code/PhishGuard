"""The /scan endpoints.

Thin: this module owns HTTP concerns (validation, caching, coalescing, history)
and delegates the actual analysis to `services.scanner`, which the Streamlit
demo also calls directly.
"""

from __future__ import annotations

import asyncio
import logging
import time
from typing import Any

from fastapi import APIRouter, Body, Query, Request
from pydantic import BaseModel, Field

from ml.feature_extractor import canonicalize, registered_domain
from services.scanner import perform_scan

logger = logging.getLogger("phishguard.scan")
router = APIRouter(prefix="/scan", tags=["Scan"])


class ScanRequest(BaseModel):
    url: str = Field(..., min_length=3, max_length=2048,
                     description="The URL to analyse",
                     examples=["http://paypa1-secure.tk/login"])


class MLResult(BaseModel):
    is_phishing: bool
    confidence: float
    model_type: str | None = None
    features_used: int = 0
    top_signals: list[dict[str, Any]] = []


class ThreatScore(BaseModel):
    threat_level: str
    score: int
    reasons: list[str]
    score_contributions: dict[str, float] = {}
    forensic_penalty: float = 0.0
    sources_available: list[str] = []


class ScanResponse(BaseModel):
    url: str
    cleaned_url: str
    domain: str
    obfuscation_found: list[str]
    ml: MLResult
    threat_intel: dict[str, Any]
    forensics: dict[str, Any]
    final: ThreatScore
    response_time_ms: float
    cached: bool = False
    coalesced: bool = False
    timings_ms: dict[str, float] = {}


@router.post("/", response_model=ScanResponse)
async def scan_url(payload: ScanRequest, request: Request,
                   refresh: bool = Query(False, description="Bypass the cache")):
    """Scan one URL.

    Order matters: cache first, then coalescing, then the real work. The cache
    answers requests that arrive after a scan finished; coalescing answers ones
    that arrive while a scan is still running. Checking them the other way round
    would make every caller in a stampede wait on a live scan whose answer was
    already sitting in the cache.
    """
    state = request.app.state
    started = time.perf_counter()
    raw_url = payload.url.strip()

    # Keyed on the registered domain, not the full URL. Domain age, DNS records
    # and reputation are domain-level facts, so a per-URL key would give a hit
    # rate near zero while a user browses a single site.
    cache_key = registered_domain(raw_url) or canonicalize(raw_url)

    if not refresh:
        hit = await state.scan_cache.get(cache_key)
        if hit is not None:
            elapsed = round((time.perf_counter() - started) * 1000, 2)
            state.latency.record(elapsed)
            return {**hit, "cached": True, "coalesced": False,
                    "response_time_ms": elapsed}

    result, coalesced = await state.in_flight.run(
        cache_key,
        lambda: perform_scan(raw_url, model=state.model,
                             feature_order=state.feature_order,
                             executor=state.executor,
                             threshold=getattr(state, "threshold", 0.5)),
    )

    if not coalesced:
        await state.scan_cache.set(cache_key, result)

    state.latency.record(result["response_time_ms"])

    history = state.scan_history
    history.append({
        "url": result["url"], "domain": result["domain"],
        "threat_level": result["final"]["threat_level"],
        "score": result["final"]["score"],
        "confidence": result["ml"]["confidence"],
        "response_time_ms": result["response_time_ms"],
        "timestamp": time.time(),
    })
    if len(history) > 200:
        del history[: len(history) - 200]

    return {**result, "cached": False, "coalesced": coalesced}


@router.post("/batch")
async def scan_batch(request: Request,
                     urls: list[str] = Body(..., embed=True, max_length=20)):
    """Scan up to 20 URLs concurrently.

    Duplicates within one batch cost nothing extra: they collapse onto a single
    execution through the same in-flight registry the HTTP layer uses.
    """
    results = await asyncio.gather(
        *(scan_url(ScanRequest(url=u), request) for u in urls[:20]),
        return_exceptions=True)
    return {
        "count": len(results),
        "results": [{"error": str(r)} if isinstance(r, BaseException) else r
                    for r in results],
    }


@router.get("/history")
async def scan_history(request: Request, limit: int = Query(50, ge=1, le=200)):
    history = request.app.state.scan_history
    return {"count": len(history), "scans": history[-limit:][::-1]}


@router.post("/cache/clear")
async def clear_cache(request: Request):
    await request.app.state.scan_cache.clear()
    return {"cleared": True, "cache": request.app.state.scan_cache.stats}
