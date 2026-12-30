"""The /scan endpoints.

Thin: this module owns HTTP concerns (validation, caching and coalescing)
and delegates the actual analysis to `services.scanner`, which the Streamlit
demo also calls directly.
"""

from __future__ import annotations

import asyncio
import time
from typing import Annotated, Any

from fastapi import APIRouter, HTTPException, Query, Request
from pydantic import AfterValidator, BaseModel, Field

from ml.feature_extractor import validate_scan_url
from routes.access import has_api_token
from services.cache import ScanCapacityError
from services.scanner import EnrichmentSource, perform_scan

router = APIRouter(prefix="/scan", tags=["Scan"])
ScanURL = Annotated[str, Field(min_length=3, max_length=2048), AfterValidator(validate_scan_url)]


class ScanRequest(BaseModel):
    url: ScanURL
    enrichment: list[EnrichmentSource] = Field(default_factory=list, max_length=5)


class BatchRequest(BaseModel):
    urls: list[ScanURL] = Field(min_length=1, max_length=20)
    enrichment: list[EnrichmentSource] = Field(default_factory=list, max_length=5)


class MLResult(BaseModel):
    available: bool
    is_phishing: bool | None
    confidence: float | None
    threshold: float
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
    enrichment = frozenset(payload.enrichment)
    if enrichment.difference(state.enabled_enrichment):
        raise HTTPException(422, "Requested enrichment is disabled on this instance.")

    # The verdict and the response both depend on the full URL, including its
    # path and query. The displayed URL must match this request.
    cache_key = (raw_url, enrichment)
    generation = state.scan_cache.generation

    if not refresh:
        hit = await state.scan_cache.get(cache_key)
        if hit is not None:
            elapsed = round((time.perf_counter() - started) * 1000, 2)
            state.latency.record(elapsed)
            return {**hit, "cached": True, "coalesced": False,
                    "response_time_ms": elapsed}

    async def scan_and_cache() -> dict:
        async with state.scan_slots:
            result = await perform_scan(raw_url, model=state.model,
                                        feature_order=state.feature_order,
                                        executor=state.executor,
                                        enrichment=enrichment,
                                        threshold=state.threshold)
        if state.model is None or result["ml"]["available"]:
            await state.scan_cache.set(cache_key, result, generation=generation)
        return result

    try:
        result, coalesced = await state.in_flight.run((generation, cache_key), scan_and_cache)
    except (ScanCapacityError, TimeoutError):
        raise HTTPException(503, "The scanner is busy. Retry shortly.") from None

    state.latency.record(result["response_time_ms"])

    return {**result, "cached": False, "coalesced": coalesced}


@router.post("/batch")
async def scan_batch(payload: BatchRequest, request: Request):
    """Scan up to 20 URLs concurrently.

    Duplicates within one batch cost nothing extra: they collapse onto a single
    execution through the same in-flight registry the HTTP layer uses.
    """
    if set(payload.enrichment).difference(request.app.state.enabled_enrichment):
        raise HTTPException(422, "Requested enrichment is disabled on this instance.")
    results = await asyncio.gather(*(scan_url(
        ScanRequest(url=url, enrichment=payload.enrichment), request, refresh=False
    ) for url in payload.urls), return_exceptions=True)
    return {
        "count": len(results),
        "results": [{"error": "Scan failed"} if isinstance(r, BaseException) else r
                    for r in results],
    }


@router.post("/cache/clear")
async def clear_cache(request: Request):
    if not has_api_token(request):
        raise HTTPException(403, "Cache administration requires an API token.")
    await request.app.state.scan_cache.clear()
    return {"cleared": True, "cache": request.app.state.scan_cache.stats}
