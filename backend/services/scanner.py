"""The scan pipeline itself, independent of any web framework.

Lives here rather than inside the FastAPI route so that exactly one
implementation exists. The API serves it over HTTP; the Streamlit demo imports
and calls it directly when no backend is reachable, which is what lets the demo
deploy to Streamlit Cloud as a single self-contained app. Two copies of this
logic would drift, and the version the recruiter clicks would stop matching the
version the tests cover.
"""

from __future__ import annotations

import asyncio
import logging
import math
import os
import time
from collections.abc import Collection
from typing import Literal, get_args

from phishguard_triage._features import extract_features
from phishguard_triage._local import prepare_url, top_signals

from .domain_intel import (detect_typosquatting, get_dns_records, get_whois_info,
                           public_registered_domain)
from .threat_intel import combine_final_score, run_threat_intel

logger = logging.getLogger("phishguard.scanner")

# Budgets for the network-bound half of a scan. Every one may be exceeded and
# dropped: a verdict that arrives in 200ms without WHOIS beats a complete one
# that arrives after the user has already clicked the link.
WHOIS_BUDGET = 3.0
DNS_BUDGET = 2.5
THREAT_INTEL_BUDGET = 4.5

EnrichmentSource = Literal["dns", "whois", "virustotal", "urlhaus", "phishtank"]
ENRICHMENT_SOURCES: tuple[EnrichmentSource, ...] = get_args(EnrichmentSource)
REPUTATION_SOURCES = frozenset(("virustotal", "urlhaus", "phishtank"))


def configured_enrichment() -> tuple[EnrichmentSource, ...]:
    requested = {name.strip() for name in os.environ.get("ENABLED_ENRICHMENT", "").split(",")}
    if requested.difference(ENRICHMENT_SOURCES, ("",)):
        raise ValueError("ENABLED_ENRICHMENT contains an unsupported source")
    return tuple(source for source in ENRICHMENT_SOURCES if source in requested)

# Fallback only. The real value is chosen during training -- the best-F1 point
# that still meets the product's false-positive ceiling -- and written into
# `ml/features.json` beside the feature order, because it is a property of the
# fitted model rather than a constant. Callers that loaded the artefact pass it
# in; 0.5 is what is left when nothing did, and 0.5 is a default rather than a
# decision: the midpoint of a probability nobody calibrated to be read that way.
DEFAULT_THRESHOLD = 0.5

async def _with_budget(awaitable, budget: float, fallback: dict, label: str) -> dict:
    """Await with a timeout, degrading to `fallback` rather than failing the scan."""
    try:
        return await asyncio.wait_for(awaitable, timeout=budget)
    except asyncio.TimeoutError:
        logger.info("%s exceeded its %.1fs budget - degraded", label, budget)
        return {**fallback, "error": f"timed out after {budget}s"}
    except Exception as exc:
        logger.warning("%s failed (%s)", label, type(exc).__name__)
        return {**fallback, "error": "lookup_failed"}


def predict(url: str, model, feature_order: list[str] | None = None) -> tuple[float | None, dict]:
    """Model probability for a URL, plus the feature dict it was computed from."""
    features = extract_features(url)
    if model is None:
        return None, features
    order = feature_order or list(features.keys())
    try:
        vector = [[float(features.get(name, 0.0)) for name in order]]
        confidence = float(model.predict_proba(vector)[0][1])
        if not math.isfinite(confidence) or not 0.0 <= confidence <= 1.0:
            raise ValueError("Model returned an invalid score")
        return confidence, features
    except Exception as exc:
        logger.error("Model inference failed (%s)", type(exc).__name__)
        return None, features


async def perform_scan(url: str, model=None, feature_order: list[str] | None = None,
                       executor=None, *, enrichment: Collection[EnrichmentSource] = (),
                       threshold: float = DEFAULT_THRESHOLD) -> dict:
    """Score locally and consult only the requested enrichment sources."""
    started = time.perf_counter()
    timings: dict[str, float] = {}

    url, cleaned_url, parsed, domain, obfuscation = prepare_url(url)

    t0 = time.perf_counter()
    confidence, features = await asyncio.to_thread(predict, cleaned_url, model, feature_order)
    timings["model_ms"] = round((time.perf_counter() - t0) * 1000, 2)

    host = parsed.hostname or ""
    threat_intel = {}
    forensics = {
        "whois": {"available": False, "note": "not requested"},
        "dns": {"available": False, "note": "not requested"},
        "typosquatting": detect_typosquatting(domain),
    }
    timings["intel_ms"] = 0.0
    if enrichment:
        t0 = time.perf_counter()
        registered = public_registered_domain(host)
        tasks = {}
        if registered and "dns" in enrichment:
            tasks["dns"] = _with_budget(get_dns_records(host), DNS_BUDGET,
                                        {"available": False}, "DNS")
        if registered and "whois" in enrichment:
            future = asyncio.get_running_loop().run_in_executor(executor, get_whois_info, registered)
            tasks["whois"] = _with_budget(future, WHOIS_BUDGET, {"available": False}, "WHOIS")
        if not registered:
            for source in ("dns", "whois"):
                if source in enrichment:
                    forensics[source]["note"] = "skipped for non-public host"

        providers = REPUTATION_SOURCES.intersection(enrichment)
        # Keep URL-specific evidence scoped to the full URL. Skipping a lookup
        # is safer than submitting a credential or looking up a different URL.
        if providers:
            if not registered or parsed.username is not None or "?" in cleaned_url or "#" in cleaned_url:
                threat_intel = {source: {"source": source, "available": False,
                                         "verdict": "unavailable", "error": "url_privacy_filter"}
                                for source in sorted(providers)}
            else:
                tasks["reputation"] = _with_budget(
                    run_threat_intel(cleaned_url, providers), THREAT_INTEL_BUDGET, {}, "reputation")
        if tasks:
            results = dict(zip(tasks, await asyncio.gather(*tasks.values()), strict=True))
            reputation = results.pop("reputation", {})
            if "error" in reputation:
                reputation = {source: {"source": source, "available": False,
                                       "verdict": "unavailable", "error": reputation["error"]}
                              for source in sorted(providers)}
            threat_intel.update(reputation)
            forensics.update(results)
            timings["intel_ms"] = round((time.perf_counter() - t0) * 1000, 2)

    final = combine_final_score(confidence, threat_intel, forensics, threshold=threshold)

    return {
        "url": url,
        "cleaned_url": cleaned_url,
        "domain": domain,
        "obfuscation_found": obfuscation,
        "ml": {
            "available": confidence is not None,
            "is_phishing": confidence >= threshold if confidence is not None else None,
            "confidence": round(confidence, 4) if confidence is not None else None,
            "threshold": threshold,
            "model_type": type(model).__name__ if model is not None else None,
            "features_used": len(feature_order or features),
            "top_signals": top_signals(features),
        },
        "features": features,
        "threat_intel": threat_intel,
        "forensics": forensics,
        "final": final,
        "response_time_ms": round((time.perf_counter() - started) * 1000, 2),
        "timings_ms": timings,
    }
