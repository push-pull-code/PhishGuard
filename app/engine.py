"""Scan engine for the Streamlit demo.

The demo runs in one of two modes and says which one it is in:

* **API mode** -- a PhishGuard backend is reachable, so scans go over HTTP and
  exercise the real server-side LRU cache and request coalescing.
* **Local mode** -- no backend, so the demo imports `services.scanner` and runs
  the identical pipeline in-process.

Local mode is what makes this deployable to Streamlit Cloud, where there is no
second process to talk to. It is the same code either way -- `services.scanner`
is shared -- so the demo cannot drift from the API.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import sys
import time
from collections.abc import Collection
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from urllib.parse import urlsplit

import httpx

_APP_DIR = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_APP_DIR)
for path in (_ROOT, os.path.join(_ROOT, "backend")):
    if path not in sys.path:
        sys.path.insert(0, path)

from services.scanner import (DEFAULT_THRESHOLD, ENRICHMENT_SOURCES, EnrichmentSource,
                              configured_enrichment)  # noqa: E402

MODEL_PATH = os.path.join(_ROOT, "ml", "model.pkl")
FEATURES_PATH = os.path.join(_ROOT, "ml", "features.json")
METRICS_PATH = os.path.join(_ROOT, "ml", "artifacts", "metrics.json")
DEFAULT_API = "http://127.0.0.1:8000"
logging.getLogger("httpx").setLevel(logging.WARNING)


@dataclass
class EngineStatus:
    mode: str                       # "api" | "local" | "unavailable"
    detail: str
    model_loaded: bool = False
    feature_count: int = 0
    api_base: str | None = None
    warnings: list[str] = field(default_factory=list)


# --------------------------------------------------------------------------- #
# Model loading
# --------------------------------------------------------------------------- #

def load_model():
    """Load the ensemble, its feature order and its threshold.

    Returns `(model, feature_order, threshold)`. The threshold comes out of
    `features.json` rather than being a constant here because it is fitted
    alongside the model -- retrain on different data and the point that meets
    the false-positive ceiling moves. A stale hardcoded 0.5 next to a model
    chosen for 0.6 would silently report a different verdict than the one the
    metrics describe.
    """
    if not os.path.isfile(MODEL_PATH):
        return None, [], DEFAULT_THRESHOLD
    import joblib
    model = joblib.load(MODEL_PATH)
    order: list[str] = []
    threshold = DEFAULT_THRESHOLD
    if os.path.isfile(FEATURES_PATH):
        with open(FEATURES_PATH, encoding="utf-8") as fh:
            contract = json.load(fh)
        order = contract.get("features", [])
        threshold = float(contract.get("operating_threshold", DEFAULT_THRESHOLD))
    return model, order, threshold


def load_metrics() -> dict:
    if not os.path.isfile(METRICS_PATH):
        return {}
    try:
        with open(METRICS_PATH, encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:
        return {}


# --------------------------------------------------------------------------- #
# Engine
# --------------------------------------------------------------------------- #

class ScanEngine:
    def __init__(self, api_base: str | None = DEFAULT_API, prefer_api: bool = True):
        self.api_base = (api_base or "").rstrip("/") or None
        self.prefer_api = prefer_api
        endpoint = urlsplit(self.api_base or "")
        self._local_api = endpoint.hostname in ("localhost", "127.0.0.1")
        if self.api_base and (endpoint.scheme != "https" and
                              (not self._local_api or endpoint.scheme != "http")):
            raise ValueError("Remote PhishGuard API connections require HTTPS.")
        if endpoint.username is not None or endpoint.query or endpoint.fragment:
            raise ValueError("PHISHGUARD_API must be an API base URL without credentials or query.")
        token = os.environ.get("PHISHGUARD_API_TOKEN", "").strip()
        self._api_headers = {"Authorization": f"Bearer {token}"} if token else {}
        self._local_sources = configured_enrichment()
        self._model = None
        self._feature_order: list[str] = []
        self._threshold = DEFAULT_THRESHOLD
        self._loaded = False
        self._executor = ThreadPoolExecutor(max_workers=8,
                                            thread_name_prefix="phishguard-demo")

    # -- model ------------------------------------------------------------- #

    @property
    def model(self):
        if not self._loaded:
            self._model, self._feature_order, self._threshold = load_model()
            self._loaded = True
        return self._model

    @property
    def feature_order(self) -> list[str]:
        _ = self.model
        return self._feature_order

    @property
    def threshold(self) -> float:
        _ = self.model
        return self._threshold

    # -- mode detection ---------------------------------------------------- #

    def _api_health(self) -> dict | None:
        if not (self.api_base and self.prefer_api):
            return None
        try:
            response = httpx.get(f"{self.api_base}/health/", headers=self._api_headers,
                                 timeout=1.2, trust_env=False)
            response.raise_for_status()
            health = response.json()
            if isinstance(health, dict) and "model_loaded" in health:
                return health
        except (httpx.HTTPError, ValueError):
            return None
        return None

    def enrichment_sources(self) -> tuple[EnrichmentSource, ...]:
        health = self._api_health()
        if health is None:
            return self._local_sources
        return tuple(source for source in ENRICHMENT_SOURCES if source in health.get("enrichment", ()))

    def status(self) -> EngineStatus:
        warnings: list[str] = []
        health = self._api_health()
        if health is not None:
            return EngineStatus(
                mode="api",
                detail=f"Connected to the PhishGuard API at {self.api_base}. "
                       + ("Scans use the server cache." if self._local_api
                          else "Offline scans stay in this process."),
                model_loaded=bool(health["model_loaded"]),
                feature_count=health.get("features", 0),
                api_base=self.api_base,
            )

        if self.model is not None:
            if not self.feature_order:
                warnings.append("features.json is missing; feature order falls back "
                                "to extractor order, which may not match the model.")
            return EngineStatus(
                mode="local",
                detail="No backend reachable, so the demo is running the identical "
                       "pipeline in-process. Everything works; the server-side "
                       "cache and coalescing counters are the only things missing.",
                model_loaded=True,
                feature_count=len(self.feature_order),
                warnings=warnings,
            )

        return EngineStatus(
            mode="unavailable",
            detail="No backend is reachable and ml/model.pkl is missing. "
                   "Run `python ml/train.py` to train the ensemble, or start the "
                   "API with `python backend/main.py`.",
            warnings=["Scanning is disabled until a model exists."],
        )

    # -- scanning ---------------------------------------------------------- #

    def scan(self, url: str, refresh: bool = False, *,
             enrichment: Collection[EnrichmentSource] = ()) -> dict:
        """Scan locally or through the API with the requested enrichment."""
        started = time.perf_counter()
        if (self._local_api or enrichment) and self._api_health() is not None:
            try:
                return self._scan_via_api(url, refresh, enrichment)
            except httpx.RequestError:
                if enrichment:
                    raise RuntimeError("API connection failed during the enrichment request.") from None
                result = self._scan_locally(url, ())
                result.setdefault("warnings", []).append("API connection failed. Scanned locally.")
                return result

        if set(enrichment).difference(self._local_sources):
            raise ValueError("Requested enrichment is unavailable on this instance.")
        result = self._scan_locally(url, enrichment)
        result["response_time_ms"] = round((time.perf_counter() - started) * 1000, 2)
        return result

    def _scan_via_api(self, url: str, refresh: bool, enrichment: Collection[EnrichmentSource]) -> dict:
        response = httpx.post(
            f"{self.api_base}/scan/", json={"url": url, "enrichment": list(enrichment)},
            params={"refresh": str(refresh).lower()}, headers=self._api_headers,
            timeout=20, trust_env=False)
        if not response.is_success:
            raise ValueError(f"Scan rejected by the API (HTTP {response.status_code}).")
        payload = response.json()
        payload["_mode"] = "api"
        return payload

    def _scan_locally(self, url: str, enrichment: Collection[EnrichmentSource]) -> dict:
        from services.scanner import perform_scan
        if self.model is None:
            raise RuntimeError("No model available. Run `python ml/train.py` first.")
        payload = asyncio.run(perform_scan(
            url, model=self.model, feature_order=self.feature_order,
            executor=self._executor, enrichment=enrichment,
            threshold=self.threshold))
        payload["_mode"] = "local"
        payload["cached"] = False
        payload["coalesced"] = False
        return payload

    def scan_many(self, urls: list[str], *, enrichment: Collection[EnrichmentSource] = ()) -> list[dict]:
        """Score URLs with the same enrichment selection."""
        results = []
        for url in urls:
            try:
                results.append(self.scan(url, enrichment=enrichment))
            except Exception as exc:
                results.append({"url": url, "error": str(exc)})
        return results

    # -- observability ----------------------------------------------------- #

    def server_metrics(self) -> dict | None:
        if self._api_health() is None:
            return None
        try:
            response = httpx.get(f"{self.api_base}/metrics", headers=self._api_headers,
                                 timeout=3, trust_env=False)
            response.raise_for_status()
            return response.json()
        except Exception:
            return None

def extract_features_for(url: str) -> dict:
    """Feature vector for the Feature Explorer view. No model needed."""
    from ml.feature_extractor import extract_features
    return extract_features(url)
