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
import os
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

_APP_DIR = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_APP_DIR)
for path in (_ROOT, os.path.join(_ROOT, "backend")):
    if path not in sys.path:
        sys.path.insert(0, path)

from services.scanner import DEFAULT_THRESHOLD  # noqa: E402

MODEL_PATH = os.path.join(_ROOT, "ml", "model.pkl")
FEATURES_PATH = os.path.join(_ROOT, "ml", "features.json")
METRICS_PATH = os.path.join(_ROOT, "ml", "artifacts", "metrics.json")
DEFAULT_API = os.environ.get("PHISHGUARD_API", "http://localhost:8000")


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

    def api_reachable(self, timeout: float = 1.2) -> bool:
        if not (self.api_base and self.prefer_api):
            return False
        try:
            import requests
            response = requests.get(f"{self.api_base}/health/", timeout=timeout)
            return response.status_code == 200
        except Exception:
            return False

    def status(self) -> EngineStatus:
        warnings: list[str] = []
        if self.api_reachable():
            return EngineStatus(
                mode="api",
                detail=f"Connected to the PhishGuard API at {self.api_base}. "
                       f"Scans exercise the real server-side LRU cache and "
                       f"request coalescing.",
                model_loaded=True,
                feature_count=len(self.feature_order) or 135,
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

    def scan(self, url: str, refresh: bool = False, skip_network: bool = False) -> dict:
        """Scan one URL through whichever mode is available."""
        started = time.perf_counter()
        if self.api_reachable():
            try:
                return self._scan_via_api(url, refresh)
            except Exception as exc:
                # Fall through to local rather than failing the demo outright.
                result = self._scan_locally(url, skip_network)
                result.setdefault("warnings", []).append(
                    f"API call failed ({exc}); scanned locally instead.")
                return result

        result = self._scan_locally(url, skip_network)
        result["response_time_ms"] = round((time.perf_counter() - started) * 1000, 2)
        return result

    def _scan_via_api(self, url: str, refresh: bool) -> dict:
        import requests
        response = requests.post(
            f"{self.api_base}/scan/", json={"url": url},
            params={"refresh": str(refresh).lower()}, timeout=20)
        response.raise_for_status()
        payload = response.json()
        payload["_mode"] = "api"
        return payload

    def _scan_locally(self, url: str, skip_network: bool) -> dict:
        from services.scanner import perform_scan
        if self.model is None:
            raise RuntimeError("No model available. Run `python ml/train.py` first.")
        payload = asyncio.run(perform_scan(
            url, model=self.model, feature_order=self.feature_order,
            executor=self._executor, skip_network=skip_network,
            threshold=self.threshold))
        payload["_mode"] = "local"
        payload["cached"] = False
        payload["coalesced"] = False
        return payload

    def scan_many(self, urls: list[str], skip_network: bool = True) -> list[dict]:
        """Bulk scan. Network lookups are off by default so a 20-URL batch
        returns in about a second instead of about a minute."""
        results = []
        for url in urls:
            try:
                results.append(self.scan(url, skip_network=skip_network))
            except Exception as exc:
                results.append({"url": url, "error": str(exc)})
        return results

    # -- observability ----------------------------------------------------- #

    def server_metrics(self) -> dict | None:
        if not self.api_reachable():
            return None
        try:
            import requests
            response = requests.get(f"{self.api_base}/metrics", timeout=3)
            response.raise_for_status()
            return response.json()
        except Exception:
            return None

    def clear_server_cache(self) -> bool:
        if not self.api_reachable():
            return False
        try:
            import requests
            return requests.post(f"{self.api_base}/scan/cache/clear",
                                 timeout=5).status_code == 200
        except Exception:
            return False


def extract_features_for(url: str) -> dict:
    """Feature vector for the Feature Explorer view. No model needed."""
    from ml.feature_extractor import extract_features
    return extract_features(url)
