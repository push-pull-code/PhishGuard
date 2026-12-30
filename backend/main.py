"""PhishGuard FastAPI application.

Start with:
    uvicorn backend.main:app --reload      (from the project root)
    python backend/main.py                 (equivalent, for convenience)
"""

from __future__ import annotations

import json
import logging
import os
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager

import joblib
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse
from starlette.middleware.trustedhost import TrustedHostMiddleware

_BACKEND_DIR = os.path.dirname(os.path.abspath(__file__))
_PROJECT_ROOT = os.path.dirname(_BACKEND_DIR)
for path in (_PROJECT_ROOT, _BACKEND_DIR):
    if path not in sys.path:
        sys.path.insert(0, path)

from dotenv import load_dotenv  # noqa: E402

# The README has always told people to put their API keys in backend/.env, but
# nothing ever read that file, so VirusTotal was silently disabled for every
# user who followed the instructions.
load_dotenv(os.path.join(_BACKEND_DIR, ".env"))

from routes import health, scan  # noqa: E402
from routes.access import has_api_token, is_loopback  # noqa: E402
from services.cache import InFlightRegistry, LatencyRecorder, LRUCache  # noqa: E402
from services.scanner import DEFAULT_THRESHOLD, configured_enrichment  # noqa: E402

logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO"),
    format="%(asctime)s | %(levelname)-7s | %(name)-24s | %(message)s",
)
logger = logging.getLogger("phishguard")
# HTTPX's INFO messages can contain encoded URLs sent to providers.
logging.getLogger("httpx").setLevel(logging.WARNING)

MODEL_PATH = os.path.join(_PROJECT_ROOT, "ml", "model.pkl")
FEATURES_PATH = os.path.join(_PROJECT_ROOT, "ml", "features.json")
METRICS_PATH = os.path.join(_PROJECT_ROOT, "ml", "artifacts", "metrics.json")

CACHE_MAXSIZE = int(os.environ.get("CACHE_MAXSIZE", "2048"))
CACHE_TTL_SECONDS = float(os.environ.get("CACHE_TTL_SECONDS", "3600"))


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Load the model once and share it, plus the cache and the thread pool.

    Replaces the deprecated `@app.on_event("startup")` hooks. Loading the
    ensemble takes a second or two and allocates a few hundred MB; doing it per
    request would make the latency target unreachable.
    """
    app.state.started_at = time.time()
    app.state.api_token = os.environ.get("PHISHGUARD_API_TOKEN", "").strip()
    app.state.enabled_enrichment = configured_enrichment()

    if os.path.isfile(MODEL_PATH):
        app.state.model = joblib.load(MODEL_PATH)
        logger.info("Model loaded from %s (%s)", MODEL_PATH,
                    type(app.state.model).__name__)
    else:
        app.state.model = None
        logger.warning("model.pkl not found at %s - /scan will score 0.0 from the "
                       "model and rely on threat intel only. Run `python ml/train.py`.",
                       MODEL_PATH)

    if os.path.isfile(FEATURES_PATH):
        with open(FEATURES_PATH, encoding="utf-8") as fh:
            contract = json.load(fh)
        app.state.feature_order = contract.get("features", [])
        # Fitted with the model, not a constant here: see select_operating_threshold
        # in ml/train.py. A hardcoded 0.5 beside a model chosen for 0.6 would
        # serve a different verdict than the one the published metrics describe.
        app.state.threshold = float(
            contract.get("operating_threshold", DEFAULT_THRESHOLD))
        logger.info("Feature order loaded (%d features), threshold %.2f",
                    len(app.state.feature_order), app.state.threshold)
    else:
        app.state.feature_order = []
        app.state.threshold = DEFAULT_THRESHOLD
        logger.warning("features.json not found - feature alignment disabled")

    app.state.model_metrics = {}
    if os.path.isfile(METRICS_PATH):
        try:
            with open(METRICS_PATH, encoding="utf-8") as fh:
                app.state.model_metrics = json.load(fh)
        except Exception as exc:
            logger.warning("Could not read metrics.json: %s", exc)

    app.state.scan_cache = LRUCache(maxsize=CACHE_MAXSIZE, ttl_seconds=CACHE_TTL_SECONDS)
    app.state.in_flight = InFlightRegistry()
    app.state.latency = LatencyRecorder(window=500)
    # WHOIS is blocking and has no async client worth using, so it gets a
    # bounded pool. Bounded, because an unbounded default pool lets a burst of
    # scans open hundreds of WHOIS sockets at once and get the host rate-limited.
    app.state.executor = ThreadPoolExecutor(max_workers=16, thread_name_prefix="phishguard")

    logger.info("PhishGuard ready - cache maxsize=%d ttl=%.0fs",
                CACHE_MAXSIZE, CACHE_TTL_SECONDS)
    try:
        yield
    finally:
        app.state.executor.shutdown(wait=False, cancel_futures=True)
        logger.info("PhishGuard shut down cleanly")


app = FastAPI(
    title="PhishGuard API",
    description="Real-time phishing URL detection: a 135-feature soft-voting "
                "ensemble (XGBoost + Random Forest + SVM) blended with live "
                "DNS, WHOIS, VirusTotal, URLhaus and PhishTank intelligence.",
    version="2.0.0",
    lifespan=lifespan,
)

def _configured_list(name: str) -> list[str]:
    return [value.strip() for value in os.environ.get(name, "").split(",") if value.strip()]


_LOCAL_HOSTS = ["localhost", "127.0.0.1"]
_ALLOWED_HOSTS = _configured_list("ALLOWED_HOSTS")
_ALLOWED_ORIGINS = _configured_list("ALLOWED_ORIGINS")
if any("*" in value for value in _ALLOWED_HOSTS + _ALLOWED_ORIGINS):
    raise ValueError("ALLOWED_HOSTS and ALLOWED_ORIGINS must list explicit values")

app.add_middleware(TrustedHostMiddleware, allowed_hosts=_LOCAL_HOSTS + _ALLOWED_HOSTS,
                   www_redirect=False)
app.add_middleware(
    CORSMiddleware,
    allow_origins=_ALLOWED_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
    expose_headers=["X-Response-Time-Ms", "X-Cache"],
)

@app.middleware("http")
async def timing_middleware(request: Request, call_next):
    local = is_loopback(request) and request.url.hostname in _LOCAL_HOSTS
    if request.method != "OPTIONS" and (request.app.state.api_token or not local):
        if not has_api_token(request):
            return JSONResponse({"detail": "Authentication required"}, status_code=401,
                                headers={"WWW-Authenticate": "Bearer"})
    start = time.perf_counter()
    response = await call_next(request)
    elapsed_ms = (time.perf_counter() - start) * 1000.0
    response.headers["X-Response-Time-Ms"] = f"{elapsed_ms:.2f}"
    return response


app.include_router(health.router)
app.include_router(scan.router)


@app.get("/metrics", tags=["Observability"])
async def metrics(request: Request) -> JSONResponse:
    """Cache, coalescing and latency counters.

    Exposed as an endpoint rather than a log line because the Streamlit demo
    reads it live to show the cache filling up, which is the only way to make
    a cache visible to someone watching a demo.
    """
    state = request.app.state
    return JSONResponse({
        "uptime_seconds": round(time.time() - state.started_at, 1),
        "model_loaded": state.model is not None,
        "model_type": type(state.model).__name__ if state.model else None,
        "feature_count": len(state.feature_order),
        "decision_threshold": getattr(state, "threshold", DEFAULT_THRESHOLD),
        "cache": state.scan_cache.stats,
        "in_flight": state.in_flight.stats,
        "latency": state.latency.stats,
    })


@app.get("/model-info", tags=["Observability"])
async def model_info(request: Request) -> JSONResponse:
    """Offline evaluation results, straight from the last training run."""
    state = request.app.state
    stored = state.model_metrics
    if not stored:
        return JSONResponse({"available": False,
                             "note": "Run `python ml/train.py` to generate metrics.json"})
    return JSONResponse({
        "available": True,
        "generated_at": stored.get("generated_at"),
        "dataset": stored.get("dataset"),
        "ensemble": stored.get("ensemble"),
        "per_model": {k: {m: v[m] for m in
                          ("accuracy", "precision", "recall", "f1", "roc_auc")}
                      for k, v in stored.get("per_model", {}).items()},
        "per_category_recall": stored.get("per_category_recall"),
        "feature_count": stored.get("features", {}).get("count"),
    })


# The backend used to serve two of its own dashboards (a Vite/React app and a
# vanilla-JS one). Both were removed: the Streamlit app in `app/` is now the
# single UI, so this process is purely an API and `/` is a signpost.
_LANDING = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<title>PhishGuard API</title><meta name="viewport" content="width=device-width,initial-scale=1">
<style>
 :root{color-scheme:light dark}
 body{font:16px/1.6 system-ui,-apple-system,"Segoe UI",sans-serif;
      max-width:44rem;margin:12vh auto;padding:0 1.5rem;
      background:#fcfcfb;color:#0b0b0b}
 @media(prefers-color-scheme:dark){body{background:#1a1a19;color:#f5f5f2}}
 h1{font-size:1.6rem;margin:0 0 .2rem} p{color:#6b6a66}
 ul{list-style:none;padding:0} li{margin:.55rem 0}
 a{color:#2a78d6;text-decoration:none} a:hover{text-decoration:underline}
 code{background:rgba(128,128,128,.16);padding:.12em .4em;border-radius:4px;font-size:.9em}
</style></head><body>
<h1>&#128737; PhishGuard API</h1>
<p>This process serves the API only. The user interface is the Streamlit app.</p>
<ul>
  <li><a href="/docs">Interactive API docs</a> &mdash; OpenAPI / Swagger</li>
  <li><a href="/health/">/health/</a> &mdash; readiness</li>
  <li><a href="/metrics">/metrics</a> &mdash; cache, coalescing and latency counters</li>
  <li><a href="/model-info">/model-info</a> &mdash; offline evaluation results</li>
</ul>
<p>Start the UI with <code>streamlit run app/streamlit_app.py</code>, or load the
Chrome extension from <code>extension/</code>.</p>
<p><a href="https://github.com/push-pull-code/PhishGuard">Source on GitHub</a></p>
</body></html>"""


@app.get("/", response_class=HTMLResponse, tags=["Meta"])
async def root() -> str:
    return _LANDING


if __name__ == "__main__":
    import uvicorn
    host = os.environ.get("HOST", "127.0.0.1")
    if host not in _LOCAL_HOSTS and not os.environ.get("PHISHGUARD_API_TOKEN", "").strip():
        raise SystemExit("Set PHISHGUARD_API_TOKEN before binding to a non-loopback address.")
    uvicorn.run(app, host=host, port=int(os.environ.get("PORT", "8000")),
                proxy_headers=False, access_log=False)
