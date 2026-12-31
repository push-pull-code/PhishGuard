# Architecture

[← README](../README.md) · [Technical report](REPORT.md) · [Feature reference](FEATURES.md) · [Demo guide](DEMO.md)

---

## The constraint that shapes everything

PhishGuard scores URL strings without visiting the destination. The model
uses 135 lexical features. DNS, WHOIS and reputation are optional sources
with explicit selection and independent time budgets. The Chrome extension
scans the active tab when its popup opens.

---

## Components

```
┌──────────────────────┐     ┌──────────────────────┐
│  Chrome extension    │     │  Streamlit demo      │
│  (Manifest V3)       │     │  app/                │
│                      │     │                      │
│  • in-memory cache   │     │  • API mode  ────────┼──┐
│  • in-flight dedup   │     │  • local mode ───────┼─┐│
│  • popup UI          │     │    (in-process)      │ ││
└───────────┬──────────┘     └──────────────────────┘ ││
            │ HTTP                                     ││
            ▼                                          ▼│
┌───────────────────────────────────────────────────────┴──┐
│  FastAPI backend — backend/                              │
│                                                          │
│  routes/scan.py    HTTP: validation, cache, coalescing   │
│  services/                                               │
│    cache.py        LRU + TTL, in-flight registry         │
│    scanner.py      ◀── the pipeline (shared)             │
│    domain_intel.py WHOIS · async DNS · typosquatting     │
│    threat_intel.py VirusTotal · URLhaus · PhishTank      │
└────────────────────────────┬─────────────────────────────┘
                             │
                             ▼
┌──────────────────────────────────────────────────────────┐
│  ml/                                                     │
│    feature_extractor.py   135 features, no network       │
│    estimators.py          SubsampledClassifier           │
│    train.py               pipeline → model.pkl           │
│    evaluate.py            → docs/charts/*.png            │
└──────────────────────────────────────────────────────────┘
```

**`services/scanner.py` is deliberately framework-free.** The API serves it over
HTTP; the Streamlit demo imports and calls it directly when no backend is
reachable. One implementation, so the demo cannot drift from the API — and so
the demo deploys to Streamlit Cloud as a single self-contained app with nothing
to connect to.

---

## A request, end to end

```
POST /scan/  {"url": "https://example.org/account"}
  │
  ├─ 1. validate input and key by (exact URL, requested sources)
  │
  ├─ 2. LRU cache lookup ──────────── HIT ─────────→ return (≈1 ms)
  │                                   MISS
  ├─ 3. in-flight registry ────── already running ─→ await that task
  │                                   not running
  │                                        │
  │     ┌──────────────────────────────────┘
  │     ▼
  │   4. detect obfuscation and normalize the host
  │   5. extract lexical features and local typosquatting evidence
  │   6. run verified local model inference if available
  │
  │   7. optional enrichment (selected lookups only)
  │        run_threat_intel()   VirusTotal ∥ URLhaus ∥ PhishTank   4.5 s
  │        get_whois_info()     thread pool (blocking library)     3.0 s
  │        get_dns_records()    dnspython async resolver           2.5 s
  │
  │   8. combine available evidence into a verdict
  │
  └─ 9. cache in memory, record aggregate latency and respond
```

The default request has no enrichment. The API has no raw scan-history
endpoint. A missing or unusable model yields an indeterminate result when
the available evidence is insufficient.

---

## Ordering: cache, then coalescing

The order in step 2–3 is load-bearing.

- The **cache** answers requests that arrive *after* a scan finished.
- **Coalescing** answers requests that arrive *while* a scan is still running.

Checking coalescing first would make every caller in a stampede wait on a live
scan whose answer was already sitting in the cache.

### Why a cache alone is not enough

A cold cache can receive multiple requests for one URL before any scan
finishes. The first caller registers a task and the rest await it. Tasks
own their entries and clean up when they finish, including after a caller
disconnects.

```python
async with self._lock:
    existing = self._in_flight.get(key)
    if existing is not None:
        self.coalesced += 1
        task, coalesced = existing, True      # join the running scan
    else:
        task = asyncio.create_task(factory())  # start one
        self._in_flight[key] = task
```

Cleanup happens in a `finally`, so a scan that raises cannot wedge the key —
without that, one exception would make every later request for that domain
await a task that had already finished.

### Cache key scope

Whole verdicts include path and query evidence, provider results and the
original input. The extension keys by exact URL. The API adds the requested
source set so offline and enriched results have distinct entries. A clear
operation prevents previous in-flight work from refilling the cache.

---

## Three caching layers

| Layer | Where | Solves | Lifetime |
|---|---|---|---|
| **In-memory LRU** | Extension service worker | Re-opening the popup on a URL already scanned | Worker lifetime, up to 1 h and 500 entries |
| **In-flight dedup** | Extension **and** API | Concurrent duplicate requests | Process lifetime |
| **LRU + TTL** | FastAPI process | Repeat request for the same URL and selected sources | 1 h TTL and 2048 entries by default |

The extension worker removes the legacy IndexedDB scan cache when it starts.
Closing the popup can leave work in the active worker. The in-memory cache
is discarded when the worker stops.

---

## Failure behaviour

Every external call sits behind `_with_budget`, which converts a timeout or an
exception into a degraded result rather than a failed scan:

```python
async def _with_budget(awaitable, budget, fallback, label):
    try:
        return await asyncio.wait_for(awaitable, timeout=budget)
    except asyncio.TimeoutError:
        return {**fallback, "error": f"timed out after {budget}s"}
    except Exception:
        return {**fallback, "error": "lookup_failed"}
```

The scoring rule that makes this safe: **reputation feeds are evidence of guilt
only.** A URL absent from every feed is *unknown*, not innocent — most phishing
URLs are hours old and have never been reported anywhere. So:

- A clean feed contributes **zero**, never a negative.
- A feed that is down is **dropped from the weighted sum entirely**, and the
  remaining weights are renormalised.

A rate-limited VirusTotal must never be read as "this URL is clean".

---

## Concurrency model

| Work | Mechanism | Why |
|---|---|---|
| VirusTotal / URLhaus / PhishTank | An async HTTP client scoped to the scan | Concurrent provider requests, with redirects and environment proxies disabled |
| DNS | `dns.asyncresolver` | Natively async; A, MX and NS resolve concurrently on the loop |
| WHOIS | `ThreadPoolExecutor(max_workers=16)` | No async WHOIS library worth using. **Bounded** — an unbounded pool lets a burst open hundreds of WHOIS sockets and get the host rate-limited |
| Typosquatting | Local lookup | Uses a bounded brand index |
| Model inference | Worker thread | Keeps the asyncio loop available to handle requests |

The API limits active and pending distinct scans. Saturated single-scan
requests return `503`.

---

## Scoring

```
base = Σ(weight_i × signal_i) / Σ(weight_i)        over AVAILABLE sources only
score = clamp(0, 100, round((base + forensic_penalty) × 100))
```

| Source | Weight |
|---|---|
| ML ensemble | 0.45 |
| VirusTotal | 0.25 |
| URLhaus | 0.20 |
| PhishTank | 0.10 |

Forensic penalties are **additive on top of** the normalised base, because they
are independent corroborating evidence rather than another opinion about the
same question:

| Finding | Penalty |
|---|---|
| Typosquat, edit distance 1 | +0.30 |
| Typosquat, edit distance 2 | +0.18 |
| Domain < 30 days old | +0.25 |
| Domain < 180 days old | +0.12 |
| No MX on a domain < 1 year old | +0.07 |

With a model score, the bands are `0–35 safe`, `36–65 suspicious` and
`66–100 malicious`. The lowest band becomes `indeterminate` when the model
is unavailable. The API includes the model status independently of the
combined verdict.

VirusTotal's ratio is scaled by ×10 before saturating, so one engine out of ~90
is treated as noise while ~10% agreement saturates the signal.

---

## Typosquatting: three mechanisms

One is not enough, because the attacks are structurally different.

| Mechanism | Catches | Why edit distance alone fails |
|---|---|---|
| **Edit distance** (length-bucketed) | `faceboook.com` | — |
| **Homoglyph normalisation** | `arnazon.com`, `paypa1.com`, `micros0ft.com` | `arnazon` is 2 edits from `amazon`, same as two random typos — but `rn` and `m` are visually near-identical, which is the whole attack |
| **Combosquatting** | `netflix-support.tk`, `paypal-verify-account.com` | The brand is spelled *perfectly*, so distance against the whole label is large and meaningless |

**Performance**: Levenshtein distance can never be less than the difference in
string lengths, so a candidate whose label differs in length by more than the
threshold can never match. Bucketing the 10,000-brand index by label length
turns a 10,000-comparison scan into roughly 400 — **0.29 ms cold**, and the
result is `lru_cache`d.

**False positives are the thing being guarded against.** A missed typosquat
still has the model and three feeds behind it; a false positive tells a user
their bank's real website is impersonating their bank. Hence: exact brand
matches short-circuit, labels under 5 characters are never compared (at that
length almost everything is within 2 edits of something), and the homoglyph
check has a length floor because `corn` normalises to `com`, which is a real
Tranco label.

---

## Module map

| Path | Responsibility |
|---|---|
| [`ml/feature_extractor.py`](../ml/feature_extractor.py) | 135 features; `canonicalize()`; obfuscation decoding |
| [`ml/train.py`](../ml/train.py) | Loading, labelling, sampling, grouped + random evaluation |
| [`ml/estimators.py`](../ml/estimators.py) | `SubsampledClassifier` — separate module **for pickle portability** |
| [`ml/evaluate.py`](../ml/evaluate.py) | Renders `docs/charts/*.png` |
| [`ml/palette.py`](../ml/palette.py) | One colour system for charts and the demo |
| [`backend/main.py`](../backend/main.py) | App, lifespan, CORS, `/metrics`, `/model-info` |
| [`backend/routes/scan.py`](../backend/routes/scan.py) | HTTP layer only |
| [`backend/services/scanner.py`](../backend/services/scanner.py) | **The pipeline** — framework-free |
| [`backend/services/cache.py`](../backend/services/cache.py) | `LRUCache`, `InFlightRegistry`, `LatencyRecorder` |
| [`backend/services/domain_intel.py`](../backend/services/domain_intel.py) | WHOIS, async DNS, typosquatting |
| [`backend/services/threat_intel.py`](../backend/services/threat_intel.py) | Reputation feeds + scoring |
| [`extension/background.js`](../extension/background.js) | In-memory cache, dedup, API calls, badge |
| [`extension/popup.js`](../extension/popup.js) | Presentation only |
| [`app/`](../app/) | Streamlit demo — see [DEMO.md](DEMO.md) |

---

## API

| Endpoint | Purpose |
|---|---|
| `POST /scan/` | Scan one URL, optionally with `enrichment`. `?refresh=true` bypasses the cache |
| `POST /scan/batch` | Up to 20 URLs with one optional `enrichment` selection |
| `POST /scan/cache/clear` | Empty the LRU cache using the configured bearer token |
| `GET /health/` | Readiness — reports `degraded` if the model failed to load |
| `GET /metrics` | Cache, coalescing and latency counters |
| `GET /model-info` | Offline evaluation results from the last training run |
| `GET /docs` | OpenAPI (FastAPI built-in) |

---

## Deployment notes

The caches are **per-process**, which is correct for a single instance and wrong
behind a load balancer — each worker would keep its own copy. The interfaces in
`cache.py` are deliberately small enough to back with Redis without touching the
call sites.

The launcher binds to loopback by default. For shared deployments, configure
`PHISHGUARD_API_TOKEN`, explicit `ALLOWED_HOSTS` and HTTPS at the entry point.
Set explicit `ALLOWED_ORIGINS` if a separate web origin calls the API. A configured
token is required on every API request except CORS preflight. Keep the browser
extension connected to a local API instance without a token.

---

## Related

- [README](../README.md) — setup and quickstart
- [REPORT.md](REPORT.md) — methodology, results, and the bugs this design fixed
- [FEATURES.md](FEATURES.md) — all 135 features
- [DEMO.md](DEMO.md) — running the Streamlit demo
