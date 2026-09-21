# Architecture

[← README](../README.md) · [Technical report](REPORT.md) · [Feature reference](FEATURES.md) · [Demo guide](DEMO.md)

---

## The constraint that shapes everything

PhishGuard has to answer *"is this URL trying to steal something?"* **before the
browser loads the page**. Fetching the page to analyse it would mean visiting
it, which is the thing we are trying to avoid.

That single constraint explains most of the design:

- The model reads **only the URL string** — 135 lexical features, no page content,
  no screenshots, no DOM.
- Live signals that *can* be gathered without visiting the site (DNS, WHOIS,
  reputation feeds) are layered on afterwards, in parallel, each with a timeout.
- Every one of those layers is allowed to fail. A verdict from the model alone
  is a complete verdict; the rest sharpen it.

---

## Components

```
┌──────────────────────┐     ┌──────────────────────┐
│  Chrome extension    │     │  Streamlit demo      │
│  (Manifest V3)       │     │  app/                │
│                      │     │                      │
│  • IndexedDB cache   │     │  • API mode  ────────┼──┐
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
POST /scan/  {"url": "http://paypal.com.verify-login.cf/webscr"}
  │
  ├─ 1. cache_key = registered_domain(url)          → "verify-login.cf"
  │
  ├─ 2. LRU cache lookup ──────────── HIT ─────────→ return (≈1 ms)
  │                                   MISS
  ├─ 3. in-flight registry ────── already running ─→ await that task
  │                                   not running
  │                                        │
  │     ┌──────────────────────────────────┘
  │     ▼
  │   4. decode_obfuscation()     percent-encoding, @-trick, hex/octal IP
  │   5. canonicalize()           guarantee a scheme so urlparse works
  │   6. extract_features()       135 numbers          ≈0.1 ms
  │   7. model.predict_proba()    soft-vote ensemble   ≈40 ms
  │
  │   8. asyncio.gather(  ← all four concurrently, each with its own budget
  │        run_threat_intel()   VirusTotal ∥ URLhaus ∥ PhishTank   4.5 s
  │        get_whois_info()     thread pool (blocking library)     3.0 s
  │        get_dns_records()    dnspython async resolver           2.5 s
  │        detect_typosquatting()  thread pool                     1.0 s
  │      )
  │
  │   9. combine_final_score()   weighted blend → 0–100 + reasons
  │
  ├─ 10. write to LRU cache
  └─ 11. record latency, append to history, respond
```

Step 7 costs ~40 ms. Step 8 costs hundreds. **That ratio is the entire
justification for the caching layers** — optimising the ensemble would buy
single-digit milliseconds; not making the network calls at all buys hundreds.

---

## Ordering: cache, then coalescing

The order in step 2–3 is load-bearing.

- The **cache** answers requests that arrive *after* a scan finished.
- **Coalescing** answers requests that arrive *while* a scan is still running.

Checking coalescing first would make every caller in a stampede wait on a live
scan whose answer was already sitting in the cache.

### Why a cache alone is not enough

The classic cache stampede: cold cache, ten tabs open the same domain at once.
All ten miss, all ten fire a full WHOIS + DNS + three-feed lookup, all ten write
the same result. The in-flight registry keys on the same domain the cache does,
so the first caller creates the task and the other nine `await` it.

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

### Why the cache key is the registered domain

Keying on the full URL sounds safer, but a user browsing one site produces a new
key on every page and the hit rate collapses toward zero. The expensive half of
a scan — domain age, DNS records, reputation — is identical for every URL on a
host, so that is the correct granularity. The model score is per-URL and costs
0.1 ms to recompute, so it is not the part worth caching.

---

## Three caching layers

| Layer | Where | Solves | Lifetime |
|---|---|---|---|
| **IndexedDB** | Extension service worker | Re-opening the popup on a site already scanned | Survives browser restart; 1 h TTL, 500-entry LRU |
| **In-flight dedup** | Extension **and** API | Concurrent duplicate requests | Process lifetime |
| **LRU + TTL** | FastAPI process | Any user hitting a domain someone already scanned | 1 h TTL, 2048-entry LRU |

**IndexedDB rather than `chrome.storage.local`**: `storage.local` serialises the
whole value on every write, caps at ~10 MB, and has no indexes — so "evict the
oldest entries" means reading every record back. IndexedDB gives a keyed store
with an index on insertion time, which is what an LRU actually needs.

**The service worker owns all of it, not the popup.** A Chrome popup is
destroyed the moment it loses focus: a scan started there is cancelled when the
user clicks away, and a cache it holds is empty on every open.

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
    except Exception as exc:
        return {**fallback, "error": str(exc)}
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
| VirusTotal / URLhaus / PhishTank | `httpx.AsyncClient`, one pooled instance | Event-loop native. A fresh client per call meant a new TLS handshake — 150–300 ms of pure setup per feed, per scan |
| DNS | `dns.asyncresolver` | Natively async; A, MX and NS resolve concurrently on the loop |
| WHOIS | `ThreadPoolExecutor(max_workers=16)` | No async WHOIS library worth using. **Bounded** — an unbounded pool lets a burst open hundreds of WHOIS sockets and get the host rate-limited |
| Typosquatting | Same thread pool | CPU-bound; keeps the loop free |
| Model inference | Inline | ~40 ms, not worth the hand-off |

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

Bands: `0–35 safe`, `36–65 suspicious`, `66–100 malicious`.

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
| [`extension/background.js`](../extension/background.js) | IndexedDB cache, dedup, API calls, badge |
| [`extension/popup.js`](../extension/popup.js) | Presentation only |
| [`app/`](../app/) | Streamlit demo — see [DEMO.md](DEMO.md) |

---

## API

| Endpoint | Purpose |
|---|---|
| `POST /scan/` | Scan one URL. `?refresh=true` bypasses the cache |
| `POST /scan/batch` | Up to 20 URLs concurrently |
| `GET /scan/history` | Recent scans (in-memory ring buffer) |
| `POST /scan/cache/clear` | Empty the LRU cache |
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

`app.state.scan_history` is an in-memory ring buffer and is lost on restart. It
exists to drive the demo, not as a datastore.

---

## Related

- [README](../README.md) — setup and quickstart
- [REPORT.md](REPORT.md) — methodology, results, and the bugs this design fixed
- [FEATURES.md](FEATURES.md) — all 135 features
- [DEMO.md](DEMO.md) — running the Streamlit demo
