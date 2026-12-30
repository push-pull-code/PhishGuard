# PhishGuard

**ML-powered phishing URL detection — a soft-voting ensemble, live threat intelligence, and an evaluation that tries hard to disprove itself.**

[![Streamlit](https://img.shields.io/badge/demo-Streamlit-ff4b4b)](docs/DEMO.md)
[![Python](https://img.shields.io/badge/python-3.12-2a78d6)](https://www.python.org/)

PhishGuard triages a URL without visiting it. The default scan uses the URL
string and local evidence. DNS, WHOIS and reputation lookups are opt-in. The
Chrome extension can inspect the active tab when the popup is opened.

| | |
|---|---|
| **Try it** | `streamlit run app/streamlit_app.py` → [Demo guide](docs/DEMO.md) |
| **Read the analysis** | [Technical report](docs/REPORT.md) — the interesting part |
| **How it fits together** | [Architecture](docs/ARCHITECTURE.md) |
| **Every feature, explained** | [Feature reference](docs/FEATURES.md) |

---

## The short version

This project measured **96.7% precision** in its first incarnation. It now
reports **85.3%**, and the lower number is the honest one.

Nothing was faked to get 96.7%. It was a real measurement of a real model — on
a protocol that quietly answered an easier question than the one deployment
asks. `ml/ablation.py` reproduces the original result from the original code
and then changes one thing at a time until the protocol matches reality:

![What the 96.7% was measuring](docs/charts/ablation_ladder.png)

| Change | Precision | What it was hiding |
|---|---|---|
| v1 as published | 0.952 | — |
| + split by registered domain | 0.918 | `evil.tk/a` in train, `evil.tk/b` in test: the model was graded on hosts it had memorised |
| + `defacement` dropped | 0.908 | Defaced pages are ordinary URLs on real sites; the string carries no signal |
| + label-noise filter | 0.924 | 31% of the corpus's "phishing" rows sit on Tranco top-100k domains |
| + real base rate | 0.845 | A 1:1 test set flatters precision; browsers do not see 50% phishing |
| + current 135 features | 0.752 | The old feature set was still reading the corpus's filing system |

That last row looks like a regression and is not. The old 36-feature extractor
parsed raw strings, and ISCX stores 92% of its *benign* rows as bare hostnames
against 52% of its malicious ones — so its host features were reading how the
corpus was collected. Deny it that by canonicalising first, and the two feature
sets rank URLs identically: **ROC AUC 0.9638 against 0.9623**. The 9-point
"advantage" was the value of the cheat.

The full argument, with every chart, every experiment and the parts that went
wrong, is in **[docs/REPORT.md](docs/REPORT.md)**.

---

## What it does

```
          ┌─────────────────────┐        ┌──────────────────────┐
  URL ───▶│  de-obfuscate       │───────▶│  135 lexical features│
          │  hex/octal IP, %xx  │        │  (no network at all) │
          └─────────────────────┘        └───────────┬──────────┘
                                                     │
                            ┌────────────────────────▼───────────────────┐
                            │  soft-voting ensemble        weights 5:2:1 │
                            │  XGBoost · Random Forest · SVM (Nyström)   │
                            └────────────────────────┬───────────────────┘
                                                     │  p(malicious)
   ┌─────────────────────────────────────────────────▼──────────────────┐
   │  run concurrently, each on its own timeout budget, each optional   │
   │                                                                    │
   │   VirusTotal    URLhaus    PhishTank    WHOIS    DNS    typosquat  │
   │     4.5s          4.5s        4.5s       3.0s    2.5s     1.0s     │
   └─────────────────────────────────────────────────┬──────────────────┘
                                                     │
                                    ┌────────────────▼────────────────┐
                                    │  blended score 0–100            │
                                    │  safe ≤35 · suspicious ≤65 ·    │
                                    │  malicious >65                  │
                                    └─────────────────────────────────┘
```

Every external lookup can fail or time out without failing the scan. A verdict
that arrives in 200ms without WHOIS beats a complete one that arrives after the
user has already clicked.

**Three interfaces, one pipeline.** The Streamlit demo, the FastAPI service and
the Chrome extension all call the same `backend/services/scanner.py`. Two copies
of scoring logic would drift, and the version a visitor clicks would stop
matching the version the tests cover.

---

## Results

These are historical results for the model and corpus from revision
`2b2b6b0`. The raw data and trained weights are excluded from new checkouts.
See [Data and models](docs/DATA_AND_MODELS.md) for provenance and local setup.

Measured on a **grouped split** — no registered domain appears in both halves,
so every test URL is on a host the model has never seen. That is the situation
the extension is actually in: a phishing domain registered an hour ago.

| | Precision | Recall | F1 | ROC AUC | False-positive rate |
|---|---|---|---|---|---|
| **Ensemble @ 0.60** (shipped) | **0.853** | 0.738 | **0.791** | 0.963 | **0.030** |
| Ensemble @ 0.50 (default) | 0.781 | 0.791 | 0.786 | 0.963 | 0.052 |
| XGBoost alone | 0.752 | 0.819 | 0.784 | 0.962 | 0.063 |
| Random Forest alone | 0.834 | 0.681 | 0.750 | 0.955 | 0.032 |
| SVM alone | 0.782 | 0.515 | 0.621 | 0.915 | 0.034 |

**0.60 is chosen, not assumed.** The product's binding requirement is a
false-positive ceiling of 5% — a blocker that flags a real bank login gets
uninstalled, and an uninstalled blocker has a recall of zero. `select_operating_threshold`
picks the best-F1 point that clears that ceiling; 0.5 does not clear it.

![Threshold sweep](docs/charts/threshold_sweep.png)

<table>
<tr>
<td><img src="docs/charts/split_comparison.png" alt="Grouped vs random split"></td>
<td><img src="docs/charts/model_comparison.png" alt="Ensemble members compared"></td>
</tr>
<tr>
<td><img src="docs/charts/confusion_matrix.png" alt="Confusion matrix"></td>
<td><img src="docs/charts/holdout_comparison.png" alt="Curated holdout"></td>
</tr>
</table>

### The corpus

482,735 URLs · 255,835 distinct registered domains · 4 negatives per positive

![Dataset composition](docs/charts/dataset_composition.png)

| Source | Rows | Role |
|---|---|---|
| ISCX-URL-2016 | 324,960 | Bulk of both classes. Dated, and its phishing class needed filtering |
| Tranco Top-1M | 142,576 | Legitimate domains; paths synthesised, which is itself a hazard ([why](docs/REPORT.md)) |
| URLhaus | 13,791 | Live malware distribution |
| PhishTank | 1,108 | Verified phishing |
| OpenPhish | 300 | Live phishing feed |

### Where it still fails

The curated 70-URL holdout contains URLs no corpus contributed. The model alone
gets 71% accuracy on it; the full pipeline, with typosquat detection and the
forensic penalties, gets 81%. Both numbers are far below the corpus score, and
that distance is the most useful thing in this repository —
[the report says why](docs/REPORT.md).

---

## Quick start

```bash
git clone https://github.com/push-pull-code/PhishGuard.git
cd PhishGuard
pip install -r requirements.txt
```

**The demo** runs offline. A fresh checkout can show heuristic evidence,
feature exploration and the historical report. Install a verified local model
for ML scores.

```bash
streamlit run app/streamlit_app.py --server.address 127.0.0.1
```

**With the API**, to see the server-side cache and request coalescing live:

```bash
python backend/main.py                      # terminal 1, http://127.0.0.1:8000
streamlit run app/streamlit_app.py --server.address 127.0.0.1
```

Run an offline scan against the API:

```bash
curl --json '{"url":"https://example.org/account"}' http://127.0.0.1:8000/scan/
```

Use `backend/.env.example` for optional configuration. An external source must
be enabled on the server and selected in the scan request or demo. DNS receives
the hostname, WHOIS receives the registered domain and selected reputation
providers can receive eligible URLs. The scanner skips reputation lookups for
URLs with user information, queries or fragments, and skips external
enrichment for non-public hosts.

**The extension:** `chrome://extensions` → Developer mode → *Load unpacked* →
select `extension/`. It needs the API running on `localhost:8000`.

**The tests:**

```bash
python -m pip install pytest
python -m pytest
node --test tests/test_extension.cjs
```

### Retraining

Use [Data and models](docs/DATA_AND_MODELS.md) to prepare authorized input
snapshots and train a local model. `python ml/bench_latency.py` benchmarks
local inference when a verified model is installed.

---

## Deploying the demo

Run `app/streamlit_app.py` with the root `requirements.txt`. A managed
deployment starts in heuristic mode until its operator supplies a verified
model with deployment rights. [Deployment notes](docs/DEMO.md#deploying-to-streamlit-cloud)

---

## Repository map

```
app/            Streamlit demo — six views, runs with or without the backend
  engine.py       API mode / local mode, one interface
  views/          scan · batch · features · report · performance · about
backend/
  main.py         FastAPI app; model loaded once in the lifespan
  routes/scan.py  HTTP concerns only
  services/
    scanner.py      the pipeline itself — shared by the API and the demo
    cache.py        LRU + TTL, and the in-flight registry that kills stampedes
    domain_intel.py WHOIS, async DNS, three typosquat mechanisms
    threat_intel.py VirusTotal · URLhaus · PhishTank, one pooled client
ml/
  feature_extractor.py  135 features; FEATURE_NAMES is the single source of truth
  train.py              corpora → filtering → grouped split → ensemble → metrics
  ablation.py           reproduces the old 96.7% and dismantles it
  leak_probe.py         decomposes what the old feature set was reading
  baseline_v1.py        the frozen 36-feature extractor, for that reproduction
  bench_latency.py      offline / cached / cold-with-network, measured
  evaluate.py           every chart in these docs
extension/      MV3 service worker with an in-memory URL cache
tests/          Python tests and browser service worker contract tests
docs/           report, architecture, features, design, PRD, roadmap
```

---

## Documentation

| Document | What is in it |
|---|---|
| [REPORT.md](docs/REPORT.md) | **Start here.** Methodology, results, the three bugs that mattered, what is still wrong |
| [ARCHITECTURE.md](docs/ARCHITECTURE.md) | Request lifecycle, caching layers, concurrency, failure behaviour |
| [FEATURES.md](docs/FEATURES.md) | All 135 features by group, generated from the extractor itself |
| [DEMO.md](docs/DEMO.md) | Running the Streamlit app, a tour of each view, deployment |
| [DESIGN.md](docs/DESIGN.md) | The palette and chart rules shared by the docs, the app and the extension |
| [PRD.md](docs/PRD.md) | What this is supposed to do, and the acceptance criteria |
| [ROADMAP.md](docs/ROADMAP.md) | Done, next, and the limitations that are properties of the approach |

---

## Claims, and where to check them

Every figure this project is described with, and the file that produces it. No
claim here rests on a number you cannot regenerate.

| Claim | Where it lives | Status |
|---|---|---|
| Soft-voting ensemble: XGBoost + Random Forest + SVM | `build_ensemble` in [ml/train.py](ml/train.py) | Exact. Weights 5:2:1, measured — [why](docs/REPORT.md#4-measuring-it-properly) |
| 400K+ URLs | `metrics.json → dataset.total_urls` | **482,735**, across five corpora |
| 36 URL-based features | [ml/baseline_v1.py](ml/baseline_v1.py) — the frozen v1 extractor | Exactly 36. **The current extractor has 135** |
| 96.7% precision / 96.7% F1 | [ml/model_report.json](ml/model_report.json) | Real, and real about a 1:1 random split. Reproduced at 95.2% by [ml/ablation.py](ml/ablation.py); the grouped-split figure is **85.3%** |
| FastAPI, async DNS · WHOIS · VirusTotal · URLhaus · PhishTank | [backend/](backend/) | All five, each concurrent and each optional |
| ~400ms average response | [ml/bench_latency.py](ml/bench_latency.py) | **Not confirmed here.** Offline pipeline is 37ms; a cache hit is <0.1ms; a cold scan with every feed unreachable is 2.5s of timeouts. A representative figure needs working credentials — [detail](docs/REPORT.md#10-performance) |
| URL-scoped caching and in-flight deduplication | [extension/background.js](extension/background.js), [backend/services/cache.py](backend/services/cache.py) | In-memory caches in the extension worker and API |

The two rows that do not simply say "yes" are the interesting ones, and
[the report](docs/REPORT.md) is mostly about the second of them.

---

## Honest limitations

- **Cannot detect a compromised legitimate site.** The URL is genuine; only the
  content changed. That is what the reputation feeds are for.
- **Cannot see past a shortener.** The destination is not in the string.
  `is_shortener` flags it; resolving it would mean fetching it.
- **The phishing class is 2016-era.** ISCX's age is the binding constraint on
  everything, and it is the top item on the [roadmap](docs/ROADMAP.md).
- **Caches are per-process.** Correct for a single instance, wrong behind a load
  balancer, where this becomes Redis.
- **The 70-URL holdout is small.** It is indicative, not conclusive.

---

## License

Code licensing and third-party redistribution rights are under review.
See [Data and models](docs/DATA_AND_MODELS.md).
