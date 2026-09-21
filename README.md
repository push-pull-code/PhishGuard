# PhishGuard

**ML-powered phishing URL detection — a soft-voting ensemble, live threat intelligence, and an evaluation that tries hard to disprove itself.**

[![Streamlit](https://img.shields.io/badge/demo-Streamlit-ff4b4b)](docs/DEMO.md)
[![Tests](https://img.shields.io/badge/tests-209%20passing-1baf7a)](tests/)
[![Python](https://img.shields.io/badge/python-3.12-2a78d6)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-MIT-898781)](#license)

PhishGuard scores a URL **before the browser is allowed to fetch it**. That one
constraint shapes everything: no page content, no screenshots, no redirect
following — only the URL string, plus whatever live intelligence can be
gathered about its domain inside a few hundred milliseconds.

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

**The demo, with no setup at all** — `model.pkl` ships in the repo:

```bash
streamlit run app/streamlit_app.py          # → http://localhost:8501
```

**With the API**, to see the server-side cache and request coalescing live:

```bash
cp backend/.env.example backend/.env        # optional: add a VirusTotal key
python backend/main.py                      # terminal 1 → :8000
streamlit run app/streamlit_app.py          # terminal 2 → :8501
```

**The extension:** `chrome://extensions` → Developer mode → *Load unpacked* →
select `extension/`. It needs the API running on `localhost:8000`.

**The tests:**

```bash
pytest                                      # 209 tests, no network required
```

### Retraining

```bash
python ml/download_data.py     # fetches URLhaus + OpenPhish; the rest is in-repo
python ml/train.py             # ~25 min → model.pkl, features.json, metrics.json
python ml/evaluate.py          # → docs/charts/*.png
python ml/ablation.py          # → the leakage ladder above
python ml/leak_probe.py        # → what the old feature set was really reading
python ml/bench_latency.py --network   # → measured scan latency
```

---

## Deploying the demo

The demo runs with or without a backend. Without one it imports
`services.scanner` and runs the identical pipeline in-process, which is what
makes it deployable as a single Streamlit Community Cloud app:

1. Fork this repo.
2. [share.streamlit.io](https://share.streamlit.io) → **New app** → point it at
   your fork.
3. Main file path: `app/streamlit_app.py`. Nothing else to configure —
   `requirements.txt` and `.streamlit/config.toml` are already in place.

The 60MB `model.pkl` is a plain git object, not LFS, precisely so this works.
[Deployment notes →](docs/DEMO.md#deploying-to-streamlit-cloud)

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
extension/      MV3 service worker: IndexedDB cache + in-flight dedup
tests/          209 tests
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
| MV3 extension, IndexedDB cache, in-flight dedup, server-side LRU | [extension/background.js](extension/background.js), [backend/services/cache.py](backend/services/cache.py) | All four |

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

MIT.
