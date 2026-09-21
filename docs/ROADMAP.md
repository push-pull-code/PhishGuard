# Roadmap

[← README](../README.md) · [Requirements](PRD.md) · [Architecture](ARCHITECTURE.md) · [Technical report](REPORT.md)

---

## Done

### ML pipeline
- Loaders for ISCX-URL-2016, URLhaus, PhishTank and Tranco, each skipped
  gracefully if absent.
- **135 lexical features**, order derived from the extractor itself so
  `features.json` cannot drift from the code.
- **Soft-voting ensemble** — XGBoost + Random Forest + Nystroem-approximated SVM,
  weighted 5:2:1.
- **Grouped train/test split** by registered domain, plus a random split for
  comparability with published work. Both reported.
- **Curated real-world holdout** of URLs no corpus contributed, evaluated and
  reported separately.
- **Label-noise filter** for ISCX's contaminated phishing class.
- Threshold sweep, per-category recall, latency benchmark — all into
  `ml/artifacts/metrics.json`.
- **Operating threshold selected, not assumed** — the best-F1 point that still
  meets the 5% false-positive ceiling, written into `features.json` so the
  served verdict matches the published metrics.
- **Leakage ablation** (`ml/ablation.py`) reproducing the original 96.7% from
  the original code and dismantling it one protocol factor at a time.
- Chart generation into `docs/charts/`.
- Generated feature reference ([FEATURES.md](FEATURES.md)).

### Backend
- FastAPI with a lifespan-managed model load.
- **LRU cache with TTL**, keyed on registered domain.
- **In-flight request coalescing** — the cache-stampede fix.
- Async DNS (dnspython async resolver); WHOIS on a bounded thread pool.
- VirusTotal, URLhaus and PhishTank over one pooled `httpx.AsyncClient`.
- Three typosquat mechanisms: edit distance, homoglyph, combosquatting.
- Per-service timeout budgets; every external call optional.
- `/metrics` and `/model-info` for observability.

### Interfaces
- **Streamlit demo** with six views, running with or without a backend.
- **Chrome extension (MV3)** with an IndexedDB cache and in-flight dedup in the
  service worker.
- Test suite: feature extraction, cache, typosquatting, scoring, scanner, API,
  model artefact, and Streamlit views.

---

## Next

### Data quality — the binding constraint

Everything else is downstream of this. ISCX-URL-2016 is from 2016 and its
phishing class is 31% mislabelled (see
[REPORT.md](REPORT.md#3-the-corpus-was-lying)). The filter removes the worst of
it, but the class is still small and dated after filtering.

- [x] Ingest the **PhishTank** dump as a primary phishing source — 1,108 rows,
      now in training. Adding it re-partitioned the domain groups and moved
      XGBoost's grouped-split precision by 5 points with no change to the
      model, which is itself the evidence for the next item.
- [x] **OpenPhish** feed, fetched by `ml/download_data.py`.
- [ ] **Repeated grouped splits with a confidence interval.** Every grouped
      number in the report is a single draw, and the PhishTank result above
      shows that draw has meaningful variance. This is the most likely way the
      current report quietly misleads a reader.
- [ ] Schedule the PhishTank/OpenPhish fetch rather than committing a snapshot.
- [ ] Audit and ingest `ml/data/kaggle_url_corpus.csv` — 822k labelled URLs,
      in the repository but deliberately not trained on until its labelling has
      been checked the way ISCX's was.
- [ ] Add the **APWG** feed.
- [ ] **A held-out calibration split**, so the operating threshold is not
      selected on the data it is reported on.
- [ ] Build a **time-based split** — train on URLs reported before date *T*,
      test on ones after. Closer still to deployment than a grouped split,
      because phishing shapes drift.
- [ ] Grow the curated holdout past its current ~70 URLs and refresh it
      periodically.

### Model
- [ ] Character-level CNN or a small transformer over the raw URL, as a fourth
      ensemble member. Lexical features are hand-designed and miss patterns
      nobody thought to encode.
- [ ] Per-class calibration — the blended score assumes the model probability is
      calibrated, which is only approximately true.
- [ ] Drift monitoring: track the live feature distribution against training and
      alert when it moves.
- [ ] Quantify the label-noise filter's cost by hand-labelling a sample of what
      it removes.

### Backend
- [ ] **Redis-backed cache** so instances share one. Interfaces in `cache.py`
      are already narrow enough.
- [ ] Persist scan history — currently an in-memory ring buffer lost on restart.
- [ ] **An overall scan deadline**, shorter than the sum of the per-service
      budgets. With every feed unreachable a scan currently costs ~2.5s waiting
      out timeouts, against 37ms for the offline verdict it already has. The
      user should get the model's answer and a "sources unavailable" note long
      before that.
- [ ] Rate limiting per client.
- [ ] Negative caching for NXDOMAIN, which is currently re-resolved every time.

### Extension
- [ ] Proactive scanning on `tabs.onUpdated` rather than only on popup open.
      Needs the broader `tabs` permission — a real privacy trade to weigh.
- [ ] In-page warning banner for high-risk pages.
- [ ] User-managed allowlist.
- [ ] Ship the API base as a setting instead of hardcoded `localhost:8000`.

### Demo
- [ ] Deploy publicly on Streamlit Cloud and link it from the README.
- [ ] Show a live confusion matrix built from the session's own scans.
- [ ] Per-URL SHAP explanations instead of the current top-signals heuristic.

---

## Known limitations

These are properties of the approach, not bugs.

| Limitation | Why | Mitigation |
|---|---|---|
| Cannot detect a **compromised legitimate site** | The URL is genuine; only the content changed | Reputation feeds. Defacement is excluded from training for exactly this reason |
| Cannot see past a **link shortener** | The destination is not in the string | `is_shortener` flags it; resolving would mean fetching |
| Phishing recall is the weakest class | Phishing URLs are *designed* to look legitimate | Three reputation feeds and the forensic penalties sit behind the model |
| Training data is **2016-era** for the phishing class | ISCX's age | Blocked on better feeds — top of the Next list |
| Caches are **per-process** | Single-instance design | Redis, when it matters |
| WHOIS is **unreliable on cloud hosts** | Port 43 commonly blocked | Degrades visibly rather than silently |

---

## Related

- [PRD.md](PRD.md) — requirements these items serve
- [REPORT.md](REPORT.md) — measured results and the reasoning behind the data decisions
- [ARCHITECTURE.md](ARCHITECTURE.md) — what exists today
