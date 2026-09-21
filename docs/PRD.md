# Product requirements

[← README](../README.md) · [Architecture](ARCHITECTURE.md) · [Technical report](REPORT.md) · [Roadmap](ROADMAP.md)

---

## The problem

Blacklists are always late. A phishing domain is registered, used for a few
hours, and abandoned — often before any feed has heard of it. By the time
Google Safe Browsing or PhishTank has an entry, the campaign has moved on.

PhishGuard's premise is that a URL *itself* carries enough signal to flag the
majority of these before anyone has reported them, and that the signal gets
sharper when combined with facts you can check without visiting the page:
how old the domain is, whether it resolves, whether it can receive mail,
whether it is one character away from a bank.

## The hard constraint

> **A verdict must exist before the browser loads the page.**

Everything follows from this. The model reads the URL string only — no page
content, no screenshots, no DOM, because fetching the page to analyse it means
visiting it. Live checks are limited to those that do not touch the target
server.

---

## Users

| User | Needs | Surface |
|---|---|---|
| **Someone browsing** | A verdict in under a second, in plain language, without reading a report | Chrome extension |
| **Someone triaging a suspicious link** | Full evidence — every feed's answer, domain age, DNS, which features fired | Streamlit app, single-URL view |
| **Someone checking a list** | Bulk scan with an exportable table | Streamlit app, bulk view |
| **Someone evaluating the model** | Metrics, split methodology, feature importance, the actual limitations | Streamlit app, model report; `docs/REPORT.md` |

---

## Requirements

### Detection

| # | Requirement | Status |
|---|---|---|
| D1 | Score any URL from its string alone, with no network access | ✅ 135 features, `ml/feature_extractor.py` |
| D2 | Ensemble rather than a single model, producing a calibrated probability | ✅ Soft-voting XGBoost + Random Forest + SVM |
| D3 | Unwrap obfuscation before scoring: percent-encoding, `@`-trick, hex and octal IPs, punycode | ✅ `decode_obfuscation()` |
| D4 | Detect typosquatting by edit distance, homoglyph substitution, and combosquatting | ✅ `detect_typosquatting()` |
| D5 | Check domain age (WHOIS) and DNS records (A, MX, NS) | ✅ `domain_intel.py` |
| D6 | Query VirusTotal, URLhaus and PhishTank concurrently | ✅ `threat_intel.py` |
| D7 | Blend everything into a 0–100 score with human-readable reasons | ✅ `combine_final_score()` |

### Correctness

| # | Requirement | Status |
|---|---|---|
| C1 | Training and serving must compute identical features for the same URL | ✅ `canonicalize()`; regression-tested |
| C2 | No feature may encode which corpus a row came from | ✅ Audited; `scheme_is_https` and `host_starts_www` removed as a result |
| C3 | Evaluation must not let a domain appear in both train and test | ✅ `GroupShuffleSplit` on registered domain |
| C4 | Performance must be verified on URLs no corpus contributed | ✅ Curated real-world holdout, reported separately |
| C5 | A reputation feed being down must never read as "clean" | ✅ Unavailable sources are dropped and weights renormalised |
| C6 | A missing model must degrade visibly, not silently | ✅ `/health/` reports `degraded` |

### Performance

| # | Requirement | Status |
|---|---|---|
| P1 | Sub-second scan for a cached domain | ✅ Cache hits are ~1 ms |
| P2 | No duplicate work for concurrent identical requests | ✅ In-flight coalescing, server and extension |
| P3 | One slow dependency must not hold a scan open | ✅ Per-service budgets, degrade and continue |
| P4 | Connection reuse for reputation feeds | ✅ One pooled `httpx.AsyncClient` |
| P5 | Typosquatting must be cheap enough to run inline | ✅ Length-bucketed index, 0.29 ms cold |

### Interfaces

| # | Requirement | Status |
|---|---|---|
| I1 | Chrome extension, Manifest V3, with a local cache surviving popup close | ✅ IndexedDB in the service worker |
| I2 | A demo that runs without any backend | ✅ Streamlit local mode |
| I3 | Verdicts must never rely on colour alone | ✅ Icon + word + number on every verdict |
| I4 | Documented HTTP API | ✅ FastAPI OpenAPI at `/docs` |

---

## Explicit non-goals

- **Page-content analysis.** Would require loading the page. Out of scope by
  the core constraint.
- **Blocking navigation.** The extension reports; it does not interpose. Getting
  interception wrong breaks browsing.
- **Multi-tenant deployment.** Caches are per-process by design. See
  [ARCHITECTURE.md § Deployment notes](ARCHITECTURE.md#deployment-notes).
- **Real-time model updates.** Retraining is a deliberate, offline step.
- **Detecting defaced pages.** A defaced URL is an ordinary URL on a
  compromised real site; the string carries no signal. That is what the
  reputation feeds are for — see [REPORT.md](REPORT.md).

---

## Success criteria

| Criterion | Target | Rationale |
|---|---|---|
| **False-positive rate**, grouped split | ≤ 0.05 | A phishing blocker that cries wolf gets uninstalled |
| **ROC AUC**, grouped split | ≥ 0.95 | Ranking quality, independent of threshold |
| Real-world holdout, full pipeline | Recall ≥ 0.85 | Must catch modern campaign shapes the 2016 corpus lacks |
| Median cached response | < 50 ms | Must feel instant |
| Graceful degradation | Every external call optional | Feeds go down; scans must not |

**Why FPR and not precision.** Precision moves with the base rate: the same
model, making exactly the same errors, reports very different precision on a
1:1 test set and on this 4:1 one. In a browser the true base rate is far below
either, so a precision figure measured here would not predict deployment.
False-positive rate and ROC AUC do not move with the class mix, so those are
what the gate is held to — and they are what
[`tests/test_model.py`](../tests/test_model.py) asserts. Precision is still
recorded, with a soft floor.

**The FPR target is a constraint the threshold is chosen under, not a hope.**
`select_operating_threshold` in [`ml/train.py`](../ml/train.py) takes the sweep,
discards every point above the ceiling, and returns the best F1 among what
remains. At the conventional 0.5 this model sits at 0.052 — over the line. At
the selected 0.60 it sits at 0.030. The chosen value travels in
`ml/features.json` so the served verdict and the published metrics cannot
disagree. See [REPORT.md § 6](REPORT.md#6-choosing-an-operating-point).

Recall is deliberately the softer target *for the model*. A missed URL still
passes through three reputation feeds and the domain-forensics penalties; a
false positive reaches the user immediately and unconditionally. The holdout
recall target applies to the **full pipeline**, which is what the user gets.

---

## Related

- [ROADMAP.md](ROADMAP.md) — what is done and what is next
- [ARCHITECTURE.md](ARCHITECTURE.md) — how these requirements are met
- [REPORT.md](REPORT.md) — measured results against these criteria
