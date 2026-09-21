"""How it works: the architecture, and what was wrong with the first version."""

from __future__ import annotations

import os
import sys

# Views must be importable standalone, not only via `streamlit run
# app/streamlit_app.py`. Streamlit executes a page as a script rather than as a
# package module, so nothing sets up the import path for us -- and the test
# harness (`streamlit.testing.v1.AppTest`) runs each view on its own.
_APP = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (os.path.dirname(_APP), _APP, os.path.join(os.path.dirname(_APP), "backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import streamlit as st

from engine import load_metrics

st.title("How PhishGuard works")

metrics = load_metrics()
dataset = metrics.get("dataset", {})
grouped = (metrics.get("splits", {}) or {}).get("grouped", {}).get("ensemble", {})

st.markdown(
    """
PhishGuard answers one question — *is this URL trying to steal something?* —
before the browser is allowed to load the page. That constraint shapes
everything: the model can only read the URL string, because fetching the page to
analyse it would mean visiting the page.

A verdict is built in three layers, each of which can fail without taking the
others down.
    """
)

st.markdown("### 1 · The model — 135 lexical features")
st.markdown(
    f"""
The URL is canonicalised, parsed against the public suffix list, and turned into
**135 numbers**: lengths and character-class ratios, Shannon entropy of the URL,
host, path and query, a punctuation census, structural flags (raw-IP host,
punycode, `@` before the host, redirect parameters, link shorteners), a
suspicious-keyword census, and brand-impersonation signals such as *a brand name
appears in the subdomain but does not own the registered domain*.

Those go into a **soft-voting ensemble** — XGBoost, Random Forest and an
SVM — weighted 3 : 2 : 1. Soft voting, not majority voting, because the next
layer needs a calibrated probability rather than a yes/no.

Trained on **{dataset.get('total_urls', 0):,} URLs** across
**{dataset.get('distinct_domains', 0):,} registered domains** from
ISCX-URL-2016, URLhaus and Tranco.
    """
)

st.markdown("### 2 · Live domain forensics")
st.markdown(
    """
Things the URL string cannot tell you, resolved concurrently:

* **WHOIS** — how old is the domain? Phishing domains are typically used within
  days of registration; a fifteen-year-old domain is rarely a throwaway.
* **DNS** — does it resolve? Does it have MX records? A business domain with no
  mail setup, registered last week, is not a business.
* **Typosquatting** — three mechanisms, because one is not enough:
  *edit distance* against the top 10,000 domains catches `faceboook.com`;
  *homoglyph normalisation* catches `arnazon.com` and `paypa1.com`, where the
  edit distance is misleading but the glyphs are nearly identical;
  *combosquatting* catches `netflix-support.tk`, where the brand is spelled
  perfectly and sits beside a reassuring word.
    """
)

st.markdown("### 3 · Reputation feeds")
st.markdown(
    """
**VirusTotal**, **URLhaus** and **PhishTank**, queried in parallel over one
pooled HTTP client.

The important rule: reputation is evidence of *guilt only*. A URL that appears
in no feed is **unknown**, not innocent — most phishing URLs are hours old and
have never been reported anywhere. A clean feed contributes zero, never a
negative, and a feed that is down or rate-limited is dropped from the weighted
score entirely rather than being read as "clean".
    """
)

st.divider()

st.markdown("### What was wrong with version 1")
st.markdown(
    f"""
This project was rebuilt after an audit found the reported accuracy was
measuring the wrong thing. Three bugs mattered:

**The features leaked the dataset.** ISCX ships most URLs bare — `br-icloud.com.br`,
no scheme. `urlparse` puts a bare host in `path` and leaves `netloc` empty, so
`domain_length`, `is_common_tld`, `subdomain_depth` and `has_ip_address` were all
**0** for 463,194 rows. Tranco-derived rows always had a scheme, so they always
had real values. `domain_length == 0` was therefore a near-perfect predictor —
of *which CSV the row came from*. The model scored well and had learned almost
nothing. Worse, at serving time the backend prepends `http://`, so live URLs
never looked like the training data at all.

**A third of the malicious data was labelled safe.** The label was
`type == 'phishing'`, which quietly marked all 96,457 `defacement` and 32,520
`malware` URLs as legitimate.

**The test set was not a test set.** A random split puts `evil.tk/login` in
training and `evil.tk/verify` in test. The model memorises hosts instead of
generalising. Grouping the split by registered domain costs about four F1
points — and those four points were never real.

The current grouped-split numbers — precision **{grouped.get('precision', 0):.1%}**,
F1 **{grouped.get('f1', 0):.1%}** — are lower than the original pipeline reported
and are the first ones that mean anything.
    """
)

st.divider()

st.markdown("### Performance engineering")
st.markdown(
    """
| Problem | Fix |
|---|---|
| A new TLS handshake per reputation lookup | One pooled `httpx.AsyncClient` for the process |
| 10,000 Levenshtein comparisons per scan | Length-bucketed brand index — distance can't be less than the length difference, so only ±2 buckets are checked. 0.29 ms cold |
| Re-scanning a domain already scanned | LRU cache with TTL, keyed on registered domain |
| Ten tabs opening one domain at once | In-flight coalescing — nine callers await the first one's task |
| Re-opening the popup re-scans | IndexedDB cache in the extension service worker |
| Model load on every request | Loaded once in the FastAPI lifespan |

VirusTotal deserves a specific mention: the original code `POST`ed the URL for a
*fresh* scan and then immediately `GET` the analysis, which is still `queued`
microseconds later. `stats` came back all zeros, so **every URL looked clean**.
Reading the existing report at `/urls/{id}` returns the cached verdict of ~90
engines straight away.
    """
)

st.divider()
st.markdown(
    """
**Read more**

* [README](https://github.com/push-pull-code/PhishGuard) — setup and quickstart
* [Technical report](https://github.com/push-pull-code/PhishGuard/blob/main/docs/REPORT.md) — full methodology, every chart, the challenges
* [Architecture](https://github.com/push-pull-code/PhishGuard/blob/main/docs/ARCHITECTURE.md) — request lifecycle and module map
* [Feature reference](https://github.com/push-pull-code/PhishGuard/blob/main/docs/FEATURES.md) — all 135 features
    """
)
