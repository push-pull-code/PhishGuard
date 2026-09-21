"""Decompose the gap between the v1 feature set and the current one.

Run:
    python ml/leak_probe.py

`ml/ablation.py` ends on an uncomfortable rung: v1's 36 features score 0.845
precision on the shipped corpus and split, while the current 135-feature
extractor scores 0.752 on the *identical* rows. Fewer, older features beating
newer ones by 9 points needs an explanation, and "the rebuild made it worse" is
a perfectly possible one. This script tests the alternative: that v1's extra
points come from reading artefacts of how the corpora were assembled, which is
exactly what the current extractor was rewritten to stop doing.

Two candidate channels, measured separately:

1. **The scheme.** v1 has `has_https`; the current extractor deliberately has
   no scheme feature at all, because `load_tranco` *synthesises* 80% of the
   legitimate class as https. If that reasoning is right, the scheme should
   identify a row's source far better than its label.

2. **The storage format.** v1 calls `urlparse` on the raw string. ISCX stores
   most rows bare (`br-icloud.com.br`), everything else carries a scheme, and
   `urlparse` leaves `netloc` empty for a bare host -- so every host-derived
   feature silently reads zero and thereby tags the source. `canonicalize()`
   removes that channel before parsing. Running v1 over canonicalised URLs
   isolates what it was worth.

Four fits, all on the same rows, the same grouped split and the same
hyperparameters as `ml/ablation.py`, so the numbers drop straight into the
same table. Takes roughly 15 minutes.
"""

from __future__ import annotations

import json
import os
import sys
import time

import numpy as np
import pandas as pd

_DIR = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_DIR)
for path in (_ROOT, _DIR, os.path.join(_ROOT, "backend")):
    if path not in sys.path:
        sys.path.insert(0, path)

from ml import baseline_v1  # noqa: E402
from ml.ablation import (build_corpus, featurise, fit_and_score,  # noqa: E402
                         reputable_domains, select_rows)
from ml.feature_extractor import (FEATURE_NAMES, canonicalize,  # noqa: E402
                                  extract_features, registered_domain)

OUTPUT_PATH = os.path.join(_DIR, "artifacts", "leak_probe.json")

_ZEROS = {name: 0.0 for name in baseline_v1.FEATURE_NAMES_V1}


def safe_v1(url: str) -> dict:
    """v1 has no error handling, and `urlparse` raises on a handful of rows.

    Both arms of the comparison go through this wrapper, so neither is
    advantaged by it.
    """
    try:
        return baseline_v1.extract_features(url)
    except Exception:
        return _ZEROS


def agreement(a: np.ndarray, b: np.ndarray) -> float:
    return float((a == b).mean())


def main() -> None:
    os.makedirs(os.path.dirname(OUTPUT_PATH), exist_ok=True)
    print("=" * 72)
    print("  PhishGuard - what the older feature set was reading")
    print("=" * 72)

    corpus = build_corpus()
    frame = select_rows(corpus, keep_defacement=False, noise_filter=True,
                        ratio=4.0, reputable=reputable_domains())
    urls = frame["url"].to_numpy()
    y = frame["label"].to_numpy()
    groups = np.array([registered_domain(u) for u in urls], dtype=object)
    sources = frame["source"].to_numpy()

    # -- channel 1: the scheme ---------------------------------------------- #
    https = np.array([str(u).lower().startswith("https://") for u in urls])
    scheme_table = (pd.DataFrame({"source": sources, "label": y, "https": https})
                    .groupby(["source", "label"])["https"].agg(["mean", "size"]))
    print("\n--- P(https) by source and label " + "-" * 38)
    print(scheme_table.to_string())
    scheme_vs_label = agreement(https, y == 0)
    scheme_vs_tranco = agreement(https, sources == "tranco")
    print(f"\n  agreement(https, row is legitimate) = {scheme_vs_label:.4f}")
    print(f"  agreement(https, row is from Tranco) = {scheme_vs_tranco:.4f}")

    # -- channel 2: the storage format -------------------------------------- #
    bare = np.array([not str(u).lower().startswith(("http://", "https://"))
                     for u in urls])
    bare_table = (pd.DataFrame({"source": sources, "label": y, "bare": bare})
                  .groupby(["source", "label"])["bare"].agg(["mean", "size"]))
    print("\n--- P(stored bare) by source and label " + "-" * 32)
    print(bare_table.to_string())
    bare_vs_label = agreement(bare, y == 1)
    bare_vs_iscx = agreement(bare, sources == "iscx")
    print(f"\n  agreement(bare, row is malicious)  = {bare_vs_label:.4f}")
    print(f"  agreement(bare, row is from ISCX)  = {bare_vs_iscx:.4f}")

    # -- the four fits ------------------------------------------------------ #
    canonical = np.array([canonicalize(str(u)) for u in urls], dtype=object)
    runs = {}

    print("\n--- v1's 36 features, raw " + "-" * 45)
    X = featurise(urls, safe_v1, baseline_v1.FEATURE_NAMES_V1)
    runs["v1_raw"] = fit_and_score(X, y, groups, True)

    print("\n--- v1's 36 features, canonicalised " + "-" * 35)
    X = featurise(canonical, safe_v1, baseline_v1.FEATURE_NAMES_V1)
    runs["v1_canonicalised"] = fit_and_score(X, y, groups, True)

    print("\n--- current 135 features " + "-" * 46)
    X = featurise(urls, extract_features, FEATURE_NAMES)
    runs["current"] = fit_and_score(X, y, groups, True)

    print("\n--- current 135 features + has_https " + "-" * 34)
    X = np.hstack([X, https.astype(np.float32).reshape(-1, 1)])
    runs["current_plus_https"] = fit_and_score(X, y, groups, True)

    payload = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "rows": int(len(frame)),
        "scheme_channel": {
            "p_https_by_source_and_label": {
                f"{source}|{label}": {"p_https": round(float(row["mean"]), 4),
                                      "n": int(row["size"])}
                for (source, label), row in scheme_table.iterrows()
            },
            "agreement_with_is_legitimate": round(scheme_vs_label, 4),
            "agreement_with_is_from_tranco": round(scheme_vs_tranco, 4),
        },
        "storage_channel": {
            "p_bare_by_source_and_label": {
                f"{source}|{label}": {"p_bare": round(float(row["mean"]), 4),
                                      "n": int(row["size"])}
                for (source, label), row in bare_table.iterrows()
            },
            "agreement_with_is_malicious": round(bare_vs_label, 4),
            "agreement_with_is_from_iscx": round(bare_vs_iscx, 4),
        },
        "fits": runs,
    }
    with open(OUTPUT_PATH, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2)

    print("\n" + "=" * 72)
    print(f"  {'configuration':<34}{'precision':>11}{'F1':>9}{'ROC AUC':>10}")
    print("=" * 72)
    for key, label in [("v1_raw", "v1, 36 features, raw"),
                       ("v1_canonicalised", "v1, 36 features, canonicalised"),
                       ("current", "current, 135 features"),
                       ("current_plus_https", "current + has_https")]:
        row = runs[key]
        print(f"  {label:<34}{row['precision']:>11.4f}{row['f1']:>9.4f}"
              f"{row['roc_auc']:>10.4f}")
    print("=" * 72)

    leak = runs["v1_raw"]["precision"] - runs["v1_canonicalised"]["precision"]
    auc_gap = runs["v1_canonicalised"]["roc_auc"] - runs["current"]["roc_auc"]
    print(f"\n  Canonicalising costs v1 {leak * 100:.1f} points of precision.")
    print(f"  Once it is canonicalised, v1 and the current extractor differ by")
    print(f"  {auc_gap:.4f} of ROC AUC.")
    print(f"\n[+] Written to {os.path.relpath(OUTPUT_PATH, _ROOT)}")


if __name__ == "__main__":
    main()
