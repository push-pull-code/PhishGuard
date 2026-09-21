"""Where 96.7% came from, and how much of it survives contact with deployment.

Run:
    python ml/ablation.py

`ml/model_report.json` records the number this project has been described with
since May 2026: XGBoost, 36 features, **96.7% precision and 96.7% F1**. That
number was measured, not invented, and rung 0 below reproduces it from the
original code (`ml/baseline_v1.py`, frozen at commit 8e10761).

The question this script answers is not whether it was real but what it was
real *about*. Five things differ between the protocol that produced it and the
protocol `ml/train.py` ships. This changes them one at a time, in the order
that costs the most first, and reports what each one is worth:

    0. v1 as published    36 features, defacement counted malicious,
                          1:1 class balance, random split
    1. + grouped split    no registered domain on both sides of the split
    2. + defacement out   dropped rather than labelled malicious
    3. + noise filter     ISCX positives on Tranco top-100k domains removed
    4. + real base rate   4 negatives per positive, as a browser sees
    5. + 135 features     the current extractor, on rung 4's exact rows

Rungs 0-4 all use the v1 extractor, so nothing in that stretch is attributable
to feature engineering; it is protocol alone. Rung 5 changes only the
extractor, on the identical rows and the identical split as rung 4, so that
one comparison isolates what the rebuild's features are worth.

A caveat the report repeats and that should not be lost here: rungs 0-3 change
the *corpus*, so each is measured on a different test set. Those numbers answer
"what would this protocol have reported", which is the question, but they are
not five measurements of one quantity. Only 4 vs 5 is a controlled comparison.
"""

from __future__ import annotations

import json
import os
import sys
import time

import numpy as np
import pandas as pd
from sklearn.model_selection import GroupShuffleSplit, train_test_split
from xgboost import XGBClassifier

_DIR = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_DIR)
for path in (_ROOT, _DIR, os.path.join(_ROOT, "backend")):
    if path not in sys.path:
        sys.path.insert(0, path)

from ml import baseline_v1  # noqa: E402
from ml.feature_extractor import FEATURE_NAMES, extract_features  # noqa: E402
from ml.feature_extractor import registered_domain  # noqa: E402
from ml.train import (RANDOM_STATE, REPUTABLE_RANK_CUTOFF, TEST_SIZE,  # noqa: E402
                      evaluate, load_openphish, load_phishtank, load_tranco,
                      load_urlhaus)

DATA_DIR = os.path.join(_DIR, "data")
ARTIFACT_DIR = os.path.join(_DIR, "artifacts")
OUTPUT_PATH = os.path.join(ARTIFACT_DIR, "ablation.json")

# Held identical across every rung, so that no rung's movement can be put down
# to a hyperparameter. These are the shipped XGBoost settings.
XGB_PARAMS = dict(
    n_estimators=600, max_depth=12, learning_rate=0.1,
    subsample=0.9, colsample_bytree=0.9, min_child_weight=1,
    reg_alpha=0.1, reg_lambda=1.0, eval_metric="logloss",
    tree_method="hist", random_state=RANDOM_STATE, n_jobs=-1,
)


# --------------------------------------------------------------------------- #
# Corpus
# --------------------------------------------------------------------------- #

def load_iscx_with_defacement(path: str) -> pd.DataFrame:
    """ISCX with `defacement` kept in the malicious class, as v1 had it.

    `ml.train.load_iscx` drops those rows, which is the behaviour under test
    here, so this cannot reuse it.
    """
    df = pd.read_csv(path)[["url", "type"]].copy()
    df["type"] = df["type"].astype(str).str.strip().str.lower()
    df["label"] = df["type"].isin({"phishing", "malware", "defacement"}).astype(int)
    df["category"] = df["type"]
    df["source"] = "iscx"
    return df[["url", "label", "category", "source"]]


def build_corpus() -> pd.DataFrame:
    """Every row any rung might use, loaded once."""
    rng = np.random.default_rng(RANDOM_STATE)
    loaders = [
        ("iscx_url_2016.csv", load_iscx_with_defacement, "ISCX (defacement kept)"),
        ("urlhaus.csv", load_urlhaus, "URLhaus"),
        ("openphish.txt", load_openphish, "OpenPhish"),
        ("phishtank.csv", load_phishtank, "PhishTank"),
        ("tranco_top1m.csv", lambda p: load_tranco(p, rng), "Tranco Top-1M"),
    ]
    frames = []
    for filename, loader, label in loaders:
        path = os.path.join(DATA_DIR, filename)
        if not os.path.isfile(path):
            print(f"[!] {label:24s} missing - skipping")
            continue
        frame = loader(path)
        frames.append(frame)
        print(f"[+] {label:24s} {len(frame):>8,} rows ({frame['label'].sum():,} malicious)")

    combined = pd.concat(frames, ignore_index=True)
    combined["url"] = combined["url"].astype(str).str.strip()
    combined = combined[combined["url"].str.len() > 3]
    combined = combined.drop_duplicates(subset="url", keep="first").reset_index(drop=True)
    print(f"\n[*] {len(combined):,} unique URLs in the full corpus")
    return combined


def reputable_domains() -> set[str]:
    path = os.path.join(DATA_DIR, "tranco_top1m.csv")
    if not os.path.isfile(path):
        return set()
    return set(pd.read_csv(path, header=None, names=["rank", "domain"],
                           nrows=REPUTABLE_RANK_CUTOFF)["domain"].astype(str).str.lower())


def select_rows(corpus: pd.DataFrame, *, keep_defacement: bool, noise_filter: bool,
                ratio: float, reputable: set[str]) -> pd.DataFrame:
    """Apply one rung's corpus rules and downsample the negatives."""
    df = corpus
    if not keep_defacement:
        df = df[df["category"] != "defacement"]

    if noise_filter and reputable:
        target = (df["label"] == 1) & (df["source"] == "iscx")
        if target.any():
            domains = df.loc[target, "url"].map(registered_domain)
            noisy = target.copy()
            noisy.loc[target] = domains.isin(reputable).to_numpy()
            df = df[~noisy]

    df = df.reset_index(drop=True)
    malicious = df[df["label"] == 1]
    legit = df[df["label"] == 0]
    wanted = min(int(len(malicious) * ratio), len(legit))
    sampled = pd.concat([malicious, legit.sample(n=wanted, random_state=RANDOM_STATE)],
                        ignore_index=True)
    return sampled.sample(frac=1, random_state=RANDOM_STATE).reset_index(drop=True)


# --------------------------------------------------------------------------- #
# Featurisation
# --------------------------------------------------------------------------- #

def featurise(urls: np.ndarray, extractor, names: list[str]) -> np.ndarray:
    matrix = np.zeros((len(urls), len(names)), dtype=np.float32)
    started = time.perf_counter()
    for i, url in enumerate(urls):
        feats = extractor(url)
        matrix[i] = [feats.get(name, 0.0) for name in names]
    rate = len(urls) / max(time.perf_counter() - started, 1e-9)
    print(f"    featurised {len(urls):,} URLs x {len(names)} ({rate:,.0f} URLs/s)")
    return matrix


def split_indices(X, y, groups, grouped: bool):
    if grouped:
        gss = GroupShuffleSplit(n_splits=1, test_size=TEST_SIZE, random_state=RANDOM_STATE)
        return next(gss.split(X, y, groups=groups))
    return train_test_split(np.arange(len(X)), test_size=TEST_SIZE,
                            random_state=RANDOM_STATE, stratify=y)


def fit_and_score(X, y, groups, grouped: bool) -> dict:
    train_idx, test_idx = split_indices(X, y, groups, grouped)
    y_train, y_test = y[train_idx], y[test_idx]
    pos = max(int(y_train.sum()), 1)
    pos_weight = float((len(y_train) - pos) / pos)

    model = XGBClassifier(scale_pos_weight=pos_weight, **XGB_PARAMS)
    started = time.perf_counter()
    model.fit(X[train_idx], y_train)
    fit_seconds = time.perf_counter() - started

    probabilities = model.predict_proba(X[test_idx])[:, 1]
    metrics = evaluate("xgboost", y_test, probabilities)
    shared = len(set(groups[train_idx]) & set(groups[test_idx]))
    metrics.update({
        "train_urls": int(len(train_idx)),
        "test_urls": int(len(test_idx)),
        "domains_in_both_halves": int(shared),
        "fit_seconds": round(fit_seconds, 1),
        "scale_pos_weight": round(pos_weight, 3),
    })
    return metrics


# --------------------------------------------------------------------------- #
# The ladder
# --------------------------------------------------------------------------- #

RUNGS = [
    # label, headline, keep_defacement, noise_filter, ratio, grouped
    ("v1_as_published", "v1 as published", True, False, 1.0, False),
    ("grouped_split", "+ grouped split", True, False, 1.0, True),
    ("defacement_dropped", "+ defacement dropped", False, False, 1.0, True),
    ("label_noise_filtered", "+ label-noise filter", False, True, 1.0, True),
    ("deployment_base_rate", "+ deployment base rate", False, True, 4.0, True),
]


def main() -> None:
    os.makedirs(ARTIFACT_DIR, exist_ok=True)
    print("=" * 72)
    print("  PhishGuard - leakage ablation")
    print("=" * 72)

    corpus = build_corpus()
    reputable = reputable_domains()
    results = []

    for label, headline, keep_defacement, noise_filter, ratio, grouped in RUNGS:
        print(f"\n--- {headline} " + "-" * (60 - len(headline)))
        frame = select_rows(corpus, keep_defacement=keep_defacement,
                            noise_filter=noise_filter, ratio=ratio,
                            reputable=reputable)
        urls = frame["url"].to_numpy()
        y = frame["label"].to_numpy()
        groups = np.array([registered_domain(u) for u in urls], dtype=object)
        print(f"    {len(frame):,} URLs  "
              f"({int(y.sum()):,} malicious / {int((1 - y).sum()):,} legitimate)")

        X = featurise(urls, baseline_v1.extract_features, baseline_v1.FEATURE_NAMES_V1)
        metrics = fit_and_score(X, y, groups, grouped)
        metrics.update({"rung": label, "headline": headline, "features": 36,
                        "extractor": "v1", "keep_defacement": keep_defacement,
                        "noise_filter": noise_filter, "negative_ratio": ratio,
                        "split": "grouped" if grouped else "random"})
        results.append(metrics)
        print(f"    precision {metrics['precision']:.4f}   recall {metrics['recall']:.4f}"
              f"   F1 {metrics['f1']:.4f}   ROC AUC {metrics['roc_auc']:.4f}")

        # Rung 5 reuses rung 4's rows and split, changing only the extractor,
        # which is the one comparison here that holds everything else fixed.
        if label == "deployment_base_rate":
            print("\n--- + 135 features " + "-" * 45)
            X_current = featurise(urls, extract_features, FEATURE_NAMES)
            current = fit_and_score(X_current, y, groups, grouped)
            current.update({"rung": "current_extractor", "headline": "+ 135 features",
                            "features": len(FEATURE_NAMES), "extractor": "current",
                            "keep_defacement": keep_defacement,
                            "noise_filter": noise_filter, "negative_ratio": ratio,
                            "split": "grouped"})
            results.append(current)
            print(f"    precision {current['precision']:.4f}   "
                  f"recall {current['recall']:.4f}   F1 {current['f1']:.4f}   "
                  f"ROC AUC {current['roc_auc']:.4f}")

    published = None
    report_path = os.path.join(_DIR, "model_report.json")
    if os.path.isfile(report_path):
        with open(report_path, encoding="utf-8") as fh:
            published = json.load(fh).get("models", {}).get("xgboost")

    payload = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "purpose": "Reproduce ml/model_report.json's headline, then change one "
                   "protocol factor at a time until the protocol matches ml/train.py.",
        "published_v1": published,
        "rungs": results,
    }
    with open(OUTPUT_PATH, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2)

    print("\n" + "=" * 72)
    print(f"  {'rung':<24}{'precision':>11}{'recall':>9}{'F1':>9}{'ROC AUC':>10}")
    print("=" * 72)
    if published:
        print(f"  {'v1 as published (json)':<24}{published['precision']:>11.4f}"
              f"{published['recall']:>9.4f}{published['f1_score']:>9.4f}{'-':>10}")
    for row in results:
        print(f"  {row['headline']:<24}{row['precision']:>11.4f}{row['recall']:>9.4f}"
              f"{row['f1']:>9.4f}{row['roc_auc']:>10.4f}")
    print("=" * 72)
    print(f"\n[+] Written to {os.path.relpath(OUTPUT_PATH, _ROOT)}")
    print("[*] Chart: python ml/evaluate.py")


if __name__ == "__main__":
    main()
