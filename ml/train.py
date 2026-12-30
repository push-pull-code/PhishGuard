"""PhishGuard training pipeline: soft-voting ensemble over 135 lexical features.

Run:
    python ml/train.py                 # full run
    python ml/train.py --sample 50000  # fast iteration
    python ml/train.py --no-cache      # force feature re-extraction

Four decisions in here are worth knowing about before changing anything, and
all four came from finding that a model scoring 95% on held-out data flagged
`https://www.amazon.in/gp/cart/view.html` as phishing:

1. **The positive class is `phishing` + `malware` only.** `defacement` is
   dropped entirely rather than labelled either way -- a defaced URL is an
   ordinary page on a compromised real site, so the string carries no signal.

2. **ISCX's phishing labels are filtered.** 31% of them sit on Tranco top-100k
   domains (`www.adidas.com/Eyewear`, `www.3m.com/ceramics/`). Left in, they
   teach the model that ordinary deep-path URLs on real brands are phishing.

3. **The split is grouped by registered domain**, not random. A random split
   puts `evil.tk/a` in train and `evil.tk/b` in test and grades the model on
   hosts it memorised. Both protocols are reported; the grouped one is the
   honest one, and a curated real-world holdout checks both.

4. **Tranco supplies domains, not URLs**, so paths, schemes and subdomains are
   synthesised. That synthesis is a feature-leak surface: generating every
   legitimate URL as `https://` with no subdomain makes both properties free
   labels, and the reported accuracy then measures the generator.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import sys
import time
from importlib.metadata import version
from pathlib import Path
from zipfile import BadZipFile

import joblib
import numpy as np
import pandas as pd
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import RandomForestClassifier, VotingClassifier
from sklearn.metrics import (
    accuracy_score, average_precision_score, classification_report,
    confusion_matrix, f1_score, precision_score, recall_score, roc_auc_score,
)
from sklearn.kernel_approximation import Nystroem
from sklearn.model_selection import GroupShuffleSplit, train_test_split
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.svm import LinearSVC
from xgboost import XGBClassifier

# Both the package path and the module dir are on sys.path: the package path
# is what makes `ml.estimators.SubsampledClassifier` the recorded pickle path.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "backend"))
from services.threat_intel import SAFE_MAX, SUSPICIOUS_MAX  # noqa: E402
from services.scanner import perform_scan  # noqa: E402
from ml.estimators import SubsampledClassifier  # noqa: E402
from ml.model_bundle import write_model_manifest  # noqa: E402
from ml.feature_extractor import (FEATURE_NAMES, decode_obfuscation, extract_features,  # noqa: E402
                                  registered_domain)

_DIR = os.path.dirname(os.path.abspath(__file__))
ARTIFACT_DIR = os.path.join(_DIR, "artifacts")
FEATURES_JSON_PATH = os.path.join(_DIR, "features.json")
MODEL_OUTPUT_PATH = os.path.join(_DIR, "model.pkl")
METRICS_PATH = os.path.join(ARTIFACT_DIR, "metrics.json")
CACHE_PATH = os.path.join(ARTIFACT_DIR, "dataset_cache.npz")

RANDOM_STATE = 42
TEST_SIZE = 0.2
VALIDATION_SIZE = 0.2
DATASET_FILES = ("iscx_url_2016.csv", "urlhaus.csv", "openphish.txt",
                 "phishtank.csv", "tranco_top1m.csv", "holdout.csv")
# Tranco URLs are synthesised, so an unbounded Tranco import would make the
# legitimate class mostly synthetic. Capping keeps real ISCX benign URLs in the
# majority of the negative class.
TRANCO_LIMIT = 250_000

# The false-positive ceiling the product is held to, and the constraint the
# serving threshold is chosen under.
#
# A phishing blocker that flags a bank's real login page gets uninstalled, and
# an uninstalled blocker has a recall of zero -- so false positives cost more
# than misses, which still have three reputation feeds and the forensic
# penalties behind them. 5% of legitimate traffic is roughly one wrong warning
# per twenty sites, which is the most an everyday user will tolerate.
#
# This is a *requirement*, not a measurement, so it does not move when a run
# comes in above it. What moves is the threshold, chosen to satisfy it.
MAX_FALSE_POSITIVE_RATE = 0.05

# Rank cutoff for the ISCX label-noise filter. A URL on a domain this popular
# that is labelled malicious is far more likely to be a labelling error than a
# genuine attack -- see `filter_label_noise`.
REPUTABLE_RANK_CUTOFF = 100_000

# ISCX ships four classes and only two of them belong in a *lexical* classifier.
#
# `defacement` is dropped entirely -- not labelled malicious, not labelled
# benign, removed. A defaced URL is an ordinary page on a real website that
# happens to have been compromised, so the URL string carries no signal about
# it: 100% of ISCX defacement rows are deep CMS paths like
# `www.example.org/index.php?option=com_content&view=article&id=54`, averaging
# 86 characters. Training on them as positives taught the model that "long URL,
# deep path, `www.`, query parameters" means malicious, and it duly scored
# `https://www.amazon.in/gp/cart/view.html` at 0.94 while scoring real phishing
# at 0.25. Detecting a defaced page needs page content or a reputation feed,
# which is what the backend's URLhaus and VirusTotal lookups are for.
MALICIOUS_TYPES = {"phishing", "malware"}
EXCLUDED_TYPES = {"defacement"}

# Negatives per positive.
#
# Exact 1:1 downsampling -- the obvious choice, and the original one -- threw
# away roughly 400k real legitimate URLs. Those are precisely the examples that
# teach the model what an ordinary deep path on a real site looks like, which
# was the shape it kept misclassifying. Holding 4:1 keeps them.
#
# 4:1 is also directionally honest about deployment. In a browser the base rate
# of phishing is far below 50% -- a negative-heavy training distribution is
# closer to what the extension actually sees, and false positives are the
# failure this product cannot afford: flagging a bank's real login page gets the
# extension uninstalled, while a missed URL still has three reputation feeds and
# the domain-forensics penalties behind it.
#
# The ceiling is the point where imbalance drags recall down faster than the
# extra negatives buy precision. The imbalance itself is corrected with class
# weights inside the estimators, not by resampling.
NEGATIVE_RATIO = 4.0


# --------------------------------------------------------------------------- #
# Loading
# --------------------------------------------------------------------------- #

def load_iscx(path: str) -> pd.DataFrame:
    df = pd.read_csv(path)[["url", "type"]].copy()
    df["type"] = df["type"].astype(str).str.strip().str.lower()
    dropped = df["type"].isin(EXCLUDED_TYPES).sum()
    df = df[~df["type"].isin(EXCLUDED_TYPES)]
    if dropped:
        print(f"    dropped {dropped:,} defacement rows "
              f"(not lexically separable - see MALICIOUS_TYPES)")
    df["label"] = df["type"].isin(MALICIOUS_TYPES).astype(int)
    df["category"] = df["type"]
    df["source"] = "iscx"
    return df[["url", "label", "category", "source"]]


def load_urlhaus(path: str) -> pd.DataFrame:
    cols = ["id", "dateadded", "url", "url_status", "last_online",
            "threat", "tags", "urlhaus_link", "reporter"]
    df = pd.read_csv(path, comment="#", header=None, names=cols, quotechar='"',
                     on_bad_lines="skip")
    df = df[["url"]].dropna().copy()
    df["label"] = 1
    df["category"] = "malware_distribution"
    df["source"] = "urlhaus"
    return df


def load_phishtank(path: str) -> pd.DataFrame:
    df = pd.read_csv(path)
    url_col = "url" if "url" in df.columns else df.columns[1]
    df = df[[url_col]].rename(columns={url_col: "url"}).dropna().copy()
    df["label"] = 1
    df["category"] = "phishing"
    df["source"] = "phishtank"
    return df


def load_openphish(path: str) -> pd.DataFrame:
    """OpenPhish community feed -- a plain list of live phishing URLs.

    Small (a few hundred rows) but it is the only *current* phishing source in
    the mix. ISCX's phishing class is from 2016, which predates the cheap new
    gTLDs (`.buzz`, `.top`, `.cyou`, `.sbs`) that dominate modern campaigns, so
    the corpus contains almost no examples of the shape the holdout tests.
    Refresh it with `python ml/download_data.py`.
    """
    with open(path, encoding="utf-8", errors="replace") as fh:
        urls = [line.strip() for line in fh if line.strip()]
    return pd.DataFrame({"url": urls, "label": 1, "category": "phishing",
                         "source": "openphish"})


def load_tranco(path: str, rng: np.random.Generator) -> pd.DataFrame:
    """Turn ranked domains into plausible full URLs.

    Tranco is a domain list, so paths, query strings and schemes have to be
    synthesised. The synthesis matters more than it looks: if every synthetic
    legitimate URL is `https://` with no path, then `scheme_is_https` and
    `path_length` become perfect separators against the mostly-`http`,
    deep-path malicious corpora, and the reported accuracy is measuring the
    generator rather than the model.
    """
    df = pd.read_csv(path, header=None, names=["rank", "domain"], nrows=TRANCO_LIMIT)
    domains = df["domain"].astype(str).to_numpy()
    n = len(domains)

    paths = np.array([
        "", "/", "/index.html", "/about", "/about-us", "/contact", "/products",
        "/login", "/signin", "/account", "/search", "/blog", "/blog/2024/03/post",
        "/help/support", "/en/home", "/careers", "/pricing", "/docs/getting-started",
        "/news/article/12345", "/user/profile/settings", "/gp/cart/view.html",
        "/wiki/Main_Page", "/3/library/asyncio.html", "/questions/11227809/why",
        "/watch?v=dQw4w9WgXcQ", "/p/item/12345", "/category/electronics/phones",
        "/2024/03/15/story-headline-here", "/downloads/release-notes.html",
    ])
    queries = np.array([
        "", "", "", "?id=123", "?ref=homepage", "?utm_source=newsletter&utm_medium=email",
        "?lang=en", "?q=search+term", "?page=2&sort=desc", "?session=abc123",
    ])
    # Real-world scheme mix, not an all-https block.
    schemes = np.where(rng.random(n) < 0.80, "https://", "http://")

    # Subdomains matter more than they look. ISCX's benign half was collected
    # with `www.` stripped (2.8% of rows) while its phishing half kept it
    # (34.2%), so "has a subdomain" reads as *malicious* unless the synthetic
    # legitimate URLs carry subdomains at a realistic rate too. The extractor
    # separately normalises `www.` away; this covers the rest.
    sub_labels = np.array(["www.", "www.", "www.", "en.", "mail.", "blog.",
                           "shop.", "news.", "docs.", "support.", "m.", "app."])
    prefixes = np.where(rng.random(n) < 0.45, rng.choice(sub_labels, n), "")

    urls = np.char.add(np.char.add(np.char.add(schemes, prefixes), domains),
                       np.char.add(rng.choice(paths, n), rng.choice(queries, n)))

    return pd.DataFrame({"url": urls, "label": 0, "category": "benign",
                         "source": "tranco"})


def load_and_combine(data_dir: str) -> pd.DataFrame:
    rng = np.random.default_rng(RANDOM_STATE)
    loaders = [
        ("iscx_url_2016.csv", load_iscx, "ISCX-URL-2016"),
        ("urlhaus.csv", load_urlhaus, "URLhaus"),
        ("openphish.txt", load_openphish, "OpenPhish"),
        ("phishtank.csv", load_phishtank, "PhishTank"),
        ("tranco_top1m.csv", lambda p: load_tranco(p, rng), "Tranco Top-1M"),
    ]

    frames: list[pd.DataFrame] = []
    for filename, loader, label in loaders:
        path = os.path.join(data_dir, filename)
        if not os.path.isfile(path):
            print(f"[!] {label:16s} not found at {path} - skipping")
            continue
        try:
            frame = loader(path)
            frames.append(frame)
            print(f"[+] {label:16s} {len(frame):>8,} rows "
                  f"({frame['label'].sum():,} malicious)")
        except Exception as exc:
            print(f"[!] {label:16s} failed to load: {exc}")

    if not frames:
        print("\n[ERROR] No datasets found. Place the CSVs in ml/data/ - see README.md")
        sys.exit(1)

    combined = pd.concat(frames, ignore_index=True)
    combined["url"] = combined["url"].astype(str).str.strip()
    combined = combined[combined["url"].str.len() > 3]

    before = len(combined)
    combined = combined.drop_duplicates(subset="url", keep="first").reset_index(drop=True)
    print(f"\n[*] Combined {before:,} rows -> {len(combined):,} after de-duplication")
    return combined


def filter_label_noise(df: pd.DataFrame, data_dir: str) -> pd.DataFrame:
    """Drop ISCX malicious rows that sit on highly reputable domains.

    ISCX-URL-2016's `phishing` class is badly contaminated. Measured against the
    Tranco list, **33.3% of its phishing rows are on top-100k domains**, and
    inspecting them shows what they are:

        www.adidas.com/Eyewear
        www.3m.com/ceramics/
        www.howstuffworks.com/air-freight.htm
        www.wdc.com/en/buy/
        www.onlamp.com/pub/a/php/2002/06/13/php.html
        groups.yahoo.com/group/ND_Mini_Goats_Dairy/

    These are ordinary content pages on major brands. Left in, they teach the
    model that *an ordinary deep-path URL on a reputable domain is phishing* --
    and it learns it well. Before this filter the shipped model scored
    `https://www.amazon.in/gp/cart/view.html` at 0.97 and
    `https://www.bbc.co.uk/news/...` at 0.89, while real phishing samples sat
    near 0.2. Held-out accuracy was 95%, because the test set carried exactly
    the same contamination.

    The filter is deliberately asymmetric: it removes mislabelled *positives*
    and leaves negatives alone. Genuine phishing is occasionally hosted on a
    compromised popular domain, so a small number of true positives are lost
    with the noise. That trade is worth making -- a detector that flags Amazon
    is worthless regardless of what its confusion matrix says.

    This does introduce a correlation between "lexically resembles a popular
    domain" and "benign". That correlation is real rather than artefactual:
    short, word-like domains on established TLDs genuinely are safer, because
    they are expensive and long-held. It is the same kind of signal
    `tld_is_suspicious` encodes, in the opposite direction.
    """
    tranco_path = os.path.join(data_dir, "tranco_top1m.csv")
    if not os.path.isfile(tranco_path):
        print("[!] Tranco list unavailable - skipping the ISCX label-noise filter")
        return df

    reputable = set(
        pd.read_csv(tranco_path, header=None, names=["rank", "domain"],
                    nrows=REPUTABLE_RANK_CUTOFF)["domain"].astype(str).str.lower())

    target = (df["label"] == 1) & (df["source"] == "iscx")
    if not target.any():
        return df

    domains = df.loc[target, "url"].map(registered_domain)
    noisy = target.copy()
    noisy.loc[target] = domains.isin(reputable).to_numpy()

    removed = int(noisy.sum())
    total = int(target.sum())
    print(f"[*] Label-noise filter: dropped {removed:,} of {total:,} ISCX malicious "
          f"rows ({removed / total:.1%}) whose domain is in the Tranco top "
          f"{REPUTABLE_RANK_CUTOFF:,}")
    return df[~noisy].reset_index(drop=True)


def sample_classes(df: pd.DataFrame, ratio: float = NEGATIVE_RATIO,
                   rng_seed: int = RANDOM_STATE) -> pd.DataFrame:
    """Keep every positive and `ratio` negatives per positive.

    Exact 1:1 downsampling discarded roughly 400k real legitimate URLs, and
    those are precisely the examples that teach the model what an ordinary deep
    path on a real site looks like. Keeping 2:1 costs nothing in training time
    and buys a large reduction in false positives; the resulting imbalance is
    corrected with class weights inside the estimators.
    """
    malicious = df[df["label"] == 1]
    legit = df[df["label"] == 0]
    wanted = min(int(len(malicious) * ratio), len(legit))
    print(f"[*] Available: {len(malicious):,} malicious / {len(legit):,} legitimate")
    sampled = pd.concat([
        malicious,
        legit.sample(n=wanted, random_state=rng_seed),
    ], ignore_index=True)
    sampled = sampled.sample(frac=1, random_state=rng_seed).reset_index(drop=True)
    print(f"[*] Sampled  : {len(malicious):,} malicious / {wanted:,} legitimate "
          f"({wanted / len(malicious):.1f}:1)  -> {len(sampled):,} URLs total")
    return sampled


# --------------------------------------------------------------------------- #
# Featurisation
# --------------------------------------------------------------------------- #

def build_matrix(df: pd.DataFrame) -> tuple[np.ndarray, np.ndarray]:
    """Extract the 135-dim vector and the grouping key for every URL."""
    print(f"\n[*] Extracting {len(FEATURE_NAMES)} features from {len(df):,} URLs ...")
    start = time.perf_counter()
    rows = np.zeros((len(df), len(FEATURE_NAMES)), dtype=np.float32)
    groups = np.empty(len(df), dtype=object)

    for i, url in enumerate(df["url"].to_numpy()):
        cleaned = decode_obfuscation(url)["cleaned_url"]
        feats = extract_features(cleaned)
        rows[i] = [feats.get(name, 0.0) for name in FEATURE_NAMES]
        groups[i] = registered_domain(cleaned)
        if (i + 1) % 50_000 == 0:
            rate = (i + 1) / (time.perf_counter() - start)
            print(f"    {i + 1:>8,} / {len(df):,}  ({rate:,.0f} URLs/s)")

    elapsed = time.perf_counter() - start
    print(f"[+] Featurisation complete in {elapsed:.1f}s ({len(df) / elapsed:,.0f} URLs/s)")
    return rows, groups


# --------------------------------------------------------------------------- #
# Models
# --------------------------------------------------------------------------- #

def build_ensemble(n_jobs: int = -1, scale_pos_weight: float = 1.0) -> VotingClassifier:
    """Soft-voting ensemble: XGBoost + Random Forest + RBF-approximated SVM.

    Soft voting (averaging probabilities) rather than hard voting because the
    backend blends the model probability with threat-intel signals and needs a
    calibrated number, not a 2-of-3 vote.

    The SVM is the interesting member. A true RBF `SVC` is O(n^2) in samples and
    does not finish on this dataset; a plain `LinearSVC` does finish but
    underfits badly (0.817 F1) because the decision surface is full of
    threshold effects a hyperplane cannot express. `Nystroem` approximates the
    RBF kernel with an explicit 300-dimensional feature map, which recovers most
    of the non-linearity at linear cost -- 0.876 F1 for 25 seconds of fitting.
    `LinearSVC` has no `predict_proba`, so Platt scaling supplies one.

    Weights follow standalone F1 and were tightened after measurement. At
    3:2:1 the ensemble scored *below XGBoost alone* -- the usual failure mode of
    averaging weaker members in at full strength, and the reason the weights are
    now 5:2:1. Under class weighting the Random Forest and the SVM both trade
    recall for precision hard, so they are useful as a precision brake on
    XGBoost and harmful as equal partners.
    """
    xgb = XGBClassifier(
        n_estimators=600, max_depth=12, learning_rate=0.1,
        subsample=0.9, colsample_bytree=0.9, min_child_weight=1,
        reg_alpha=0.1, reg_lambda=1.0,
        # Corrects the 2:1 negative:positive ratio without discarding data.
        scale_pos_weight=scale_pos_weight,
        eval_metric="logloss", tree_method="hist",
        random_state=RANDOM_STATE, n_jobs=n_jobs,
    )
    # 50 trees, not 300, and grown out rather than pruned.
    #
    # At 300 unbounded trees the fitted forest holds 15.7M nodes and the
    # ensemble pickles to 293MB -- over GitHub's 100MB ceiling, and more than
    # Streamlit Community Cloud will hold in memory, so neither the repository
    # nor the demo could ship it. Two levers shrink it, and they are not
    # equivalent:
    #
    #   min_samples_leaf=4  ->  165MB, precision 0.897 -> 0.771
    #   n_estimators=50     ->   49MB, precision 0.897 -> 0.885
    #
    # Raising the leaf floor makes every leaf impure, which shifts the
    # probabilities this member reports and costs 13 points of precision --
    # precisely the property the forest is in the ensemble to supply. Dropping
    # trees leaves each tree's decision surface alone and only thins the
    # average over them, so the operating point survives: 6x smaller for 1.2
    # points of precision and 0.003 of ROC AUC. Measured on the grouped split,
    # not assumed.
    rf = RandomForestClassifier(
        n_estimators=50, max_depth=None, min_samples_leaf=1,
        max_features="sqrt", class_weight="balanced_subsample",
        random_state=RANDOM_STATE, n_jobs=n_jobs,
    )
    svm = SubsampledClassifier(
        estimator=make_pipeline(
            StandardScaler(),
            Nystroem(gamma=0.02, n_components=300, random_state=RANDOM_STATE),
            CalibratedClassifierCV(
                LinearSVC(C=1.0, dual=False, max_iter=2000,
                          class_weight="balanced", random_state=RANDOM_STATE),
                cv=3, method="sigmoid"),
        ),
    )
    return VotingClassifier(
        estimators=[("xgboost", xgb), ("random_forest", rf), ("svm", svm)],
        voting="soft", weights=[5, 2, 1], n_jobs=None,
    )


def evaluate(name: str, y_true, y_prob, threshold: float = 0.5) -> dict:
    y_pred = (y_prob >= threshold).astype(int)
    cm = confusion_matrix(y_true, y_pred)
    tn, fp, fn, tp = cm.ravel()
    return {
        "model": name,
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "precision": float(precision_score(y_true, y_pred, zero_division=0)),
        "recall": float(recall_score(y_true, y_pred, zero_division=0)),
        "f1": float(f1_score(y_true, y_pred, zero_division=0)),
        "roc_auc": float(roc_auc_score(y_true, y_prob)),
        "pr_auc": float(average_precision_score(y_true, y_prob)),
        "false_positive_rate": float(fp / (fp + tn)) if (fp + tn) else 0.0,
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "threshold": threshold,
    }


def print_metrics(m: dict) -> None:
    cm = m["confusion_matrix"]
    print(f"  {m['model']:<16} acc={m['accuracy']:.4f}  prec={m['precision']:.4f}  "
          f"rec={m['recall']:.4f}  f1={m['f1']:.4f}  auc={m['roc_auc']:.4f}  "
          f"fpr={m['false_positive_rate']:.4f}  "
          f"[tn={cm['tn']} fp={cm['fp']} fn={cm['fn']} tp={cm['tp']}]")


# --------------------------------------------------------------------------- #
# Main
# --------------------------------------------------------------------------- #

def select_operating_threshold(sweep: list[dict],
                              max_fpr: float = MAX_FALSE_POSITIVE_RATE) -> float:
    """Choose a threshold on validation data under the false-positive ceiling."""
    eligible = [row for row in sweep if row["false_positive_rate"] <= max_fpr]
    if eligible:
        return float(max(eligible, key=lambda row: row["f1"])["threshold"])
    print(f"[!] No validation threshold reaches FPR <= {max_fpr:.0%}. Using the lowest measured FPR.")
    return float(min(sweep, key=lambda row: (row["false_positive_rate"], -row["f1"]))["threshold"])


def split_evaluation_indices(y: np.ndarray, groups: np.ndarray, *,
                             grouped: bool) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Reserve the test set first, then split the remainder into fit and validation."""
    indices = np.arange(len(y))
    if grouped:
        test_split = GroupShuffleSplit(n_splits=1, test_size=TEST_SIZE, random_state=RANDOM_STATE)
        candidate, test = next(test_split.split(indices, y, groups))
        validation_split = GroupShuffleSplit(n_splits=1, test_size=VALIDATION_SIZE,
                                              random_state=RANDOM_STATE + 1)
        train, validation = next(validation_split.split(candidate, y[candidate], groups[candidate]))
        subsets = candidate[train], candidate[validation], test
    else:
        candidate, test = train_test_split(indices, test_size=TEST_SIZE,
                                           random_state=RANDOM_STATE, stratify=y)
        train, validation = train_test_split(candidate, test_size=VALIDATION_SIZE,
                                              random_state=RANDOM_STATE + 1, stratify=y[candidate])
        subsets = train, validation, test
    if any(len(np.unique(y[subset])) != 2 for subset in subsets):
        raise ValueError("Fit, validation and test partitions each need both classes.")
    return subsets


def run_split(name: str, description: str, X, y, groups, categories,
              train_idx, validation_idx, test_idx) -> tuple[dict, VotingClassifier, np.ndarray]:
    """Fit on training rows, select a threshold on validation, then score the test set."""
    X_train, X_test = X[train_idx], X[test_idx]
    y_train, y_test = y[train_idx], y[test_idx]
    shared = len(set(groups[train_idx]) & set(groups[test_idx]))

    print("\n" + "=" * 72)
    print(f"  {name.upper()} SPLIT - {description}")
    print("=" * 72)
    print(f"[*] Train {len(X_train):,} / Validate {len(validation_idx):,} / Test {len(X_test):,}  "
          f"({shared:,} domains shared by train and test)")

    pos_weight = float((y_train == 0).sum() / max((y_train == 1).sum(), 1))
    ensemble = build_ensemble(scale_pos_weight=pos_weight)
    started = time.perf_counter()
    ensemble.fit(X_train, y_train)
    train_seconds = time.perf_counter() - started
    print(f"[+] Trained in {train_seconds / 60:.1f} min")

    validation_probabilities = ensemble.predict_proba(X[validation_idx])[:, 1]
    sweep = []
    for cutoff in range(5, 101, 5):
        m = evaluate("sweep", y[validation_idx], validation_probabilities, cutoff / 100)
        sweep.append({key: m[key] for key in ("threshold", "precision", "recall", "f1",
                                             "accuracy", "false_positive_rate")})
    operating_threshold = select_operating_threshold(sweep)

    per_model = {}
    for member_name, est in zip([n for n, _ in ensemble.estimators], ensemble.estimators_):
        per_model[member_name] = evaluate(member_name, y_test,
                                          est.predict_proba(X_test)[:, 1])
        print_metrics(per_model[member_name])

    probabilities = ensemble.predict_proba(X_test)[:, 1]
    ensemble_metrics = evaluate("ENSEMBLE", y_test, probabilities)
    print_metrics(ensemble_metrics)

    # Per-category recall at the threshold that ships, not at 0.5: this table
    # is read as "what does the deployed detector catch", and answering it at a
    # threshold the detector does not use would be misleading.
    test_categories = categories[test_idx]
    predicted = probabilities >= operating_threshold
    per_category = {}
    for category in sorted(set(test_categories[y_test == 1])):
        mask = (test_categories == category) & (y_test == 1)
        if mask.sum():
            per_category[str(category)] = {"n": int(mask.sum()),
                                           "recall": float(predicted[mask].mean())}

    at_operating = evaluate("ENSEMBLE @ operating", y_test, probabilities,
                            operating_threshold)
    print(f"\n[*] Operating threshold {operating_threshold:.2f} "
          "(fixed using validation data)")
    print_metrics(at_operating)

    result = {
        "name": name,
        "description": description,
        "train_urls": int(len(X_train)),
        "validation_urls": int(len(validation_idx)),
        "test_urls": int(len(X_test)),
        "domains_in_both_halves": shared,
        "train_seconds": train_seconds,
        "per_model": per_model,
        "ensemble": ensemble_metrics,
        "operating_threshold": operating_threshold,
        "ensemble_at_operating_threshold": at_operating,
        "per_category_recall": per_category,
        "threshold_sweep": sweep,
        "threshold_sweep_partition": "validation",
        "operating_threshold_validation": next(row for row in sweep
                                               if row["threshold"] == operating_threshold),
    }
    return result, ensemble, probabilities


def evaluate_holdout(model, feature_order: list[str], data_dir: str, threshold: float) -> dict | None:
    """Replay the curated fixture at the model cutoff and both offline warning levels."""
    path = os.path.join(data_dir, "holdout.csv")
    if not os.path.isfile(path):
        return None

    frame = pd.read_csv(path)
    y = frame["label"].to_numpy()

    extracted = [extract_features(decode_obfuscation(url)["cleaned_url"]) for url in frame["url"]]
    X = np.array([[float(features[n]) for n in feature_order] for features in extracted],
                 dtype=np.float32)
    prob = model.predict_proba(X)[:, 1]
    model_metrics = evaluate("model only", y, prob, threshold)

    print("\n[*] Curated holdout (includes synthetic positive examples)")
    print_metrics(model_metrics)

    async def score_all():
        scores = []
        for url in frame["url"]:
            result = await perform_scan(url, model=model, feature_order=feature_order,
                                        threshold=threshold)
            if not result["ml"]["available"]:
                raise ValueError("The model failed during holdout inference.")
            scores.append(result["final"]["score"])
        return np.array(scores, dtype=float)

    system_scores = asyncio.run(score_all())
    warning_cutoff = (SAFE_MAX + 1) / 100.0
    system_metrics = evaluate("offline warning", y, system_scores / 100.0, warning_cutoff)
    malicious_metrics = evaluate("offline malicious", y, system_scores / 100.0,
                                 (SUSPICIOUS_MAX + 1) / 100.0)
    print_metrics(system_metrics)
    print_metrics(malicious_metrics)
    errors = [
        {"row": row, "label": int(label), "model_probability": round(float(probability), 3),
         "system_score": int(score)}
        for row, (label, probability, score) in enumerate(zip(y, prob, system_scores, strict=True), 1)
        if (score / 100.0 >= warning_cutoff) != bool(label)
    ]

    return {
        "n": int(len(frame)),
        "legitimate": int((y == 0).sum()),
        "malicious": int((y == 1).sum()),
        "model_only": model_metrics,
        "full_pipeline": system_metrics,
        "offline_malicious": malicious_metrics,
        "model_legit_mean_probability": float(prob[y == 0].mean()),
        "model_malicious_mean_probability": float(prob[y == 1].mean()),
        "system_legit_mean_score": float(system_scores[y == 0].mean()),
        "system_malicious_mean_score": float(system_scores[y == 1].mean()),
        "errors": errors,
    }


def collect_data_hashes(data_dir: str) -> dict[str, str]:
    hashes = {}
    for filename in DATASET_FILES:
        path = Path(data_dir) / filename
        if path.is_file():
            with path.open("rb") as source:
                hashes[filename] = hashlib.file_digest(source, "sha256").hexdigest()
    return hashes


def matrix_cache_key(data_hashes: dict[str, str]) -> str:
    fingerprint = hashlib.sha256(json.dumps(data_hashes, sort_keys=True).encode())
    for source in (Path(__file__), Path(__file__).resolve().parents[1] / "phishguard_triage" / "_features.py"):
        fingerprint.update(source.read_bytes())
    for dependency in ("numpy", "pandas", "tldextract", "idna"):
        fingerprint.update(f"{dependency}=={version(dependency)}\n".encode())
    return fingerprint.hexdigest()


def load_cached_matrix(path: Path, cache_key: str) -> tuple[np.ndarray, ...] | None:
    if not path.is_file():
        return None
    try:
        with np.load(path, allow_pickle=False) as cached:
            if cached["cache_key"].item() != cache_key:
                return None
            arrays = tuple(cached[key] for key in ("X", "y", "groups", "categories", "sources"))
            matrix, *columns = arrays
            if (matrix.ndim == 2 and matrix.shape[1] == len(FEATURE_NAMES)
                    and all(column.shape == (len(matrix),) for column in columns)):
                return arrays
    except (OSError, ValueError, KeyError, EOFError, BadZipFile):
        pass
    return None


def main() -> None:
    parser = argparse.ArgumentParser(description="Train the PhishGuard ensemble")
    parser.add_argument("--data-dir", default=os.path.join(_DIR, "data"))
    parser.add_argument("--sample", type=int, default=0,
                        help="Train on a random subset (fast iteration)")
    parser.add_argument("--no-cache", action="store_true",
                        help="Ignore the cached feature matrix")
    parser.add_argument("--output-dir", type=Path,
                        help="Save model, feature contract and metrics together in a separate folder")
    parser.add_argument("--splits", default="both", choices=["grouped", "random", "both"],
                        help="Which evaluation protocol(s) to run")
    args = parser.parse_args()

    output_dir = args.output_dir
    if output_dir is None and (args.sample or args.splits == "random"):
        output_dir = Path(ARTIFACT_DIR) / "experiment"
    features_path = output_dir / "features.json" if output_dir else Path(FEATURES_JSON_PATH)
    model_path = output_dir / "model.pkl" if output_dir else Path(MODEL_OUTPUT_PATH)
    metrics_path = output_dir / "metrics.json" if output_dir else Path(METRICS_PATH)
    cache_path = output_dir / "dataset_cache.npz" if output_dir else Path(CACHE_PATH)
    model_path.parent.mkdir(parents=True, exist_ok=True)
    metrics_path.parent.mkdir(parents=True, exist_ok=True)
    print("=" * 72)
    print("  PhishGuard - ML Training Pipeline")
    print("=" * 72)

    data_hashes = collect_data_hashes(args.data_dir)
    cache_key = matrix_cache_key(data_hashes)
    cached = None if (args.no_cache or args.sample) else load_cached_matrix(cache_path, cache_key)
    if cached is not None:
        print(f"[*] Loading verified feature matrix from {cache_path}")
        X, y, groups, categories, sources = cached
    else:
        raw = load_and_combine(args.data_dir)
        raw = filter_label_noise(raw, args.data_dir)
        balanced = sample_classes(raw)
        if args.sample:
            balanced = balanced.sample(n=min(args.sample, len(balanced)),
                                       random_state=RANDOM_STATE).reset_index(drop=True)
            print(f"[*] Sub-sampled to {len(balanced):,} URLs for a fast run")
        X, groups = build_matrix(balanced)
        y = balanced["label"].to_numpy()
        categories = balanced["category"].to_numpy(dtype=str)
        sources = balanced["source"].to_numpy(dtype=str)
        if not args.sample:
            np.savez_compressed(cache_path, X=X, y=y, groups=groups.astype(str),
                                categories=categories, sources=sources, cache_key=cache_key)
            print(f"[+] Feature matrix cached to {cache_path}")

    print(f"\n[*] {len(X):,} URLs, {len(FEATURE_NAMES)} features, "
          f"{len(set(groups)):,} distinct registered domains")

    splits: dict[str, dict] = {}
    shipped_model = None

    # Grouped first, and it is the one that ships. Every domain in the test set
    # is one the model has never seen, which is the situation the extension is
    # actually in: a brand-new phishing domain registered an hour ago.
    if args.splits in ("grouped", "both"):
        train_idx, validation_idx, test_idx = split_evaluation_indices(y, groups, grouped=True)
        result, model, probabilities = run_split(
            "grouped", "disjoint registered domains for train, validation and test",
            X, y, groups, categories, train_idx, validation_idx, test_idx)
        splits["grouped"] = result
        shipped_model = model
        print("\n" + classification_report(
            y[test_idx],
            (probabilities >= result["operating_threshold"]).astype(int),
            target_names=["legitimate", "malicious"], digits=4))
        print("  Recall by malicious sub-category:")
        for category, stats in result["per_category_recall"].items():
            print(f"    {category:<22} n={stats['n']:>7,}  recall={stats['recall']:.4f}")

    # Random split second: this is the protocol most published URL-classification
    # results use, so it is the only number comparable to the literature. It is
    # also optimistic, because URLs from one host land on both sides.
    if args.splits in ("random", "both"):
        train_idx, validation_idx, test_idx = split_evaluation_indices(y, groups, grouped=False)
        result, model, _ = run_split(
            "random", "stratified random split (comparable to published benchmarks)",
            X, y, groups, categories, train_idx, validation_idx, test_idx)
        splits["random"] = result
        if shipped_model is None:
            shipped_model = model

    shipped_split = splits.get("grouped") or splits["random"]
    headline_threshold = shipped_split["operating_threshold"]
    holdout = evaluate_holdout(shipped_model, FEATURE_NAMES, args.data_dir, headline_threshold)

    # -- inference latency -------------------------------------------------- #
    bench = X[:2000]
    started = time.perf_counter()
    shipped_model.predict_proba(bench)
    batch_ms = (time.perf_counter() - started) * 1000 / len(bench)
    started = time.perf_counter()
    single = X[:200]
    for row in single:
        shipped_model.predict_proba(row.reshape(1, -1))
    single_ms = (time.perf_counter() - started) * 1000 / len(single)
    print(f"\n[*] Inference: {single_ms:.2f} ms/URL single, {batch_ms:.4f} ms/URL batched")

    # -- persist ------------------------------------------------------------ #
    joblib.dump(shipped_model, model_path, compress=3)
    with features_path.open("w", encoding="utf-8") as fh:
        json.dump({
            "_purpose": "Ordered feature columns - MUST match model.pkl",
            "_generated_by": "ml/train.py",
            "count": len(FEATURE_NAMES),
            "features": FEATURE_NAMES,
            # Travels with the artefact because it is a property of *this*
            # fitted model, not a constant: retrain on different data and the
            # point that meets the false-positive ceiling moves with it.
            "operating_threshold": headline_threshold,
            "max_false_positive_rate": MAX_FALSE_POSITIVE_RATE,
        }, fh, indent=2)
    write_model_manifest(model_path, features_path)

    metrics = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "training_provenance": {"seed": RANDOM_STATE, "data_sha256": data_hashes,
                                "feature_cache_key": cache_key, "requested_sample": args.sample},
        "dataset": {
            "total_urls": int(len(X)),
            "malicious": int(y.sum()),
            "legitimate": int((1 - y).sum()),
            "distinct_domains": int(len(set(groups))),
            "sources": {str(s): int((sources == s).sum()) for s in set(sources.tolist())},
            "categories": {str(c): int((categories == c).sum()) for c in set(categories.tolist())},
        },
        "features": {"count": len(FEATURE_NAMES), "names": FEATURE_NAMES},
        "model": {"members": ["xgboost", "random_forest", "svm"],
                  "voting": "soft", "weights": [5, 2, 1],
                  "shipped_split": "grouped" if "grouped" in splits else "random"},
        "splits": splits,
        "latency_ms": {"single_url": single_ms, "batched_per_url": batch_ms},
        "holdout": holdout,
    }
    # Convenience aliases so downstream readers do not have to know the layout.
    headline = splits.get("grouped") or splits.get("random")
    metrics["ensemble"] = headline["ensemble"]
    metrics["operating_threshold"] = headline["operating_threshold"]
    metrics["ensemble_at_operating_threshold"] = headline["ensemble_at_operating_threshold"]
    metrics["max_false_positive_rate"] = MAX_FALSE_POSITIVE_RATE
    metrics["per_model"] = headline["per_model"]
    metrics["per_category_recall"] = headline["per_category_recall"]

    with metrics_path.open("w", encoding="utf-8") as fh:
        json.dump(metrics, fh, indent=2)

    print(f"\n[+] Model   -> {model_path}")
    print(f"[+] Features-> {features_path}")
    print(f"[+] Metrics -> {metrics_path}")
    if "grouped" in splits and "random" in splits:
        g = splits["grouped"]["ensemble"]
        r = splits["random"]["ensemble"]
        print(f"\n  Grouped split : precision {g['precision']:.4f}  F1 {g['f1']:.4f}")
        print(f"  Random split  : precision {r['precision']:.4f}  F1 {r['f1']:.4f}")
        print("  The gap between them is the memorisation a random split hides.")
    print("\n[PASS] Pipeline complete. Run `python ml/evaluate.py` for the report charts.")


if __name__ == "__main__":
    main()
