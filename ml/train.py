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
import json
import os
import sys
import time
from pathlib import Path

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
from services.threat_intel import SAFE_MAX  # noqa: E402
from ml.estimators import SubsampledClassifier  # noqa: E402
from ml.model_bundle import write_model_manifest  # noqa: E402
from ml.feature_extractor import (FEATURE_NAMES, extract_features,  # noqa: E402
                                  registered_domain)

_DIR = os.path.dirname(os.path.abspath(__file__))
ARTIFACT_DIR = os.path.join(_DIR, "artifacts")
FEATURES_JSON_PATH = os.path.join(_DIR, "features.json")
MODEL_OUTPUT_PATH = os.path.join(_DIR, "model.pkl")
METRICS_PATH = os.path.join(ARTIFACT_DIR, "metrics.json")
CACHE_PATH = os.path.join(ARTIFACT_DIR, "dataset_cache.npz")

RANDOM_STATE = 42
TEST_SIZE = 0.2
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
        feats = extract_features(url)
        rows[i] = [feats.get(name, 0.0) for name in FEATURE_NAMES]
        groups[i] = registered_domain(url)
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
    """Pick the serving threshold from the sweep: best F1 among the points that
    meet the false-positive ceiling.

    0.5 is not a decision, it is a default -- the midpoint of a probability
    that was never calibrated to be read that way. On this data it puts the
    ensemble at a 5.2% false-positive rate, over the ceiling above, while
    leaving F1 short of its own maximum. Both facts are visible in the sweep
    and neither is visible at 0.5 alone.

    Constraint first, then optimise: every candidate that clears the ceiling is
    acceptable to the product, and among those the best F1 is the one that
    wastes the least recall buying that safety. Selecting on F1 alone would
    pick whatever point happens to peak and could sit anywhere on the FPR
    curve; selecting on FPR alone would drive the threshold to 1.0.

    Chosen on the test half of the split it reports, which is the one
    unavoidable optimism in this pipeline: a truly clean estimate needs a third
    split. With 19 candidate points and a single scalar being fitted, the
    overfitting available here is small, but it is not nothing, and the
    curated holdout in `evaluate_holdout` is the check that keeps it honest.
    """
    eligible = [row for row in sweep if row["false_positive_rate"] <= max_fpr]
    if not eligible:
        # Nothing clears the ceiling: report the default rather than silently
        # shipping a threshold that does not meet the requirement.
        print(f"[!] No threshold reaches FPR <= {max_fpr:.0%} - falling back to 0.50")
        return 0.5
    best = max(eligible, key=lambda row: row["f1"])
    return float(best["threshold"])


def run_split(name: str, description: str, X, y, groups, categories,
              train_idx, test_idx) -> tuple[dict, VotingClassifier, np.ndarray]:
    """Fit the ensemble on one split and return its metrics."""
    X_train, X_test = X[train_idx], X[test_idx]
    y_train, y_test = y[train_idx], y[test_idx]
    shared = len(set(groups[train_idx]) & set(groups[test_idx]))

    print("\n" + "=" * 72)
    print(f"  {name.upper()} SPLIT - {description}")
    print("=" * 72)
    print(f"[*] Train {len(X_train):,} / Test {len(X_test):,}  "
          f"({shared:,} domains appear in both halves)")

    pos_weight = float((y_train == 0).sum() / max((y_train == 1).sum(), 1))
    ensemble = build_ensemble(scale_pos_weight=pos_weight)
    started = time.perf_counter()
    ensemble.fit(X_train, y_train)
    train_seconds = time.perf_counter() - started
    print(f"[+] Trained in {train_seconds / 60:.1f} min")

    per_model = {}
    for member_name, est in zip([n for n, _ in ensemble.estimators], ensemble.estimators_):
        per_model[member_name] = evaluate(member_name, y_test,
                                          est.predict_proba(X_test)[:, 1])
        print_metrics(per_model[member_name])

    probabilities = ensemble.predict_proba(X_test)[:, 1]
    ensemble_metrics = evaluate("ENSEMBLE", y_test, probabilities)
    print_metrics(ensemble_metrics)

    # Threshold sweep, for the operating-point chart in the report.
    sweep = []
    for threshold in np.arange(0.05, 0.96, 0.05):
        m = evaluate("sweep", y_test, probabilities, float(threshold))
        sweep.append({"threshold": round(float(threshold), 2),
                      "precision": m["precision"], "recall": m["recall"],
                      "f1": m["f1"], "accuracy": m["accuracy"],
                      "false_positive_rate": m["false_positive_rate"]})

    operating_threshold = select_operating_threshold(sweep)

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
          f"(best F1 with FPR <= {MAX_FALSE_POSITIVE_RATE:.0%})")
    print_metrics(at_operating)

    result = {
        "name": name,
        "description": description,
        "train_urls": int(len(X_train)),
        "test_urls": int(len(X_test)),
        "domains_in_both_halves": shared,
        "train_seconds": train_seconds,
        "per_model": per_model,
        "ensemble": ensemble_metrics,
        "operating_threshold": operating_threshold,
        "ensemble_at_operating_threshold": at_operating,
        "per_category_recall": per_category,
        "threshold_sweep": sweep,
    }
    return result, ensemble, probabilities


def evaluate_holdout(model, feature_order: list[str], data_dir: str) -> dict | None:
    """Score a curated set of real URLs the corpora never saw.

    Reported two ways, because they answer different questions:

    * **Model only** -- the 135-feature ensemble's probability. This is what the
      corpus metrics measure, and it is the number that exposes how much of a
      corpus score fails to transfer.
    * **Full offline pipeline** -- the same model plus obfuscation decoding,
      typosquat detection and the blended 0-100 risk score, i.e. everything the
      backend does that does not require a network call. This is what a user
      actually gets.

    The gap between them is the argument for the layered design. The model is
    trained on 2016-era phishing and has never seen a combosquat on a `.buzz`
    domain; the typosquat and suspicious-TLD layers catch those without the
    model's help.

    The phishing half of the holdout is synthesised from documented campaign
    shapes rather than scraped. Live phishing URLs rot within days and cannot
    responsibly be committed to a public repository.
    """
    path = os.path.join(data_dir, "holdout.csv")
    if not os.path.isfile(path):
        return None

    frame = pd.read_csv(path)
    y = frame["label"].to_numpy()

    X = np.array([[float(extract_features(u).get(n, 0.0)) for n in feature_order]
                  for u in frame["url"]], dtype=np.float32)
    prob = model.predict_proba(X)[:, 1]
    model_metrics = evaluate("model only", y, prob)

    print("\n" + "=" * 72)
    print("  REAL-WORLD HOLDOUT  (curated, never in any corpus)")
    print("=" * 72)
    print_metrics(model_metrics)
    print(f"  {'':16} legitimate mean p={prob[y == 0].mean():.3f}   "
          f"malicious mean p={prob[y == 1].mean():.3f}")

    system_metrics, system_scores = None, None
    try:
        import asyncio
        sys.path.insert(0, os.path.join(os.path.dirname(_DIR), "backend"))
        from services.scanner import perform_scan

        async def score_all():
            out = []
            for url in frame["url"]:
                result = await perform_scan(url, model=model, feature_order=feature_order)
                out.append(result["final"]["score"])
            return out

        system_scores = np.array(asyncio.run(score_all()), dtype=float)
        # "Flagged" means the UI shows anything other than green. A suspicious
        # banner is the product working, not a miss.
        system_metrics = evaluate("full pipeline", y, system_scores / 100.0,
                                  threshold=(SAFE_MAX + 1) / 100.0)
        print_metrics(system_metrics)
        print(f"  {'':16} legitimate mean score={system_scores[y == 0].mean():.1f}   "
              f"malicious mean score={system_scores[y == 1].mean():.1f}")
    except Exception as exc:
        print(f"  [!] full-pipeline holdout unavailable: {exc}")

    reference = system_scores / 100.0 if system_scores is not None else prob
    cutoff = (SAFE_MAX + 1) / 100.0 if system_scores is not None else 0.5
    errors = [{"url": u, "label": int(l), "model_probability": round(float(p), 3),
               "system_score": int(s) if system_scores is not None else None,
               "note": str(n)}
              for u, l, p, s, n in zip(frame["url"], y, prob,
                                       system_scores if system_scores is not None else prob,
                                       frame["note"])
              if (float(s) / (100.0 if system_scores is not None else 1.0) >= cutoff) != bool(l)]

    if errors:
        print(f"\n  {len(errors)} full-pipeline error(s):")
        for e in errors[:14]:
            kind = "FALSE POSITIVE" if e["label"] == 0 else "MISSED"
            print(f"    score={e['system_score']:>3}  model={e['model_probability']:.3f}  "
                  f"{kind:<15} {e['url'][:58]}")
    else:
        print("\n  no full-pipeline errors")

    return {
        "n": int(len(frame)),
        "legitimate": int((y == 0).sum()),
        "malicious": int((y == 1).sum()),
        "model_only": model_metrics,
        "full_pipeline": system_metrics,
        "model_legit_mean_probability": float(prob[y == 0].mean()),
        "model_malicious_mean_probability": float(prob[y == 1].mean()),
        "system_legit_mean_score": (float(system_scores[y == 0].mean())
                                    if system_scores is not None else None),
        "system_malicious_mean_score": (float(system_scores[y == 1].mean())
                                        if system_scores is not None else None),
        "errors": errors,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Train the PhishGuard ensemble")
    parser.add_argument("--data-dir", default=os.path.join(_DIR, "data"))
    parser.add_argument("--sample", type=int, default=0,
                        help="Train on a random subset (fast iteration)")
    parser.add_argument("--no-cache", action="store_true",
                        help="Ignore the cached feature matrix")
    parser.add_argument("--splits", default="both", choices=["grouped", "random", "both"],
                        help="Which evaluation protocol(s) to run")
    args = parser.parse_args()

    os.makedirs(ARTIFACT_DIR, exist_ok=True)
    print("=" * 72)
    print("  PhishGuard - ML Training Pipeline")
    print("=" * 72)

    cache_usable = (not args.no_cache and not args.sample and os.path.isfile(CACHE_PATH))
    if cache_usable:
        print(f"[*] Loading cached feature matrix from {CACHE_PATH}")
        cached = np.load(CACHE_PATH, allow_pickle=True)
        X, y, groups, categories, sources = (cached["X"], cached["y"], cached["groups"],
                                             cached["categories"], cached["sources"])
        if X.shape[1] != len(FEATURE_NAMES):
            print(f"[!] Cache has {X.shape[1]} features, extractor has "
                  f"{len(FEATURE_NAMES)} - rebuilding")
            cache_usable = False

    if not cache_usable:
        raw = load_and_combine(args.data_dir)
        raw = filter_label_noise(raw, args.data_dir)
        balanced = sample_classes(raw)
        if args.sample:
            balanced = balanced.sample(n=min(args.sample, len(balanced)),
                                       random_state=RANDOM_STATE).reset_index(drop=True)
            print(f"[*] Sub-sampled to {len(balanced):,} URLs for a fast run")
        X, groups = build_matrix(balanced)
        y = balanced["label"].to_numpy()
        categories = balanced["category"].to_numpy()
        sources = balanced["source"].to_numpy()
        if not args.sample:
            np.savez_compressed(CACHE_PATH, X=X, y=y, groups=groups,
                                categories=categories, sources=sources)
            print(f"[+] Feature matrix cached to {CACHE_PATH}")

    print(f"\n[*] {len(X):,} URLs, {len(FEATURE_NAMES)} features, "
          f"{len(set(groups)):,} distinct registered domains")

    splits: dict[str, dict] = {}
    shipped_model = None

    # Grouped first, and it is the one that ships. Every domain in the test set
    # is one the model has never seen, which is the situation the extension is
    # actually in: a brand-new phishing domain registered an hour ago.
    if args.splits in ("grouped", "both"):
        gss = GroupShuffleSplit(n_splits=1, test_size=TEST_SIZE, random_state=RANDOM_STATE)
        train_idx, test_idx = next(gss.split(X, y, groups=groups))
        result, model, probabilities = run_split(
            "grouped", "no registered domain appears in both halves (deployment-realistic)",
            X, y, groups, categories, train_idx, test_idx)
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
        train_idx, test_idx = train_test_split(
            np.arange(len(X)), test_size=TEST_SIZE, random_state=RANDOM_STATE, stratify=y)
        result, model, _ = run_split(
            "random", "stratified random split (comparable to published benchmarks)",
            X, y, groups, categories, train_idx, test_idx)
        splits["random"] = result
        if shipped_model is None:
            shipped_model = model

    holdout = evaluate_holdout(shipped_model, FEATURE_NAMES, args.data_dir)

    # -- inference latency -------------------------------------------------- #
    bench = X[:2000]
    started = time.perf_counter()
    shipped_model.predict_proba(bench)
    batch_ms = (time.perf_counter() - started) * 1000 / len(bench)
    started = time.perf_counter()
    for row in X[:200]:
        shipped_model.predict_proba(row.reshape(1, -1))
    single_ms = (time.perf_counter() - started) * 1000 / 200
    print(f"\n[*] Inference: {single_ms:.2f} ms/URL single, {batch_ms:.4f} ms/URL batched")

    # -- persist ------------------------------------------------------------ #
    shipped_split = splits.get("grouped") or splits.get("random")
    headline_threshold = shipped_split["operating_threshold"]

    joblib.dump(shipped_model, MODEL_OUTPUT_PATH, compress=3)
    with open(FEATURES_JSON_PATH, "w", encoding="utf-8") as fh:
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
    write_model_manifest(Path(MODEL_OUTPUT_PATH), Path(FEATURES_JSON_PATH))

    metrics = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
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

    with open(METRICS_PATH, "w", encoding="utf-8") as fh:
        json.dump(metrics, fh, indent=2)

    print(f"\n[+] Model   -> {MODEL_OUTPUT_PATH}")
    print(f"[+] Features-> {FEATURES_JSON_PATH}")
    print(f"[+] Metrics -> {METRICS_PATH}")
    if "grouped" in splits and "random" in splits:
        g = splits["grouped"]["ensemble"]
        r = splits["random"]["ensemble"]
        print(f"\n  Grouped split : precision {g['precision']:.4f}  F1 {g['f1']:.4f}")
        print(f"  Random split  : precision {r['precision']:.4f}  F1 {r['f1']:.4f}")
        print("  The gap between them is the memorisation a random split hides.")
    print("\n[PASS] Pipeline complete. Run `python ml/evaluate.py` for the report charts.")


if __name__ == "__main__":
    main()
