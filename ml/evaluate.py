"""Render every chart used by REPORT.md and README.md.

Reads `ml/artifacts/metrics.json` plus the cached feature matrix, writes PNGs to
`docs/charts/`. Run after `ml/train.py`:

    python ml/evaluate.py

Charts are rendered on a light surface deliberately: GitHub does not invert
images for dark-theme readers, so a chart that assumes a dark page becomes
unreadable for half the audience. A light card on either theme reads fine.
"""

from __future__ import annotations

import json
import os
import sys

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
from matplotlib.colors import LinearSegmentedColormap  # noqa: E402

# The project root must be importable: model.pkl references
# `ml.estimators.SubsampledClassifier`, and unpickling resolves that by import.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from palette import (BASELINE, GRID, INK, INK_MUTED, INK_SECONDARY, SEQUENTIAL,  # noqa: E402
                     SERIES, STATUS, SURFACE, apply_matplotlib_style)
from ml.model_bundle import ModelBundleError, load_verified_model  # noqa: E402

_DIR = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_DIR)
ARTIFACTS = os.path.join(_DIR, "artifacts")
CHARTS = os.path.join(_ROOT, "docs", "charts")
METRICS_PATH = os.path.join(ARTIFACTS, "metrics.json")
CACHE_PATH = os.path.join(ARTIFACTS, "dataset_cache.npz")

BLUES = LinearSegmentedColormap.from_list("phishguard_blues", SEQUENTIAL)


def save(fig, name: str) -> None:
    os.makedirs(CHARTS, exist_ok=True)
    path = os.path.join(CHARTS, name)
    fig.savefig(path, facecolor=SURFACE)
    plt.close(fig)
    print(f"  [+] {os.path.relpath(path, _ROOT)}")


def _label_bars(ax, bars, fmt="{:.3f}", size=8, offset=0.008):
    """Direct labels beat a reader tracing a bar back to a gridline."""
    for bar in bars:
        height = bar.get_height()
        ax.text(bar.get_x() + bar.get_width() / 2, height + offset,
                fmt.format(height), ha="center", va="bottom",
                fontsize=size, color=INK_SECONDARY)


# --------------------------------------------------------------------------- #
# 1. Model comparison
# --------------------------------------------------------------------------- #

def chart_model_comparison(metrics: dict) -> None:
    split = metrics["splits"].get("grouped") or metrics["splits"]["random"]
    members = list(split["per_model"].keys()) + ["ENSEMBLE"]
    rows = [split["per_model"][m] for m in split["per_model"]] + [split["ensemble"]]

    labels = {"xgboost": "XGBoost", "random_forest": "Random Forest",
              "svm": "SVM (RBF approx.)", "ENSEMBLE": "Soft-vote ensemble"}
    measures = [("precision", "Precision", SERIES[0]),
                ("recall", "Recall", SERIES[1]),
                ("f1", "F1", SERIES[2])]

    fig, ax = plt.subplots(figsize=(8.4, 4.2))
    x = np.arange(len(members))
    width = 0.26

    for i, (key, name, colour) in enumerate(measures):
        values = [r[key] for r in rows]
        # 2px surface gap between adjacent bars keeps groups legible.
        bars = ax.bar(x + (i - 1) * width, values, width * 0.92, label=name,
                      color=colour, edgecolor=SURFACE, linewidth=1.5, zorder=3)
        _label_bars(ax, bars)

    ax.set_xticks(x)
    ax.set_xticklabels([labels.get(m, m) for m in members])
    ax.set_ylim(0.5, 1.04)
    ax.set_ylabel("Score")
    ax.set_title(f"Ensemble members vs the ensemble\n"
                 f"{split['description']}", fontsize=12)
    ax.legend(ncol=3, loc="upper left", bbox_to_anchor=(0, 1.0))
    ax.grid(axis="x", visible=False)
    save(fig, "model_comparison.png")


# --------------------------------------------------------------------------- #
# 2. Split-protocol comparison -- the honesty chart
# --------------------------------------------------------------------------- #

def chart_split_comparison(metrics: dict) -> None:
    splits = metrics["splits"]
    if "grouped" not in splits or "random" not in splits:
        return

    measures = [("precision", "Precision"), ("recall", "Recall"),
                ("f1", "F1"), ("accuracy", "Accuracy")]
    grouped = [splits["grouped"]["ensemble"][k] for k, _ in measures]
    random_ = [splits["random"]["ensemble"][k] for k, _ in measures]

    fig, ax = plt.subplots(figsize=(8.4, 4.2))
    x = np.arange(len(measures))
    width = 0.36

    b1 = ax.bar(x - width / 2, random_, width * 0.94, label="Random split (optimistic)",
                color=SERIES[1], edgecolor=SURFACE, linewidth=1.5, zorder=3)
    b2 = ax.bar(x + width / 2, grouped, width * 0.94,
                label="Grouped by domain (deployment-realistic)",
                color=SERIES[0], edgecolor=SURFACE, linewidth=1.5, zorder=3)
    _label_bars(ax, b1)
    _label_bars(ax, b2)

    # Deltas sit above the pair, clear of both bars. Inside the bars they
    # landed on saturated fill and became unreadable.
    for i, (r, g) in enumerate(zip(random_, grouped)):
        ax.annotate(f"−{(r - g) * 100:.1f} pts", xy=(i, max(r, g) + 0.038),
                    ha="center", fontsize=9, color=STATUS["malicious"], weight="600")

    ax.set_xticks(x)
    ax.set_xticklabels([n for _, n in measures])
    ax.set_ylim(0.5, 1.10)
    ax.set_ylabel("Score")
    ax.set_title("The same model, two evaluation protocols\n"
                 "The gap is memorisation a random split hides", fontsize=12)
    ax.legend(ncol=2, loc="lower center", bbox_to_anchor=(0.5, -0.26))
    ax.grid(axis="x", visible=False)
    save(fig, "split_comparison.png")


# --------------------------------------------------------------------------- #
# 3. Confusion matrix
# --------------------------------------------------------------------------- #

def chart_confusion(metrics: dict) -> None:
    split = metrics["splits"].get("grouped") or metrics["splits"]["random"]
    cm = split["ensemble"]["confusion_matrix"]
    grid = np.array([[cm["tn"], cm["fp"]], [cm["fn"], cm["tp"]]])
    normalised = grid / grid.sum(axis=1, keepdims=True)

    fig, ax = plt.subplots(figsize=(5.6, 4.6))
    ax.imshow(normalised, cmap=BLUES, vmin=0, vmax=1)

    names = ["Legitimate", "Malicious"]
    ax.set_xticks([0, 1], [f"Predicted\n{n.lower()}" for n in names])
    ax.set_yticks([0, 1], [f"Actually\n{n.lower()}" for n in names])

    for i in range(2):
        for j in range(2):
            # Ink flips on the dark end of the ramp so the number stays readable.
            colour = "#ffffff" if normalised[i, j] > 0.55 else INK
            ax.text(j, i, f"{grid[i, j]:,}\n{normalised[i, j]:.1%}",
                    ha="center", va="center", color=colour, fontsize=11, weight="600")

    ax.set_title("Confusion matrix - grouped split, threshold 0.50", fontsize=12)
    ax.grid(False)
    for spine in ax.spines.values():
        spine.set_visible(False)
    save(fig, "confusion_matrix.png")


# --------------------------------------------------------------------------- #
# 4. Threshold sweep
# --------------------------------------------------------------------------- #

def chart_threshold_sweep(metrics: dict) -> None:
    split = metrics["splits"].get("grouped") or metrics["splits"]["random"]
    sweep = split.get("threshold_sweep")
    if not sweep:
        return

    thresholds = [s["threshold"] for s in sweep]
    fig, ax = plt.subplots(figsize=(8.4, 4.2))

    for key, name, colour in [("precision", "Precision", SERIES[0]),
                              ("recall", "Recall", SERIES[1]),
                              ("f1", "F1", SERIES[2])]:
        ax.plot(thresholds, [s[key] for s in sweep], linewidth=2,
                color=colour, label=name, zorder=3)

    best = max(sweep, key=lambda s: s["f1"])
    ax.axvline(best["threshold"], color=BASELINE, linewidth=1.2,
               linestyle="--", zorder=2)
    ax.annotate(f"F1 peaks at {best['threshold']:.2f}\n({best['f1']:.3f})",
                xy=(best["threshold"], best["f1"]),
                xytext=(best["threshold"] + 0.06, best["f1"] - 0.16),
                fontsize=9, color=INK_SECONDARY,
                arrowprops=dict(arrowstyle="-", color=BASELINE, linewidth=1))
    threshold = float(split.get("operating_threshold", 0.5))
    ax.axvline(threshold, color=STATUS["warning"], linewidth=1.2, zorder=2)
    ax.annotate(f"operating threshold {threshold:.2f}",
                xy=(threshold, 0.52), xytext=(threshold + 0.03, 0.52),
                fontsize=8.5, color=INK_MUTED)

    ax.set_xlabel("Decision threshold")
    ax.set_ylabel("Score")
    ax.set_ylim(0.45, 1.02)
    partition = split.get("threshold_sweep_partition", "historical test")
    ax.set_title(f"Precision and recall by threshold ({partition} partition)", fontsize=12)
    ax.legend(ncol=3)
    save(fig, "threshold_sweep.png")


# --------------------------------------------------------------------------- #
# 5. Per-category recall
# --------------------------------------------------------------------------- #

def chart_category_recall(metrics: dict) -> None:
    split = metrics["splits"].get("grouped") or metrics["splits"]["random"]
    per_category = split.get("per_category_recall") or {}
    if not per_category:
        return

    pretty = {"phishing": "Phishing", "defacement": "Defacement",
              "malware": "Malware", "malware_distribution": "Malware dist.\n(URLhaus)"}
    items = sorted(per_category.items(), key=lambda kv: kv[1]["recall"])
    names = [pretty.get(k, k) for k, _ in items]
    values = [v["recall"] for _, v in items]
    counts = [v["n"] for _, v in items]

    fig, ax = plt.subplots(figsize=(7.6, 3.8))
    bars = ax.barh(names, values, height=0.6, color=SERIES[0],
                   edgecolor=SURFACE, linewidth=1.5, zorder=3)
    for bar, value, count in zip(bars, values, counts):
        ax.text(value + 0.008, bar.get_y() + bar.get_height() / 2,
                f"{value:.1%}  (n={count:,})", va="center", fontsize=9,
                color=INK_SECONDARY)

    ax.set_xlim(0, 1.12)
    ax.set_xlabel("Recall")
    ax.set_title("Recall by attack type - phishing is the hardest class\n"
                 "Phishing URLs mimic legitimate structure; malware URLs rarely bother",
                 fontsize=12)
    ax.grid(axis="y", visible=False)
    save(fig, "category_recall.png")


# --------------------------------------------------------------------------- #
# 6. Feature importance
# --------------------------------------------------------------------------- #

def chart_feature_importance(metrics: dict) -> None:
    try:
        model, names, _ = load_verified_model()
    except ModelBundleError as exc:
        print(f"  [!] Feature importance unavailable. {exc}")
        return
    try:
        xgb = dict(zip([n for n, _ in model.estimators], model.estimators_))["xgboost"]
        importances = xgb.feature_importances_
    except Exception as exc:
        print(f"  [!] Could not read feature importances: {exc}")
        return

    order = np.argsort(importances)[-20:]
    fig, ax = plt.subplots(figsize=(7.8, 6.2))
    bars = ax.barh([names[i] for i in order], importances[order], height=0.68,
                   color=SERIES[0], edgecolor=SURFACE, linewidth=1.2, zorder=3)
    for bar, value in zip(bars, importances[order]):
        ax.text(value + max(importances) * 0.012,
                bar.get_y() + bar.get_height() / 2, f"{value:.3f}",
                va="center", fontsize=8, color=INK_SECONDARY)

    ax.set_xlabel("XGBoost gain importance")
    ax.set_xlim(0, max(importances) * 1.16)
    ax.set_title("Top 20 of 135 features\n"
                 "No provenance artefacts in the list - these are URL properties",
                 fontsize=12)
    ax.grid(axis="y", visible=False)
    ax.tick_params(axis="y", labelsize=8.5)
    save(fig, "feature_importance.png")


# --------------------------------------------------------------------------- #
# 7. Dataset composition
# --------------------------------------------------------------------------- #

def chart_dataset(metrics: dict) -> None:
    categories = metrics["dataset"]["categories"]
    pretty = {"benign": "Benign", "phishing": "Phishing", "defacement": "Defacement",
              "malware": "Malware", "malware_distribution": "Malware dist."}
    items = sorted(categories.items(), key=lambda kv: -kv[1])
    names = [pretty.get(k, k) for k, _ in items]
    values = [v for _, v in items]
    # Benign is the negative class; everything else is a positive sub-class.
    colours = [SERIES[2] if k == "benign" else SERIES[0] for k, _ in items]

    fig, ax = plt.subplots(figsize=(7.8, 3.8))
    bars = ax.bar(names, values, width=0.62, color=colours,
                  edgecolor=SURFACE, linewidth=1.5, zorder=3)
    for bar, value in zip(bars, values):
        ax.text(bar.get_x() + bar.get_width() / 2, value + max(values) * 0.02,
                f"{value:,}", ha="center", fontsize=9, color=INK_SECONDARY)

    total = metrics["dataset"]["total_urls"]
    ax.set_ylim(0, max(values) * 1.16)
    ax.set_ylabel("URLs")
    ax.set_title(f"Balanced training corpus - {total:,} URLs\n"
                 f"{metrics['dataset']['malicious']:,} malicious / "
                 f"{metrics['dataset']['legitimate']:,} legitimate, "
                 f"{metrics['dataset']['distinct_domains']:,} distinct domains",
                 fontsize=12)
    ax.grid(axis="x", visible=False)
    save(fig, "dataset_composition.png")


# --------------------------------------------------------------------------- #
# 8. Leakage demonstration
# --------------------------------------------------------------------------- #

def chart_leakage(metrics: dict) -> None:
    """Show, not assert, why the original features leaked.

    Re-extracts the *old* `domain_length` (urlparse without canonicalisation)
    over a sample and plots it by label. The old pipeline's separation came
    almost entirely from this: bare URLs scored 0 and came disproportionately
    from one corpus.
    """
    if not os.path.isfile(CACHE_PATH):
        return
    from urllib.parse import urlparse

    data_dir = os.path.join(_DIR, "data")
    iscx = os.path.join(data_dir, "iscx_url_2016.csv")
    tranco = os.path.join(data_dir, "tranco_top1m.csv")
    if not (os.path.isfile(iscx) and os.path.isfile(tranco)):
        return

    import pandas as pd
    mal = pd.read_csv(iscx, nrows=60000)
    mal = mal[mal["type"] != "benign"]["url"].head(15000).tolist()
    legit = ["https://" + d for d in
             pd.read_csv(tranco, header=None, names=["r", "d"], nrows=15000)["d"]]

    def old_domain_length(url: str) -> int:
        return len(urlparse(url).netloc.split("@")[-1].split(":")[0])

    mal_zero = sum(old_domain_length(u) == 0 for u in mal) / len(mal)
    legit_zero = sum(old_domain_length(u) == 0 for u in legit) / len(legit)

    fig, ax = plt.subplots(figsize=(7.4, 3.6))
    bars = ax.bar(["Malicious rows\n(ISCX)", "Legitimate rows\n(Tranco)"],
                  [mal_zero, legit_zero], width=0.5,
                  color=[STATUS["malicious"], STATUS["safe"]],
                  edgecolor=SURFACE, linewidth=1.5, zorder=3)
    for bar, value in zip(bars, [mal_zero, legit_zero]):
        ax.text(bar.get_x() + bar.get_width() / 2, value + 0.025, f"{value:.1%}",
                ha="center", fontsize=11, color=INK, weight="600")

    ax.set_ylim(0, 1.15)
    ax.set_ylabel("Share with domain_length == 0")
    ax.set_title("The bug that made the old model look good\n"
                 "`domain_length == 0` was a near-perfect label - and it only "
                 "encoded which CSV the row came from", fontsize=12)
    ax.grid(axis="x", visible=False)
    save(fig, "leakage_demo.png")


# --------------------------------------------------------------------------- #
# 9. Corpus metrics vs the real world
# --------------------------------------------------------------------------- #

def chart_holdout(metrics: dict) -> None:
    """The chart that matters most: does the corpus score transfer?"""
    holdout = metrics.get("holdout")
    if not holdout or not holdout.get("full_pipeline"):
        return

    grouped = (metrics["splits"].get("grouped") or metrics["splits"]["random"])["ensemble"]
    groups = [
        ("Corpus test set\n(grouped split)", grouped, SERIES[0]),
        ("Real-world holdout\nmodel only", holdout["model_only"], SERIES[1]),
        ("Real-world holdout\nfull pipeline", holdout["full_pipeline"], SERIES[2]),
    ]
    measures = ["precision", "recall", "f1"]
    labels = ["Precision", "Recall", "F1"]

    fig, ax = plt.subplots(figsize=(8.6, 4.4))
    x = np.arange(len(measures))
    width = 0.26

    for i, (name, source, colour) in enumerate(groups):
        values = [source[m] for m in measures]
        bars = ax.bar(x + (i - 1) * width, values, width * 0.9, label=name,
                      color=colour, edgecolor=SURFACE, linewidth=1.5, zorder=3)
        _label_bars(ax, bars, offset=0.012)

    ax.set_xticks(x)
    ax.set_xticklabels(labels)
    ax.set_ylim(0, 1.16)
    ax.set_ylabel("Score")
    ax.set_title("Corpus scores do not transfer to the live web\n"
                 "and the layers above the model are what closes the gap",
                 fontsize=12)
    ax.legend(ncol=3, loc="lower center", bbox_to_anchor=(0.5, -0.30), fontsize=8.5)
    ax.grid(axis="x", visible=False)
    save(fig, "holdout_comparison.png")


# --------------------------------------------------------------------------- #

# --------------------------------------------------------------------------- #
# 10. Leakage ablation
# --------------------------------------------------------------------------- #

def chart_ablation(metrics: dict) -> None:
    """The 96.7% headline, then one protocol change at a time.

    Horizontal because the rung labels are phrases, not words, and a vertical
    arrangement would either rotate them or truncate them. Ordered top-down in
    the order the changes were applied, so the eye reads the decline the same
    way the report narrates it.

    Precision and F1 only. Recall moves in both directions along the ladder --
    dropping defacement removes an easy class, the real base rate makes the
    negative class dominant -- so plotting it here would invite the reader to
    read a trend into a quantity that has none.
    """
    path = os.path.join(ARTIFACTS, "ablation.json")
    if not os.path.isfile(path):
        print("  [ ] ablation.json not found - run `python ml/ablation.py`")
        return
    with open(path, encoding="utf-8") as fh:
        payload = json.load(fh)

    rungs = payload.get("rungs", [])
    if not rungs:
        return

    labels = [r["headline"] for r in rungs]
    precision = [r["precision"] for r in rungs]
    f1 = [r["f1"] for r in rungs]

    fig, ax = plt.subplots(figsize=(9.0, 0.78 * len(rungs) + 2.0))
    y = np.arange(len(rungs))[::-1]
    height = 0.36

    b1 = ax.barh(y + height / 2, precision, height * 0.94, label="Precision",
                 color=SERIES[0], edgecolor=SURFACE, linewidth=1.5, zorder=3)
    b2 = ax.barh(y - height / 2, f1, height * 0.94, label="F1",
                 color=SERIES[1], edgecolor=SURFACE, linewidth=1.5, zorder=3)

    for bars, values in ((b1, precision), (b2, f1)):
        for bar, value in zip(bars, values):
            ax.text(value + 0.008, bar.get_y() + bar.get_height() / 2,
                    f"{value:.3f}", va="center", ha="left",
                    fontsize=8.5, color=INK_SECONDARY)

    # What each change cost, against the rung above it.
    for i in range(1, len(rungs)):
        delta = (precision[i] - precision[i - 1]) * 100
        if abs(delta) < 0.05:
            continue
        colour = STATUS["malicious"] if delta < 0 else STATUS["safe"]
        sign = "−" if delta < 0 else "+"
        ax.annotate(f"{sign}{abs(delta):.1f} pts precision",
                    xy=(0.012, y[i] + height / 2 + 0.30), ha="left", va="center",
                    fontsize=8.5, color=colour, weight="600", zorder=4)

    ax.set_yticks(y)
    ax.set_yticklabels(labels)
    ax.set_xlim(0, 1.12)
    ax.set_xlabel("Score")
    ax.set_title("What the 96.7% was measuring\n"
                 "Each rung changes one thing about the protocol, not the model",
                 fontsize=12)
    ax.legend(ncol=2, loc="lower right", bbox_to_anchor=(1.0, -0.02))
    ax.grid(axis="y", visible=False)
    save(fig, "ablation_ladder.png")


def main() -> None:
    if not os.path.isfile(METRICS_PATH):
        print(f"[ERROR] {METRICS_PATH} not found. Run `python ml/train.py` first.")
        sys.exit(1)

    apply_matplotlib_style()
    with open(METRICS_PATH, encoding="utf-8") as fh:
        metrics = json.load(fh)

    print(f"Rendering charts into {os.path.relpath(CHARTS, _ROOT)}/ ...")
    for name, fn in [
        ("model comparison", chart_model_comparison),
        ("split comparison", chart_split_comparison),
        ("confusion matrix", chart_confusion),
        ("threshold sweep", chart_threshold_sweep),
        ("category recall", chart_category_recall),
        ("feature importance", chart_feature_importance),
        ("dataset composition", chart_dataset),
        ("leakage demo", chart_leakage),
        ("holdout comparison", chart_holdout),
        ("leakage ablation", chart_ablation),
    ]:
        try:
            fn(metrics)
        except Exception as exc:
            print(f"  [!] {name} failed: {exc}")

    print("\nDone. Charts are referenced from docs/REPORT.md and README.md.")


if __name__ == "__main__":
    main()
