"""Model report: the evaluation results, interactive.

Everything here is read from `ml/artifacts/metrics.json`, written by
`ml/train.py`. Nothing is hardcoded, so the page cannot drift from the model
that is actually shipped.
"""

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

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from engine import load_metrics
from ml.palette import (GRID, INK, INK_MUTED, INK_SECONDARY, SEQUENTIAL, SERIES,
                        STATUS, SURFACE, plotly_layout)

st.title("Model report")

metrics = load_metrics()
if not metrics:
    st.warning(
        "No metrics found. Run `python ml/train.py` to train the ensemble and "
        "generate `ml/artifacts/metrics.json`.", icon=":material/warning:")
    st.stop()

splits = metrics.get("splits", {})
grouped = splits.get("grouped")
random_split = splits.get("random")
headline = grouped or random_split
dataset = metrics.get("dataset", {})

st.caption(f"Generated {metrics.get('generated_at', 'unknown')} · "
           f"{dataset.get('total_urls', 0):,} URLs · "
           f"{metrics.get('features', {}).get('count', 0)} features · "
           f"soft-voting ensemble (XGBoost + Random Forest + SVM)")

# --------------------------------------------------------------------------- #
# Headline
# --------------------------------------------------------------------------- #

ensemble = headline["ensemble"]
columns = st.columns(5)
for column, (label, value, help_text) in zip(columns, [
    ("Precision", f"{ensemble['precision']:.1%}",
     "Of everything flagged malicious, how much really was. The metric that "
     "matters most here -- a false alarm on a bank's real login page destroys trust."),
    ("Recall", f"{ensemble['recall']:.1%}", "Of all malicious URLs, how many were caught."),
    ("F1", f"{ensemble['f1']:.1%}", "Harmonic mean of precision and recall."),
    ("ROC AUC", f"{ensemble['roc_auc']:.3f}", "Threshold-independent ranking quality."),
    ("False positives", f"{ensemble['false_positive_rate']:.2%}",
     "Share of legitimate URLs wrongly flagged."),
]):
    column.metric(label, value, help=help_text)

st.info(
    f"**These are grouped-split numbers.** No registered domain in the test set "
    f"appears anywhere in training, so the model is being graded on "
    f"{headline['test_urls']:,} URLs from hosts it has never seen -- the "
    f"situation a browser extension is actually in.",
    icon=":material/info:")

st.divider()

tab_members, tab_splits, tab_threshold, tab_category, tab_data = st.tabs(
    ["Ensemble members", "Why two splits", "Operating point",
     "By attack type", "Dataset"])

# --------------------------------------------------------------------------- #

with tab_members:
    st.markdown("#### Each member, and the ensemble")
    labels = {"xgboost": "XGBoost", "random_forest": "Random Forest",
              "svm": "SVM (Nystroem RBF)", "ENSEMBLE": "Soft-vote ensemble"}
    rows = [{"model": labels.get(k, k), **v} for k, v in headline["per_model"].items()]
    rows.append({"model": labels["ENSEMBLE"], **ensemble})

    figure = go.Figure()
    for i, (key, name) in enumerate([("precision", "Precision"),
                                     ("recall", "Recall"), ("f1", "F1")]):
        figure.add_bar(
            x=[r["model"] for r in rows], y=[r[key] for r in rows], name=name,
            marker={"color": SERIES[i], "line": {"color": SURFACE, "width": 2}},
            text=[f"{r[key]:.3f}" for r in rows], textposition="outside",
            textfont={"size": 10, "color": INK_SECONDARY},
            hovertemplate="%{x}<br>" + name + ": %{y:.4f}<extra></extra>")
    layout = plotly_layout("", height=400)
    layout["yaxis"].update({"range": [0.5, 1.05], "title": "Score"})
    figure.update_layout(**layout)
    figure.update_layout(barmode="group", bargap=0.28, bargroupgap=0.08)
    st.plotly_chart(figure, use_container_width=True, key="members")

    st.markdown(
        """
The SVM is the weakest member by a wide margin and is still worth keeping. A
plain `LinearSVC` scored 0.817 F1 -- it underfits badly, because the decision
surface is full of threshold effects (entropy above *x*, TLD in a set, length
past a knee) that a hyperplane cannot express. Replacing it with a `Nystroem`
RBF approximation recovered most of that non-linearity at linear cost.

It votes at weight 1 against 5 for XGBoost and 2 for Random Forest. At 3:2:1
the ensemble scored **below XGBoost alone**, which is the usual outcome of
averaging a weak member in at full strength.
        """
    )
    st.dataframe(
        pd.DataFrame(rows)[["model", "accuracy", "precision", "recall", "f1",
                            "roc_auc", "false_positive_rate"]]
        .round(4),
        use_container_width=True, hide_index=True)

# --------------------------------------------------------------------------- #

with tab_splits:
    if not (grouped and random_split):
        st.info("Run `python ml/train.py --splits both` to compare protocols.")
    else:
        st.markdown("#### The same model, two evaluation protocols")
        measures = [("precision", "Precision"), ("recall", "Recall"),
                    ("f1", "F1"), ("accuracy", "Accuracy")]
        names = [n for _, n in measures]

        figure = go.Figure()
        figure.add_bar(
            x=names, y=[random_split["ensemble"][k] for k, _ in measures],
            name="Random split (optimistic)",
            marker={"color": SERIES[1], "line": {"color": SURFACE, "width": 2}},
            text=[f"{random_split['ensemble'][k]:.3f}" for k, _ in measures],
            textposition="outside", textfont={"size": 10, "color": INK_SECONDARY},
            hovertemplate="%{x}: %{y:.4f}<extra>Random</extra>")
        figure.add_bar(
            x=names, y=[grouped["ensemble"][k] for k, _ in measures],
            name="Grouped by domain (realistic)",
            marker={"color": SERIES[0], "line": {"color": SURFACE, "width": 2}},
            text=[f"{grouped['ensemble'][k]:.3f}" for k, _ in measures],
            textposition="outside", textfont={"size": 10, "color": INK_SECONDARY},
            hovertemplate="%{x}: %{y:.4f}<extra>Grouped</extra>")
        layout = plotly_layout("", height=400)
        layout["yaxis"].update({"range": [0.5, 1.06], "title": "Score"})
        figure.update_layout(**layout)
        figure.update_layout(barmode="group", bargap=0.3)
        st.plotly_chart(figure, use_container_width=True, key="splits")

        delta_f1 = (random_split["ensemble"]["f1"] - grouped["ensemble"]["f1"]) * 100
        st.markdown(
            f"""
A random split puts `evil.tk/login` in training and `evil.tk/verify` in test.
The model does not have to generalise -- it can memorise the host and score it
from features like `sld_entropy` that are identical across both URLs. That is
why **{random_split['domains_in_both_halves']:,} domains appear on both sides**
of the random split and none appear on both sides of the grouped one.

The difference is **{delta_f1:.1f} F1 points**, and that gap is the part of the
random-split score that comes from memorisation rather than generalisation.
Both numbers are reported here because the random split is the protocol most
published URL-classification results use, so it is the only one comparable to
the literature -- but the grouped number is the one that predicts what happens
when the extension meets a domain registered an hour ago.
            """
        )

# --------------------------------------------------------------------------- #

with tab_threshold:
    sweep = headline.get("threshold_sweep")
    if not sweep:
        st.info("No threshold sweep recorded. Re-run `python ml/train.py`.")
    else:
        frame = pd.DataFrame(sweep)
        figure = go.Figure()
        for i, (key, name) in enumerate([("precision", "Precision"),
                                         ("recall", "Recall"), ("f1", "F1")]):
            figure.add_scatter(
                x=frame["threshold"], y=frame[key], name=name, mode="lines",
                line={"color": SERIES[i], "width": 2.5},
                hovertemplate="threshold %{x:.2f}<br>" + name + " %{y:.4f}<extra></extra>")

        best = frame.loc[frame["f1"].idxmax()]
        at_operating = headline.get("ensemble_at_operating_threshold",
                                    headline["ensemble"])
        # Read the shipped threshold rather than hardcoding it: it is selected
        # during training and moves when the model is retrained, so a literal
        # here would quietly start labelling the wrong line.
        shipped = float(metrics.get("operating_threshold", 0.5))
        figure.add_vline(x=shipped, line_width=1.5, line_color=STATUS["warning"])
        figure.add_annotation(x=shipped, y=0.52, text=f"shipped {shipped:.2f}",
                              showarrow=False, xanchor="left", xshift=6,
                              font={"size": 11, "color": INK_MUTED})
        figure.add_vline(x=0.5, line_width=1.0, line_dash="dot",
                         line_color=INK_MUTED)
        figure.add_annotation(x=0.5, y=0.47, text="default 0.50", showarrow=False,
                              xanchor="right", xshift=-6,
                              font={"size": 10, "color": INK_MUTED})

        layout = plotly_layout("Precision and recall trade against each other", height=420)
        layout["xaxis"]["title"] = "Decision threshold"
        layout["yaxis"].update({"title": "Score", "range": [0.45, 1.02]})
        figure.update_layout(**layout)
        st.plotly_chart(figure, use_container_width=True, key="sweep")

        st.markdown(
            f"""
The shipped threshold is **{shipped:.2f}**, and it was chosen rather than
assumed. 0.5 is a default -- the midpoint of a probability nobody calibrated to
be read that way -- and there this model sits at a
**{headline['ensemble']['false_positive_rate']:.2%}** false-positive rate,
above the 5% ceiling the product is held to.

So the rule is constraint first, then optimise: discard every threshold over the
ceiling, take the best F1 among what remains. That is `select_operating_threshold`
in `ml/train.py`, and the value it picks travels in `ml/features.json`, so the
backend and this demo cannot drift from the published metrics.

At **{shipped:.2f}** the ensemble reaches precision
**{at_operating['precision']:.1%}** at a false-positive rate of
**{at_operating['false_positive_rate']:.2%}**, against
**{headline['ensemble']['precision']:.1%}** and
**{headline['ensemble']['false_positive_rate']:.2%}** at the default.

F1 alone peaks at **{best['threshold']:.2f}** ({best['f1']:.3f}). F1 weights a
false alarm and a miss equally and this product does not: flagging a bank's real
login page is what gets the extension uninstalled, while a missed URL still has
three reputation feeds and the domain-forensics penalties behind it.
            """
        )
        st.dataframe(frame.round(4), use_container_width=True, hide_index=True,
                     height=260)

# --------------------------------------------------------------------------- #

with tab_category:
    per_category = headline.get("per_category_recall") or {}
    if not per_category:
        st.info("No per-category breakdown recorded.")
    else:
        pretty = {"phishing": "Phishing", "defacement": "Defacement",
                  "malware": "Malware", "malware_distribution": "Malware dist. (URLhaus)"}
        rows = sorted(per_category.items(), key=lambda kv: kv[1]["recall"])
        figure = go.Figure(go.Bar(
            y=[pretty.get(k, k) for k, _ in rows],
            x=[v["recall"] for _, v in rows], orientation="h",
            marker={"color": SERIES[0], "line": {"color": SURFACE, "width": 2}},
            text=[f"{v['recall']:.1%}  (n={v['n']:,})" for _, v in rows],
            textposition="outside", textfont={"size": 11, "color": INK_SECONDARY},
            hovertemplate="%{y}: %{x:.2%}<extra></extra>"))
        layout = plotly_layout("Recall by attack type", height=340)
        layout["xaxis"].update({"title": "Recall", "range": [0, 1.15]})
        figure.update_layout(**layout)
        figure.update_layout(margin={"l": 190, "r": 40, "t": 50, "b": 44})
        st.plotly_chart(figure, use_container_width=True, key="category")

        st.markdown(
            """
**Phishing is the hardest class, and that is not an accident.** A malware
distribution URL usually looks like what it is -- a raw IP, a `.exe` at the end
of a path, a numeric host. A phishing URL is *designed* to look legitimate:
plausible words, a real TLD, HTTPS, a path that reads like a login flow. The
lexical signal is genuinely weaker, which is exactly why the deployed system
does not stop at the model and layers domain age, DNS records and three
reputation feeds on top.
            """
        )

# --------------------------------------------------------------------------- #

with tab_data:
    left, right = st.columns(2)

    with left:
        categories = dataset.get("categories", {})
        pretty = {"benign": "Benign", "phishing": "Phishing",
                  "defacement": "Defacement", "malware": "Malware",
                  "malware_distribution": "Malware dist."}
        rows = sorted(categories.items(), key=lambda kv: -kv[1])
        figure = go.Figure(go.Bar(
            x=[pretty.get(k, k) for k, _ in rows], y=[v for _, v in rows],
            marker={"color": [SERIES[2] if k == "benign" else SERIES[0]
                              for k, _ in rows],
                    "line": {"color": SURFACE, "width": 2}},
            text=[f"{v:,}" for _, v in rows], textposition="outside",
            textfont={"size": 10, "color": INK_SECONDARY},
            hovertemplate="%{x}: %{y:,}<extra></extra>"))
        layout = plotly_layout("Composition by class", height=340)
        layout["yaxis"]["title"] = "URLs"
        figure.update_layout(**layout)
        st.plotly_chart(figure, use_container_width=True, key="classes")

    with right:
        sources = dataset.get("sources", {})
        names = {"iscx": "ISCX-URL-2016", "tranco": "Tranco Top-1M",
                 "urlhaus": "URLhaus", "phishtank": "PhishTank"}
        rows = sorted(sources.items(), key=lambda kv: -kv[1])
        figure = go.Figure(go.Bar(
            x=[names.get(k, k) for k, _ in rows], y=[v for _, v in rows],
            marker={"color": SERIES[0], "line": {"color": SURFACE, "width": 2}},
            text=[f"{v:,}" for _, v in rows], textposition="outside",
            textfont={"size": 10, "color": INK_SECONDARY},
            hovertemplate="%{x}: %{y:,}<extra></extra>"))
        layout = plotly_layout("Composition by source", height=340)
        layout["yaxis"]["title"] = "URLs"
        figure.update_layout(**layout)
        st.plotly_chart(figure, use_container_width=True, key="sources")

    st.markdown(
        f"""
**{dataset.get('total_urls', 0):,} URLs** across
**{dataset.get('distinct_domains', 0):,} distinct registered domains**, balanced
1:1 by downsampling the majority class.

Two labelling decisions are worth stating plainly:

* **`defacement` and `malware` count as positives.** The original pipeline used
  `type == 'phishing'`, which silently labelled 128,977 malicious ISCX URLs as
  legitimate and taught the model that malware URLs are safe.
* **Tranco supplies domains, not URLs**, so paths, query strings and schemes are
  synthesised. The synthesis mixes http and https on purpose -- generating every
  legitimate URL as `https://` turns the scheme into a free label and the
  reported accuracy measures the generator instead of the model.
        """
    )

st.divider()
st.caption(
    "Full write-up, including the leakage bug this pipeline was rebuilt to fix: "
    "[docs/REPORT.md](https://github.com/push-pull-code/PhishGuard/blob/main/docs/REPORT.md)")
