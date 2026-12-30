"""Bulk scan: paste many URLs, get a sortable verdict table."""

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

import io

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from ml.palette import INK_SECONDARY, SERIES, STATUS, SURFACE, plotly_layout
from streamlit_app import get_engine

engine = get_engine()
status = engine.status()

st.title("Bulk scan")
st.caption(
    "Paste up to 50 URLs. Network lookups are off by default so a batch returns "
    "in about a second instead of a minute -- the single-URL view is where the "
    "live DNS, WHOIS and reputation evidence lives."
)

if status.mode == "unavailable":
    st.error(status.detail, icon=":material/error:")
    st.stop()

DEFAULT = """https://www.google.com/
https://github.com/push-pull-code/PhishGuard
https://en.wikipedia.org/wiki/Phishing
http://paypa1-secure-login.tk/verify
http://arnazon.com/orders/signin
http://0xc0a80101/secure/login.php
http://paypal.com.account-verify.secure-login.cf/webscr?cmd=_login
http://192.168.1.1@evil-domain.xyz/account/verify
https://www.amazon.in/gp/cart/view.html
http://netflix-support.gq/account/update
http://free-gift-card-winner.top/claim?id=88213
https://docs.python.org/3/library/asyncio.html"""

left, right = st.columns([3, 1])
with left:
    raw = st.text_area("URLs, one per line", value=DEFAULT, height=230,
                       label_visibility="collapsed")
with right:
    sources = engine.enrichment_sources()
    enrichment = st.multiselect(
        "External lookups", sources, disabled=not sources,
        help="DNS and WHOIS receive domains. Selected reputation providers can receive URLs.")
    run = st.button("Scan all", type="primary", use_container_width=True)
    uploaded = st.file_uploader("or upload .txt / .csv", type=["txt", "csv"])

if uploaded is not None:
    text = uploaded.read().decode("utf-8", errors="replace")
    raw = "\n".join(line.split(",")[0] for line in text.splitlines())

urls = [u.strip() for u in raw.splitlines() if u.strip()][:50]
if not run or not urls:
    st.info("Add URLs and press **Scan all**.", icon=":material/arrow_upward:")
    st.stop()

progress = st.progress(0.0, text=f"Scanning {len(urls)} URLs...")
rows = []
for i, url in enumerate(urls):
    try:
        result = engine.scan(url, enrichment=enrichment)
        final = result.get("final", {})
        typo = result.get("forensics", {}).get("typosquatting", {})
        rows.append({
            "URL": url,
            "Verdict": final.get("threat_level", "?"),
            "Risk": final.get("score", 0),
            "Model confidence": result.get("ml", {}).get("confidence", 0.0),
            "Domain": result.get("domain", ""),
            "Impersonates": typo.get("original_brand") or "",
            "ms": result.get("response_time_ms", 0),
            "Top reason": (final.get("reasons") or [""])[0],
        })
    except Exception as exc:
        rows.append({"URL": url, "Verdict": "error", "Risk": 0,
                     "Model confidence": 0.0, "Domain": "", "Impersonates": "",
                     "ms": 0, "Top reason": str(exc)[:120]})
    progress.progress((i + 1) / len(urls), text=f"Scanned {i + 1}/{len(urls)}")
progress.empty()

frame = pd.DataFrame(rows)

# --------------------------------------------------------------------------- #
# Summary
# --------------------------------------------------------------------------- #

counts = frame["Verdict"].value_counts()
columns = st.columns(4)
columns[0].metric("Scanned", len(frame))
columns[1].metric("🚨 Malicious", int(counts.get("malicious", 0)))
columns[2].metric("⚠️ Suspicious", int(counts.get("suspicious", 0)))
columns[3].metric("✅ Safe", int(counts.get("safe", 0)))

left, right = st.columns([1, 1.3])

with left:
    order = ["safe", "suspicious", "malicious", "indeterminate", "error"]
    present = [v for v in order if v in counts.index]
    figure = go.Figure(go.Bar(
        x=[v.title() for v in present], y=[int(counts[v]) for v in present],
        marker={"color": [STATUS.get(v, INK_SECONDARY) for v in present],
                "line": {"color": SURFACE, "width": 2}},
        text=[int(counts[v]) for v in present], textposition="outside",
        textfont={"color": INK_SECONDARY},
        hovertemplate="%{x}: %{y}<extra></extra>"))
    layout = plotly_layout("Verdict distribution", height=320)
    layout["yaxis"]["title"] = "URLs"
    figure.update_layout(**layout)
    st.plotly_chart(figure, use_container_width=True, key="dist")

with right:
    ordered = frame.sort_values("Risk")
    figure = go.Figure(go.Bar(
        x=ordered["Risk"],
        y=[u if len(u) <= 42 else u[:39] + "..." for u in ordered["URL"]],
        orientation="h",
        marker={"color": [STATUS.get(v, INK_SECONDARY) for v in ordered["Verdict"]],
                "line": {"color": SURFACE, "width": 2}},
        customdata=ordered["URL"],
        hovertemplate="%{customdata}<br>Risk %{x}/100<extra></extra>"))
    layout = plotly_layout("Risk score by URL", height=max(320, 26 * len(frame)))
    layout["xaxis"].update({"title": "Risk / 100", "range": [0, 105]})
    figure.update_layout(**layout)
    figure.update_layout(margin={"l": 300, "r": 30, "t": 50, "b": 44})
    st.plotly_chart(figure, use_container_width=True, key="byurl")

st.divider()

st.dataframe(
    frame,
    use_container_width=True, hide_index=True, height=440,
    column_config={
        "Risk": st.column_config.ProgressColumn(
            "Risk", min_value=0, max_value=100, format="%d"),
        "Model confidence": st.column_config.NumberColumn(
            "Model confidence", format="%.1f%%",
            help="Ensemble probability that this URL is malicious."),
        "ms": st.column_config.NumberColumn("ms", format="%d"),
        "URL": st.column_config.TextColumn("URL", width="large"),
    },
)

buffer = io.StringIO()
frame.to_csv(buffer, index=False)
st.download_button("Download results (CSV)", buffer.getvalue().encode(),
                   file_name="phishguard_batch_results.csv", mime="text/csv")
