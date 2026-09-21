"""Cache and latency: make the invisible optimisations visible.

A cache is the hardest part of this system to demo, because when it works
nothing happens -- the page just appears. This view forces the comparison: scan
a URL cold, scan it again warm, and put the two latencies side by side.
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

import time

import pandas as pd
import plotly.graph_objects as go
import streamlit as st

from ml.palette import (INK_MUTED, INK_SECONDARY, SERIES, STATUS, SURFACE,
                        plotly_layout)
from streamlit_app import get_engine

engine = get_engine()
status = engine.status()

st.title("Cache & latency")
st.caption(
    "Three layers of caching sit between a user and a scan: IndexedDB in the "
    "extension, an LRU cache in the API process, and request coalescing in "
    "both. This page measures what they actually buy."
)

if status.mode == "unavailable":
    st.error(status.detail, icon=":material/error:")
    st.stop()

# --------------------------------------------------------------------------- #
# Live server metrics
# --------------------------------------------------------------------------- #

server = engine.server_metrics()

if server is None:
    st.warning(
        "The demo is running in **local mode**, so the server-side LRU cache and "
        "coalescing counters are not available. Start the API with "
        "`python backend/main.py` and reload to see them live. The cold/warm "
        "measurement below still works.",
        icon=":material/info:")
else:
    cache = server.get("cache", {})
    in_flight = server.get("in_flight", {})
    latency = server.get("latency", {})

    columns = st.columns(5)
    columns[0].metric("Cache hit rate", f"{cache.get('hit_rate', 0):.1%}",
                      help="Hits / (hits + misses) since the server started.")
    columns[1].metric("Entries", f"{cache.get('size', 0)} / {cache.get('maxsize', 0)}",
                      help="Current LRU occupancy.")
    columns[2].metric("Coalesced", f"{in_flight.get('coalesced', 0)}",
                      help="Requests that joined an in-flight scan instead of "
                           "starting a duplicate one.")
    columns[3].metric("p50 latency", f"{latency.get('p50_ms', 0):.0f} ms")
    columns[4].metric("p95 latency", f"{latency.get('p95_ms', 0):.0f} ms")

    if cache.get("hits", 0) + cache.get("misses", 0) > 0:
        figure = go.Figure(go.Bar(
            x=["Hits", "Misses", "Evictions", "Expirations"],
            y=[cache.get("hits", 0), cache.get("misses", 0),
               cache.get("evictions", 0), cache.get("expirations", 0)],
            marker={"color": [STATUS["safe"], SERIES[1], INK_MUTED, INK_MUTED],
                    "line": {"color": SURFACE, "width": 2}},
            text=[cache.get("hits", 0), cache.get("misses", 0),
                  cache.get("evictions", 0), cache.get("expirations", 0)],
            textposition="outside", textfont={"color": INK_SECONDARY},
            hovertemplate="%{x}: %{y}<extra></extra>"))
        layout = plotly_layout("Server-side LRU cache, since startup", height=300)
        layout["yaxis"]["title"] = "Count"
        figure.update_layout(**layout)
        st.plotly_chart(figure, use_container_width=True, key="cachestats")

st.divider()

# --------------------------------------------------------------------------- #
# Cold vs warm measurement
# --------------------------------------------------------------------------- #

st.markdown("#### Measure it yourself")
st.caption(
    "The first scan of a domain pays for DNS, WHOIS and three reputation "
    "lookups. Every later scan within the TTL is a dictionary lookup."
)

left, right = st.columns([3, 1])
url = left.text_input("URL to benchmark", value="https://www.wikipedia.org/",
                      label_visibility="collapsed")
run = right.button("Run benchmark", type="primary", use_container_width=True)

if run and url.strip():
    results = []
    progress = st.progress(0.0, text="Cold scan (cache bypassed)...")

    try:
        started = time.perf_counter()
        cold = engine.scan(url, refresh=True)
        cold_ms = (time.perf_counter() - started) * 1000
        results.append(("Cold (cache bypassed)", cold_ms, cold))
        progress.progress(0.4, text="Warm scan 1...")

        for i in range(1, 4):
            started = time.perf_counter()
            warm = engine.scan(url)
            warm_ms = (time.perf_counter() - started) * 1000
            results.append((f"Warm {i}", warm_ms, warm))
            progress.progress(0.4 + i * 0.2, text=f"Warm scan {i}...")

        progress.empty()
    except Exception as exc:
        progress.empty()
        st.error(f"Benchmark failed: {exc}", icon=":material/error:")
        st.stop()

    labels = [r[0] for r in results]
    values = [r[1] for r in results]
    # Cold is the outlier being explained; warm runs share one colour because
    # they are the same condition measured repeatedly, not four categories.
    colours = [SERIES[1]] + [STATUS["safe"]] * (len(results) - 1)

    figure = go.Figure(go.Bar(
        x=labels, y=values,
        marker={"color": colours, "line": {"color": SURFACE, "width": 2}},
        text=[f"{v:.0f} ms" for v in values], textposition="outside",
        textfont={"color": INK_SECONDARY},
        hovertemplate="%{x}: %{y:.1f} ms<extra></extra>"))
    layout = plotly_layout("Round-trip latency, same URL", height=340)
    layout["yaxis"]["title"] = "Milliseconds"
    figure.update_layout(**layout)
    st.plotly_chart(figure, use_container_width=True, key="bench")

    cold_ms = values[0]
    warm_mean = sum(values[1:]) / max(len(values) - 1, 1)
    speedup = cold_ms / warm_mean if warm_mean else 0

    columns = st.columns(3)
    columns[0].metric("Cold", f"{cold_ms:.0f} ms")
    columns[1].metric("Warm (mean)", f"{warm_mean:.0f} ms",
                      delta=f"-{cold_ms - warm_mean:.0f} ms", delta_color="inverse")
    columns[2].metric("Speed-up", f"{speedup:.0f}x" if speedup >= 2 else f"{speedup:.1f}x")

    breakdown = results[0][2].get("timings_ms") or {}
    if breakdown:
        st.markdown("**Where the cold scan's time went**")
        figure = go.Figure(go.Bar(
            x=[breakdown.get("model_ms", 0), breakdown.get("intel_ms", 0)],
            y=["Model inference", "Live intelligence<br>(DNS + WHOIS + 3 feeds)"],
            orientation="h",
            marker={"color": [SERIES[0], SERIES[1]],
                    "line": {"color": SURFACE, "width": 2}},
            text=[f"{breakdown.get('model_ms', 0):.0f} ms",
                  f"{breakdown.get('intel_ms', 0):.0f} ms"],
            textposition="outside", textfont={"color": INK_SECONDARY},
            hovertemplate="%{y}: %{x:.1f} ms<extra></extra>"))
        layout = plotly_layout("", height=230)
        layout["xaxis"]["title"] = "Milliseconds"
        figure.update_layout(**layout)
        figure.update_layout(margin={"l": 210, "r": 60, "t": 16, "b": 44})
        st.plotly_chart(figure, use_container_width=True, key="breakdown")
        st.caption(
            "The model is a rounding error; the network is everything. That "
            "ratio is the entire justification for the cache -- optimising the "
            "ensemble would buy single-digit milliseconds, while not making the "
            "network calls at all buys hundreds."
        )

    if server is not None and len(results) > 1 and results[1][2].get("cached"):
        st.success(
            "The warm scans were served from the server-side LRU cache "
            "(`cached: true` in the response).", icon=":material/bolt:")

st.divider()

# --------------------------------------------------------------------------- #
# Explanation
# --------------------------------------------------------------------------- #

st.markdown("#### Three layers, three different problems")

st.markdown(
    """
| Layer | Where | Solves |
|---|---|---|
| **IndexedDB cache** | Extension service worker | Re-opening the popup on a site already scanned. Survives popup close and browser restart; `chrome.storage.local` was used before, which has no indexes, so LRU eviction meant reading every record back. |
| **In-flight dedup** | Extension *and* API | Ten tabs opening the same domain at once. A cache cannot help here -- nothing has been written yet. All ten await one execution. |
| **Server-side LRU + TTL** | FastAPI process | Every user who visits a domain someone else already scanned. Keyed on registered domain, not full URL, because WHOIS age and DNS records are domain-level facts. |

**Why a cache alone is not enough.** The classic cache stampede: with a cold
cache and ten concurrent requests for the same URL, all ten miss, all ten fire a
full WHOIS + DNS + three-feed lookup, and all ten write the same result. The
in-flight registry closes that window by keying on the same domain the cache
does, so the first caller creates the task and the other nine await it.

**Why the cache key is the registered domain.** Keying on the full URL sounds
safer, but a user browsing one site produces a new key on every page and the hit
rate collapses to near zero. The expensive half of a scan -- domain age, DNS,
reputation -- is identical across every URL on a host, so that is the right
granularity. The model score is per-URL and cheap, which is why it is not the
part being cached.
    """
)
