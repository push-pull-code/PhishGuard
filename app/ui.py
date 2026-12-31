"""Shared UI pieces for the demo: verdict cards, gauges, CSS.

Everything visual lives here so the six views stay about their own content and
the whole app reads as one system. Colours come from `ml/palette.py`, the same
module the README charts use, so a "malicious" red is the same red everywhere.
"""

from __future__ import annotations

import os
import sys
from html import escape

import streamlit as st

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from ml.palette import (BASELINE, GRID, INK, INK_MUTED, INK_SECONDARY,  # noqa: E402
                        SERIES, STATUS, SURFACE, plotly_layout)

# Verdicts never rely on colour alone: each carries an icon and a word.
VERDICT = {
    "safe": {"icon": "✅", "label": "SAFE", "colour": STATUS["safe"],
             "blurb": "No meaningful threat indicators."},
    "suspicious": {"icon": "⚠️", "label": "SUSPICIOUS", "colour": STATUS["suspicious"],
                   "blurb": "Some indicators fired. Treat with caution."},
    "malicious": {"icon": "🚨", "label": "MALICIOUS", "colour": STATUS["malicious"],
                  "blurb": "Strong indicators of a phishing or malware URL."},
    "indeterminate": {"icon": "?", "label": "INDETERMINATE", "colour": INK_MUTED,
                      "blurb": "There is insufficient evidence for a verdict."},
}

EXAMPLES = {
    "Legitimate": [
        "https://github.com/push-pull-code/PhishGuard",
        "https://www.google.com/search?q=phishing+detection",
        "https://en.wikipedia.org/wiki/Phishing",
    ],
    "Typosquat / homoglyph": [
        "http://paypa1-secure-login.tk/verify",
        "http://arnazon.com/orders/signin",
        "http://netflix-support.gq/account/update",
    ],
    "Obfuscated / structural": [
        "http://0xc0a80101/secure/login.php",
        "http://192.168.1.1@evil-domain.xyz/account/verify",
        "http://paypal.com.account-verify.secure-login.cf/webscr?cmd=_login",
    ],
}


def inject_css() -> None:
    st.markdown(
        f"""
        <style>
          .block-container {{ padding-top: 2.2rem; max-width: 1180px; }}
          .pg-card {{
              border: 1px solid {GRID};
              border-radius: 14px;
              padding: 18px 20px;
              background: {SURFACE};
              margin-bottom: 14px;
          }}
          .pg-verdict {{
              border-radius: 16px;
              padding: 22px 24px;
              color: {INK};
              display: flex; align-items: center; gap: 18px;
              margin-bottom: 8px;
          }}
          .pg-verdict h2 {{ margin: 0; font-size: 1.55rem; letter-spacing: .04em; }}
          .pg-verdict p  {{ margin: 2px 0 0; font-size: .9rem; color: {INK_SECONDARY}; }}
          .pg-score {{ margin-left: auto; text-align: right; }}
          .pg-score .n {{ font-size: 2.4rem; font-weight: 700; line-height: 1; }}
          .pg-score .d {{ font-size: .78rem; color: {INK_MUTED};
                          text-transform: uppercase; letter-spacing: .09em; }}
          .pg-pill {{
              display: inline-block; padding: 3px 10px; border-radius: 999px;
              font-size: .72rem; font-weight: 600; margin: 2px 4px 2px 0;
              border: 1px solid {BASELINE}; color: {INK_SECONDARY};
          }}
          .pg-reason {{
              padding: 7px 0 7px 14px; border-left: 2px solid {GRID};
              font-size: .89rem; color: {INK_SECONDARY}; margin: 4px 0;
          }}
          .pg-kv {{ font-size: .82rem; color: {INK_MUTED};
                    text-transform: uppercase; letter-spacing: .07em; }}
          .pg-kv-val {{ font-size: 1.02rem; font-weight: 600; color: {INK}; }}
        </style>
        """,
        unsafe_allow_html=True,
    )


def verdict_card(level: str, score: int, confidence: float | None) -> None:
    meta = VERDICT.get(level, VERDICT["indeterminate"])
    display_score = score if level != "indeterminate" else "—"
    confidence_text = (f"Model confidence {confidence:.1%}"
                       if confidence is not None else "Model unavailable")
    st.markdown(
        f"""
        <div class="pg-verdict" style="background:{meta['colour']}1a;
             border:1px solid {meta['colour']}66;">
          <div style="font-size:2.6rem;line-height:1">{meta['icon']}</div>
          <div>
            <h2 style="color:{meta['colour']}">{meta['label']}</h2>
            <p>{meta['blurb']} &nbsp;·&nbsp; {confidence_text}</p>
          </div>
          <div class="pg-score">
            <div class="n" style="color:{meta['colour']}">{display_score}</div>
            <div class="d">risk / 100</div>
          </div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def risk_gauge(score: int, level: str):
    """Gauge for the 0-100 risk score, banded by the backend's thresholds."""
    import plotly.graph_objects as go

    colour = VERDICT.get(level, VERDICT["indeterminate"])["colour"]
    figure = go.Figure(go.Indicator(
        mode="gauge+number",
        value=score,
        number={"font": {"size": 34, "color": colour}, "suffix": "/100"},
        gauge={
            "axis": {"range": [0, 100], "tickwidth": 1, "tickcolor": INK_MUTED,
                     "tickfont": {"size": 10}},
            "bar": {"color": colour, "thickness": 0.68},
            "bgcolor": SURFACE,
            "borderwidth": 0,
            # Bands mirror SAFE_MAX / SUSPICIOUS_MAX in services/threat_intel.py.
            "steps": [
                {"range": [0, 35], "color": STATUS["safe"] + "24"},
                {"range": [35, 65], "color": STATUS["suspicious"] + "24"},
                {"range": [65, 100], "color": STATUS["malicious"] + "24"},
            ],
            "threshold": {"line": {"color": INK_SECONDARY, "width": 2},
                          "thickness": 0.8, "value": score},
        },
    ))
    figure.update_layout(**plotly_layout(height=240))
    figure.update_layout(margin={"l": 24, "r": 24, "t": 12, "b": 8})
    return figure


def contributions_chart(contributions: dict, forensic_penalty: float):
    """Where the risk score came from -- one bar per evidence source."""
    import plotly.graph_objects as go

    labels = {"model": "ML ensemble", "virustotal": "VirusTotal",
              "urlhaus": "URLhaus", "phishtank": "PhishTank"}
    rows = [(labels.get(k, k), v) for k, v in contributions.items() if v is not None]
    if forensic_penalty:
        rows.append(("Domain forensics", forensic_penalty))
    if not rows:
        return None

    rows.sort(key=lambda r: r[1])
    names = [r[0] for r in rows]
    values = [r[1] for r in rows]
    # One hue: this is a magnitude breakdown of a single quantity, not four
    # competing categories, so colouring each bar differently would imply a
    # distinction that is not there.
    figure = go.Figure(go.Bar(
        x=values, y=names, orientation="h",
        marker={"color": SERIES[0], "line": {"color": SURFACE, "width": 2}},
        text=[f"{v:+.1f}" for v in values],
        textposition="outside",
        textfont={"color": INK_SECONDARY, "size": 11},
        hovertemplate="%{y}: %{x:.1f} points<extra></extra>",
    ))
    layout = plotly_layout("Contribution to the risk score", height=260)
    layout["xaxis"]["title"] = "Points (of 100)"
    figure.update_layout(**layout)
    figure.update_layout(margin={"l": 130, "r": 60, "t": 46, "b": 40})
    return figure


def reasons_list(reasons: list[str]) -> None:
    for reason in reasons:
        st.markdown(f'<div class="pg-reason">{escape(str(reason))}</div>', unsafe_allow_html=True)


def metric_row(items: list[tuple[str, str]]) -> None:
    columns = st.columns(len(items))
    for column, (label, value) in zip(columns, items):
        with column:
            st.markdown(
                f'<div class="pg-kv">{label}</div>'
                f'<div class="pg-kv-val">{value}</div>',
                unsafe_allow_html=True,
            )


def source_pills(result: dict) -> None:
    intel = result.get("threat_intel", {})
    pills = []
    for name in ("virustotal", "urlhaus", "phishtank"):
        entry = intel.get(name) or {}
        if entry.get("available"):
            verdict = entry.get("verdict", "?")
            colour = (STATUS["malicious"] if verdict == "malicious"
                      else STATUS["safe"] if verdict == "clean" else INK_MUTED)
            pills.append(f'<span class="pg-pill" style="border-color:{colour};'
                         f'color:{colour}">{name}: {verdict}</span>')
        else:
            reason = (entry.get("error") or "unavailable")[:40]
            pills.append(f'<span class="pg-pill">{name}: {reason}</span>')
    st.markdown("".join(pills), unsafe_allow_html=True)
