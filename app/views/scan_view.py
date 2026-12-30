"""Live single-URL scan -- the demo's front door."""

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

from streamlit_app import get_engine
from ui import (EXAMPLES, contributions_chart, metric_row, reasons_list,
                risk_gauge, source_pills, verdict_card)

engine = get_engine()

st.title("Scan a URL")
st.caption(
    "Score a URL without visiting it. External lookups are off by default."
)

# --------------------------------------------------------------------------- #
# Input
# --------------------------------------------------------------------------- #

if "scan_url" not in st.session_state:
    st.session_state.scan_url = "http://paypal.com.account-verify.secure-login.cf/webscr?cmd=_login"

st.markdown("**Try one of these**")
for category, urls in EXAMPLES.items():
    columns = st.columns([1.3] + [2] * len(urls))
    columns[0].markdown(
        f"<div style='padding-top:6px;font-size:.82rem;color:#52514e'>{category}</div>",
        unsafe_allow_html=True)
    for column, url in zip(columns[1:], urls):
        # Truncate for the button face only; the full URL goes into state.
        face = url if len(url) <= 34 else url[:31] + "..."
        if column.button(face, key=f"ex_{url}", use_container_width=True, help=url):
            st.session_state.scan_url = url
            st.rerun()

sources = engine.enrichment_sources()
with st.form("scan_form"):
    url = st.text_input("URL to scan", value=st.session_state.scan_url,
                        placeholder="https://example.com/login")
    left, right = st.columns([1, 5])
    submitted = left.form_submit_button("Scan", type="primary",
                                        use_container_width=True)
    refresh = right.checkbox(
        "Bypass cache", value=False,
        help="Force a fresh scan for this exact URL.")
    enrichment = st.multiselect(
        "External lookups", sources, disabled=not sources,
        help="DNS and WHOIS receive the domain. Selected reputation providers can receive the URL.")

if submitted:
    st.session_state.scan_url = url.strip()

target = st.session_state.scan_url.strip()
if not target:
    st.stop()

status = engine.status()
if status.mode == "unavailable":
    st.error(status.detail, icon=":material/error:")
    st.stop()

with st.spinner("Analyzing URL..."):
    try:
        result = engine.scan(target, refresh=refresh, enrichment=enrichment if submitted else ())
    except Exception as exc:
        st.error(f"Scan failed: {exc}", icon=":material/error:")
        st.stop()

# --------------------------------------------------------------------------- #
# Verdict
# --------------------------------------------------------------------------- #

final = result.get("final", {})
ml = result.get("ml", {})
level = final.get("threat_level", "indeterminate")

verdict_card(level, final.get("score", 0), ml.get("confidence"))

for warning in result.get("warnings", []):
    st.warning(warning, icon=":material/warning:")

metric_row([
    ("Domain", result.get("domain") or "-"),
    ("Response", f"{result.get('response_time_ms', 0):.0f} ms"),
    ("Served from", "cache" if result.get("cached")
     else "coalesced" if result.get("coalesced") else "fresh scan"),
    ("Mode", result.get("_mode", "local")),
])

st.divider()

left, right = st.columns([1, 1.45])

with left:
    if level != "indeterminate":
        st.plotly_chart(risk_gauge(final.get("score", 0), level),
                        use_container_width=True, key="gauge")
    figure = contributions_chart(final.get("score_contributions", {}),
                                 final.get("forensic_penalty", 0.0))
    if figure is not None:
        st.plotly_chart(figure, use_container_width=True, key="contrib")
        st.caption(
            "Reputation feeds are evidence of guilt only. A URL absent from "
            "every feed is *unknown*, not innocent -- most phishing URLs are "
            "hours old and have never been reported, so a clean feed adds zero "
            "rather than subtracting."
        )

with right:
    st.markdown("#### Why this verdict")
    reasons_list(final.get("reasons", ["No threat indicators found"]))

    signals = ml.get("top_signals") or []
    if signals:
        st.markdown("#### Features that stood out")
        for signal in signals:
            st.markdown(
                f'<div class="pg-reason"><code>{signal["feature"]}</code> = '
                f'{signal["value"]:g} &nbsp;—&nbsp; {signal["explanation"]}</div>',
                unsafe_allow_html=True)

    obfuscation = result.get("obfuscation_found") or []
    if obfuscation:
        st.markdown("#### Obfuscation unwrapped")
        for technique in obfuscation:
            st.markdown(f'<div class="pg-reason">{technique}</div>',
                        unsafe_allow_html=True)
        st.code(result.get("cleaned_url", ""), language=None)

st.divider()

# --------------------------------------------------------------------------- #
# Evidence detail
# --------------------------------------------------------------------------- #

st.markdown("#### Evidence")
st.markdown("**Reputation feeds**")
source_pills(result)
st.caption(
    "A feed that is rate-limited or missing an API key reports *unavailable* "
    "and is dropped from the weighted score, which is then renormalised over "
    "the sources that did answer. It is never silently read as 'clean'."
)

forensics = result.get("forensics", {})
whois_data = forensics.get("whois", {})
dns_data = forensics.get("dns", {})
typo = forensics.get("typosquatting", {})

columns = st.columns(3)

with columns[0]:
    st.markdown("**WHOIS**")
    if whois_data.get("available"):
        age = whois_data.get("domain_age_days")
        st.metric("Domain age", f"{age:,} days" if age is not None else "unknown")
        st.caption(f"Registrar: {whois_data.get('registrar') or 'unknown'}")
        if whois_data.get("creation_date"):
            st.caption(f"Created: {whois_data['creation_date'][:10]}")
    else:
        st.caption(f"Unavailable — {whois_data.get('error', whois_data.get('note', 'no data'))}")

with columns[1]:
    st.markdown("**DNS**")
    if dns_data.get("available"):
        st.metric("Resolves", "yes" if dns_data.get("has_a_record") else "no")
        st.caption(f"MX records: {'yes' if dns_data.get('has_mx_record') else 'no'}")
        addresses = dns_data.get("ip_addresses") or []
        if addresses:
            st.caption(f"A: {', '.join(addresses[:3])}")
    else:
        st.caption(f"Unavailable — {dns_data.get('error', dns_data.get('note', 'no data'))}")

with columns[2]:
    st.markdown("**Typosquatting**")
    if typo.get("is_typosquat"):
        st.metric("Impersonates", typo.get("original_brand", "?"))
        st.caption(f"Detected by: {typo.get('detection', 'edit distance')}")
    else:
        st.metric("Impersonates", "nothing")
        st.caption(typo.get("note") or
                   f"Nearest brand: {typo.get('closest_match') or 'none'} "
                   f"(distance {typo.get('edit_distance')})")

timings = result.get("timings_ms") or {}
if timings:
    st.caption(
        f"Model inference {timings.get('model_ms', 0):.0f} ms · "
        f"live intelligence {timings.get('intel_ms', 0):.0f} ms. "
        f"The network half dominates, which is exactly why the LRU cache and "
        f"request coalescing exist."
    )

with st.expander("Raw API response"):
    st.json({k: v for k, v in result.items() if k != "features"})
