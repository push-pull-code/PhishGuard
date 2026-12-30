"""PhishGuard - Streamlit demo.

Run:
    streamlit run app/streamlit_app.py

Works with or without the FastAPI backend. With it, scans go over HTTP and the
cache and coalescing counters are live. Without it, the same pipeline runs
in-process, which is how this deploys to Streamlit Cloud as one self-contained
app.
"""

from __future__ import annotations

import os
import sys

import streamlit as st

_APP_DIR = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_APP_DIR)
for path in (_ROOT, _APP_DIR, os.path.join(_ROOT, "backend")):
    if path not in sys.path:
        sys.path.insert(0, path)

st.set_page_config(
    page_title="PhishGuard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
    menu_items={
        "Report a bug": "https://github.com/push-pull-code/PhishGuard/issues",
        "About": "PhishGuard - ML-powered phishing URL detection. "
                 "135 lexical features, soft-voting ensemble, live threat intel.",
    },
)

from engine import DEFAULT_API, ScanEngine  # noqa: E402
from ui import inject_css  # noqa: E402


@st.cache_resource(show_spinner="Loading the PhishGuard ensemble...")
def get_engine() -> ScanEngine:
    """One engine per server process.

    `cache_resource` rather than `cache_data`: the ensemble is several hundred
    megabytes of fitted trees and must be loaded once and shared, not pickled
    per session.
    """
    api_base = os.environ.get("PHISHGUARD_API", DEFAULT_API)
    return ScanEngine(api_base=api_base)


def main() -> None:
    inject_css()
    engine = get_engine()

    pages = [
        st.Page(os.path.join(_APP_DIR, "views", "scan_view.py"),
                title="Scan a URL", icon=":material/search:", default=True),
        st.Page(os.path.join(_APP_DIR, "views", "batch_view.py"),
                title="Bulk scan", icon=":material/list_alt:"),
        st.Page(os.path.join(_APP_DIR, "views", "features_view.py"),
                title="Feature explorer", icon=":material/tune:"),
        st.Page(os.path.join(_APP_DIR, "views", "report_view.py"),
                title="Model report", icon=":material/analytics:"),
        st.Page(os.path.join(_APP_DIR, "views", "performance_view.py"),
                title="Cache & latency", icon=":material/speed:"),
        st.Page(os.path.join(_APP_DIR, "views", "about_view.py"),
                title="How it works", icon=":material/info:"),
    ]

    with st.sidebar:
        st.markdown("## 🛡️ PhishGuard")
        st.caption("ML-powered phishing URL detection")

        status = engine.status()
        if status.mode == "api":
            st.success(f"**API mode** · `{status.api_base}`", icon=":material/cloud_done:")
        elif status.mode == "local":
            st.info("**Local mode** · in-process", icon=":material/computer:")
        else:
            st.error("**No model loaded**", icon=":material/error:")
        st.caption(status.detail)

        for warning in status.warnings:
            st.warning(warning, icon=":material/warning:")

        st.divider()
        st.caption(
            "[Source](https://github.com/push-pull-code/PhishGuard) · "
            "[Report](https://github.com/push-pull-code/PhishGuard/blob/main/docs/REPORT.md) · "
            "[Architecture](https://github.com/push-pull-code/PhishGuard/blob/main/docs/ARCHITECTURE.md)"
        )

    st.navigation(pages).run()


main()
