"""Smoke tests for the Streamlit demo.

Uses Streamlit's own `AppTest` harness, which executes a view script in-process
and surfaces any exception it raised. Without this, a broken view is only
discovered by opening the browser and clicking through six pages.
"""

from __future__ import annotations

import os

import pytest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VIEWS = os.path.join(_ROOT, "app", "views")

pytest.importorskip("streamlit", reason="streamlit not installed")
from streamlit.testing.v1 import AppTest  # noqa: E402


def run_view(name: str, timeout: float = 90):
    app = AppTest.from_file(os.path.join(VIEWS, name), default_timeout=timeout)
    app.run()
    return app


def assert_clean(app, name: str):
    if app.exception:
        messages = "\n".join(str(e.value) for e in app.exception)
        pytest.fail(f"{name} raised:\n{messages}")


@pytest.mark.parametrize("view", [
    "report_view.py",
    "features_view.py",
    "about_view.py",
    "performance_view.py",
])
def test_view_renders_without_exceptions(view):
    """These four render on load with no user input."""
    assert_clean(run_view(view), view)


def test_batch_view_renders_idle():
    """Renders its input form and stops until the user presses Scan."""
    assert_clean(run_view("batch_view.py"), "batch_view.py")


def test_report_view_shows_metrics():
    app = run_view("report_view.py")
    assert_clean(app, "report_view.py")
    # Either the real metrics rendered, or the "no metrics" warning did.
    assert app.title or app.warning


def test_features_view_computes_135_features():
    app = run_view("features_view.py")
    assert_clean(app, "features_view.py")
    body = " ".join(str(m.value) for m in app.markdown)
    assert "135 features extracted" in body


def test_scan_view_renders_a_verdict_without_touching_the_network():
    """The demo's front door, and the one view missing from the list above.

    `scan_view` seeds `st.session_state.scan_url` with an example and scans it
    on first render, so running it unpatched fires a real DNS, WHOIS and
    three-feed reputation lookup every time the suite runs -- slow, flaky, and
    rude to the feeds. Patching `ScanEngine.scan` leaves the whole rendering
    path under test, which is where the bugs in a view actually live, while
    keeping the network out of it.

    The stub result is not a hand-written dict. It comes from the real pipeline
    in offline mode, so if the result shape ever changes, this test
    sees the same change the view does instead of asserting against a fixture
    that has quietly gone stale.
    """
    import asyncio
    from unittest import mock

    from app.engine import ScanEngine
    from services.scanner import perform_scan

    sample = asyncio.run(perform_scan(
        "http://paypal.com.account-verify.secure-login.cf/webscr?cmd=_login",
        model=None))

    with mock.patch.object(ScanEngine, "scan", return_value=sample):
        app = run_view("scan_view.py")
    assert_clean(app, "scan_view.py")
    assert app.title, "scan_view rendered no title"


def test_offline_scan_never_probes_a_configured_remote_api(monkeypatch):
    from app import engine

    scanner = engine.ScanEngine(api_base="https://api.example.test")

    def unexpected_request(*args, **kwargs):
        pytest.fail("Offline mode attempted a remote API request")

    monkeypatch.setattr(engine.httpx, "get", unexpected_request)
    monkeypatch.setattr(scanner, "_scan_locally", lambda url, sources: {"url": url})
    scanner.enrichment_sources()
    assert scanner.scan("https://example.test")["url"] == "https://example.test"
