"""Shared fixtures.

Note on async: these tests drive coroutines with `asyncio.run` rather than
depending on `pytest-asyncio`. One less dependency for a suite that only needs
to await a handful of functions, and it keeps `pytest` runnable straight after
`pip install -r backend/requirements.txt`.
"""

from __future__ import annotations

import os
import sys

import pytest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for path in (_ROOT, os.path.join(_ROOT, "backend")):
    if path not in sys.path:
        sys.path.insert(0, path)


@pytest.fixture(scope="session")
def model_bundle():
    """The trained ensemble, or a skip if it has not been built yet.

    Returns `(model, feature_order)`. `load_model` also returns the fitted
    decision threshold, which the tests that need it take from
    `model_threshold` rather than having every caller unpack a value it
    ignores.
    """
    from app.engine import load_model
    model, order, _threshold = load_model()
    if model is None:
        pytest.skip("ml/model.pkl not found - run `python ml/train.py` first")
    return model, order


@pytest.fixture(scope="session")
def model_threshold() -> float:
    """The operating threshold the artefact actually ships with."""
    from app.engine import load_model
    _model, _order, threshold = load_model()
    return threshold


@pytest.fixture
def phishing_urls() -> list[str]:
    return [
        "http://paypal.com.account-verify.secure-login.cf/webscr?cmd=_login",
        "http://paypa1-secure-login.tk/verify",
        "http://0xc0a80101/secure/login.php",
        "http://192.168.1.1@evil-domain.xyz/account/verify",
        "http://netflix-support.gq/account/update.php",
    ]


@pytest.fixture
def legitimate_urls() -> list[str]:
    return [
        "https://www.google.com/search?q=test",
        "https://en.wikipedia.org/wiki/Phishing",
        "https://github.com/push-pull-code/PhishGuard",
        "https://www.amazon.in/gp/cart/view.html",
        "https://docs.python.org/3/library/asyncio.html",
    ]
