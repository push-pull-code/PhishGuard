"""Offline URL triage for analysts and developers."""

from typing import TypedDict

from ._brands import detect_typosquatting
from ._features import extract_features
from ._local import prepare_url, top_signals
from ._scoring import combine_final_score

__all__ = ["ScanResult", "scan_url"]


class ScanResult(TypedDict):
    schema_version: int
    domain: str
    verdict: str
    heuristic_score: int
    model_available: bool
    reasons: list[str]
    signals: list[dict]
    obfuscation: list[str]
    typosquatting: dict


def scan_url(url: str) -> ScanResult:
    """Analyze an HTTP(S) or bare-host URL locally. Raise ValueError on invalid input."""
    _, cleaned, _, domain, obfuscation = prepare_url(url)
    features = extract_features(cleaned)
    typosquatting = detect_typosquatting(domain).copy()
    final = combine_final_score(None, {}, {"typosquatting": typosquatting})
    return {
        "schema_version": 1,
        "domain": domain,
        "verdict": "suspicious" if typosquatting["is_typosquat"] else "indeterminate",
        "heuristic_score": final["score"],
        "model_available": False,
        "reasons": final["reasons"],
        "signals": top_signals(features),
        "obfuscation": obfuscation,
        "typosquatting": typosquatting,
    }
