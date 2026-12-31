"""External threat-intelligence lookups: VirusTotal, URLhaus, PhishTank.

All three are queried concurrently and every one of them is allowed to fail.
A reputation feed being down must never turn into a failed scan -- the ML model
alone is a complete verdict, and the feeds only sharpen it. Each checker
therefore returns an `available: False` payload instead of raising, and the
scorer treats unavailable sources as "no opinion" rather than "clean".
"""

from __future__ import annotations

import asyncio
import base64
import logging
import os
from collections.abc import Collection

import httpx

from phishguard_triage._scoring import SAFE_MAX, SUSPICIOUS_MAX, combine_final_score

logger = logging.getLogger("phishguard.threat_intel")

HTTP_TIMEOUT = 4.0


def _unavailable(source: str, reason: str) -> dict:
    return {"source": source, "available": False, "verdict": "unavailable", "error": reason}


# --------------------------------------------------------------------------- #
# VirusTotal
# --------------------------------------------------------------------------- #

def _vt_url_id(url: str) -> str:
    """Encode the URL as the identifier accepted by VirusTotal."""
    return base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")


async def check_virustotal(url: str, client: httpx.AsyncClient) -> dict:
    """Read VirusTotal's existing report for a URL.

    This reads `/urls/{id}` rather than POSTing to `/urls` and immediately
    fetching the analysis. The POST-then-GET sequence the previous version used
    submits the URL for *fresh* scanning and then reads an analysis that is
    still `queued` microseconds later, so `stats` came back all zeros and every
    URL looked clean. The report endpoint returns the cached verdict of ~90
    engines straight away; a 404 simply means VT has never seen the URL, which
    is information rather than an error.
    """
    api_key = os.environ.get("VIRUSTOTAL_API_KEY", "").strip()
    if not api_key:
        return _unavailable("virustotal", "api_key_missing")

    try:
        response = await client.get(
            f"https://www.virustotal.com/api/v3/urls/{_vt_url_id(url)}",
            headers={"x-apikey": api_key},
        )
        if response.status_code == 404:
            return {"source": "virustotal", "available": True, "verdict": "unknown",
                    "malicious_count": 0, "suspicious_count": 0, "total_engines": 0,
                    "note": "URL not present in VirusTotal's corpus"}
        if response.status_code == 429:
            return _unavailable("virustotal", "rate_limited (public API: 4 req/min)")
        response.raise_for_status()

        stats = (response.json().get("data", {})
                 .get("attributes", {})
                 .get("last_analysis_stats", {}))
        malicious = int(stats.get("malicious", 0))
        suspicious = int(stats.get("suspicious", 0))
        total = malicious + suspicious + int(stats.get("undetected", 0)) + int(stats.get("harmless", 0))

        if malicious >= 5:
            verdict = "malicious"
        elif malicious >= 2 or suspicious >= 4:
            verdict = "suspicious"
        else:
            verdict = "clean"

        return {"source": "virustotal", "available": True, "verdict": verdict,
                "malicious_count": malicious, "suspicious_count": suspicious,
                "total_engines": total}
    except Exception as exc:
        logger.warning("VirusTotal lookup failed (%s)", type(exc).__name__)
        return _unavailable("virustotal", "lookup_failed")


# --------------------------------------------------------------------------- #
# URLhaus
# --------------------------------------------------------------------------- #

async def check_urlhaus(url: str, client: httpx.AsyncClient) -> dict:
    """abuse.ch URLhaus: malware-distribution URLs.

    This used to need no credentials, and the code said so for a long time
    after it stopped being true. abuse.ch now requires an `Auth-Key` header and
    answers **401** without one, so every lookup was failing and degrading to
    `available: False` -- correct behaviour, but silent, and it made the feed
    look permanently down rather than unconfigured.

    A free key comes from https://auth.abuse.ch/. Without one this reports
    unavailable *with a reason that names the cause*, which is the difference
    between a user thinking the service is broken and knowing it needs a key.
    """
    auth_key = os.environ.get("URLHAUS_AUTH_KEY", "").strip()
    if not auth_key:
        return _unavailable(
            "urlhaus", "no URLHAUS_AUTH_KEY set (free key: https://auth.abuse.ch/)")
    try:
        response = await client.post(
            "https://urlhaus-api.abuse.ch/v1/url/", data={"url": url},
            headers={"Auth-Key": auth_key})
        if response.status_code == 401:
            return _unavailable("urlhaus", "URLHAUS_AUTH_KEY rejected (401)")
        response.raise_for_status()
        data = response.json()

        status = data.get("query_status")
        if status == "no_results":
            return {"source": "urlhaus", "available": True, "verdict": "clean",
                    "is_known_malicious": False, "tags": [], "date_added": None}
        if status != "ok":
            return _unavailable("urlhaus", f"query_status={status}")

        tags = data.get("tags") or []
        if isinstance(tags, str):
            tags = [tags]
        return {"source": "urlhaus", "available": True, "verdict": "malicious",
                "is_known_malicious": True, "tags": tags,
                "date_added": data.get("date_added"),
                "threat": data.get("threat")}
    except Exception as exc:
        logger.warning("URLhaus lookup failed (%s)", type(exc).__name__)
        return _unavailable("urlhaus", "lookup_failed")


# --------------------------------------------------------------------------- #
# PhishTank
# --------------------------------------------------------------------------- #

async def check_phishtank(url: str, client: httpx.AsyncClient) -> dict:
    """PhishTank community phishing database.

    PhishTank restricted `checkurl` to registered applications, so without
    `PHISHTANK_API_KEY` this reports `available: False` and the scorer ignores
    it. That is the intended behaviour, not a silent failure: an unauthenticated
    503 must not be read as "this URL is clean".
    """
    api_key = os.environ.get("PHISHTANK_API_KEY", "").strip()
    if not api_key:
        return _unavailable("phishtank", "api_key_missing")
    payload = {"url": url, "format": "json", "app_key": api_key}

    try:
        response = await client.post(
            "https://checkurl.phishtank.com/checkurl/", data=payload)
        if response.status_code in (403, 509):
            return _unavailable("phishtank", "api_key_required_or_rate_limited")
        response.raise_for_status()

        results = response.json().get("results", {})
        in_database = bool(results.get("in_database"))
        is_phish = bool(results.get("valid")) and in_database
        return {"source": "phishtank", "available": True,
                "verdict": "malicious" if is_phish else "clean",
                "in_database": in_database, "is_phish": is_phish,
                "verified": bool(results.get("verified")),
                "phish_detail_page": results.get("phish_detail_page")}
    except Exception as exc:
        logger.warning("PhishTank lookup failed (%s)", type(exc).__name__)
        return _unavailable("phishtank", "lookup_failed")


# --------------------------------------------------------------------------- #
# Fan-out
# --------------------------------------------------------------------------- #

async def run_threat_intel(url: str, sources: Collection[str]) -> dict:
    """Query only the explicitly selected providers."""
    checks = {
        "virustotal": check_virustotal,
        "urlhaus": check_urlhaus,
        "phishtank": check_phishtank,
    }
    selected = [name for name in checks if name in sources]
    async with httpx.AsyncClient(
        timeout=httpx.Timeout(HTTP_TIMEOUT, connect=2.0),
        headers={"User-Agent": "PhishGuard/2.0"},
        follow_redirects=False,
        trust_env=False,
    ) as client:
        results = await asyncio.gather(*(checks[name](url, client) for name in selected))
    return dict(zip(selected, results, strict=True))
