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


# --------------------------------------------------------------------------- #
# Scoring
# --------------------------------------------------------------------------- #

# Weights for the blended risk score. They sum to 1.0 over the *available*
# sources, so a scan with every feed down still produces a 0-100 score driven by
# the model alone rather than a score artificially depressed by missing data.
_WEIGHTS = {"model": 0.45, "virustotal": 0.25, "urlhaus": 0.20, "phishtank": 0.10}

SAFE_MAX = 35
SUSPICIOUS_MAX = 65


def combine_final_score(ml_confidence: float | None, threat_intel: dict,
                        forensics: dict | None = None,
                        threshold: float = 0.5) -> dict:
    """Blend model probability, reputation feeds and domain forensics into 0-100.

    Reputation feeds are evidence of *guilt* only. A URL absent from every feed
    is unknown, not innocent -- most phishing URLs are less than a day old and
    have never been reported anywhere. So a clean feed contributes zero, never a
    negative, and the model carries the verdict for novel URLs.
    """
    forensics = forensics or {}
    reasons: list[str] = []
    contributions: dict[str, float] = {}

    weighted_sum = 0.0
    weight_total = 0.0
    if ml_confidence is None:
        reasons.append("Model unavailable. The result uses the available non-model evidence.")
    else:
        weight_total = _WEIGHTS["model"]
        weighted_sum = weight_total * ml_confidence
        contributions["model"] = round(weighted_sum * 100, 1)
        if ml_confidence >= threshold:
            reasons.append(f"ML ensemble flagged this URL ({ml_confidence:.1%} confidence)")

    vt = threat_intel.get("virustotal", {})
    if vt.get("available") and vt.get("total_engines", 0) > 0:
        ratio = vt["malicious_count"] / vt["total_engines"]
        # A single engine out of ~90 is usually noise; scale so that ~10% of
        # engines agreeing already saturates the signal.
        vt_signal = min(ratio * 10, 1.0)
        weighted_sum += _WEIGHTS["virustotal"] * vt_signal
        weight_total += _WEIGHTS["virustotal"]
        contributions["virustotal"] = round(_WEIGHTS["virustotal"] * vt_signal * 100, 1)
        if vt["malicious_count"] >= 1:
            reasons.append(
                f"VirusTotal: {vt['malicious_count']}/{vt['total_engines']} engines flag this URL")

    uh = threat_intel.get("urlhaus", {})
    if uh.get("available"):
        uh_signal = 1.0 if uh.get("is_known_malicious") else 0.0
        weighted_sum += _WEIGHTS["urlhaus"] * uh_signal
        weight_total += _WEIGHTS["urlhaus"]
        contributions["urlhaus"] = round(_WEIGHTS["urlhaus"] * uh_signal * 100, 1)
        if uh.get("is_known_malicious"):
            reasons.append(f"URLhaus: known malware-distribution URL "
                           f"(tags: {', '.join(uh.get('tags') or ['none'])})")

    pt = threat_intel.get("phishtank", {})
    if pt.get("available"):
        pt_signal = 1.0 if pt.get("is_phish") else 0.0
        weighted_sum += _WEIGHTS["phishtank"] * pt_signal
        weight_total += _WEIGHTS["phishtank"]
        contributions["phishtank"] = round(_WEIGHTS["phishtank"] * pt_signal * 100, 1)
        if pt.get("is_phish"):
            reasons.append("PhishTank: community-verified phishing URL")

    base_score = weighted_sum / weight_total if weight_total else 0.0

    # Forensic penalties are additive on top of the normalised base, because
    # they are independent corroborating evidence rather than another opinion
    # about the same question.
    penalty = 0.0

    typo = forensics.get("typosquatting", {})
    if typo.get("is_typosquat"):
        distance = typo.get("edit_distance", 99)
        brand = typo.get("original_brand", "a known brand")
        if distance == 1:
            penalty += 0.30
            reasons.append(f"High-confidence typosquat of '{brand}' (1 character different)")
        else:
            penalty += 0.18
            reasons.append(f"Possible typosquat of '{brand}' (edit distance {distance})")

    whois_data = forensics.get("whois", {})
    age_days = whois_data.get("domain_age_days")
    if age_days is not None:
        if age_days < 30:
            penalty += 0.25
            reasons.append(f"Domain registered {age_days} days ago - most phishing "
                           f"domains are used within weeks of registration")
        elif age_days < 180:
            penalty += 0.12
            reasons.append(f"Domain is only {age_days} days old")

    dns_data = forensics.get("dns", {})
    if dns_data.get("available") and not dns_data.get("has_mx_record") \
            and age_days is not None and age_days < 365:
        penalty += 0.07
        reasons.append("No MX record on a young domain - not set up to receive mail")

    score = max(0, min(100, int(round((base_score + penalty) * 100))))

    if score <= SAFE_MAX:
        level = "safe" if ml_confidence is not None else "indeterminate"
    elif score <= SUSPICIOUS_MAX:
        level = "suspicious"
    else:
        level = "malicious"

    if not reasons:
        reasons.append("No threat indicators found across the model or any reputation feed")

    return {"threat_level": level, "score": score, "reasons": reasons,
            "score_contributions": contributions,
            "forensic_penalty": round(penalty * 100, 1),
            "sources_available": sorted(
                name for name in ("virustotal", "urlhaus", "phishtank")
                if threat_intel.get(name, {}).get("available"))}
