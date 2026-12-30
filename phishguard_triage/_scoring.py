"""Combine local evidence and optional provider signals."""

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
