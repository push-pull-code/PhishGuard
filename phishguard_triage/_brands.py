"""Local brand comparison against a curated or operator-provided list."""

from collections.abc import Callable, Sequence
from functools import lru_cache

import tldextract
from rapidfuzz.distance import Levenshtein

_EXTRACT = tldextract.TLDExtract(cache_dir=None, suffix_list_urls=(), fallback_to_snapshot=True)

DEFAULT_BRANDS = (
    "google.com", "youtube.com", "facebook.com", "amazon.com", "apple.com",
    "microsoft.com", "instagram.com", "linkedin.com", "netflix.com", "paypal.com",
    "whatsapp.com", "twitter.com", "wikipedia.org", "yahoo.com", "reddit.com",
    "office.com", "live.com", "outlook.com", "icloud.com", "dropbox.com",
    "adobe.com", "chase.com", "wellsfargo.com", "bankofamerica.com", "citibank.com",
    "hsbc.com", "barclays.co.uk", "dhl.com", "fedex.com", "ups.com", "usps.com",
    "steampowered.com", "roblox.com", "binance.com", "coinbase.com", "flipkart.com",
    "paytm.com", "phonepe.com", "sbi.co.in", "hdfcbank.com", "icicibank.com",
)


def _base_label(domain: str) -> str:
    """The registrable label, ignoring subdomains and public suffix.

    `www.bbc.co.uk` -> `bbc`. Getting this right matters: comparing the full
    host against the brand list flags every subdomain of every legitimate site
    as a near-miss, which is exactly the false-positive class that was fixed
    once already by hand and is fixed properly here by using the public suffix
    list instead of a hardcoded list of second-level suffixes.
    """
    try:
        return _EXTRACT(domain).domain.lower()
    except Exception:
        parts = domain.lower().split(".")
        return parts[-2] if len(parts) >= 2 else parts[0]


_HOMOGLYPHS = [
    ("rn", "m"), ("vv", "w"), ("nn", "m"), ("cl", "d"),
    ("1", "l"), ("0", "o"), ("5", "s"), ("3", "e"), ("4", "a"), ("@", "a"),
]


def _normalize_homoglyphs(label: str) -> str:
    for glyph, canonical in _HOMOGLYPHS:
        label = label.replace(glyph, canonical)
    return label


def make_brand_detector(domains: Sequence[str]) -> Callable[[str], dict]:
    buckets: dict[int, list[tuple[str, str]]] = {}
    labels: set[str] = set()
    for domain in domains:
        label = _base_label(domain)
        if label:
            labels.add(label)
            buckets.setdefault(len(label), []).append((label, domain))
    count = len(domains)

    @lru_cache(maxsize=4096)
    def detect(domain: str) -> dict:
        return _detect(domain, buckets, labels, count)

    return detect


def _detect(domain: str, buckets: dict, labels: set[str], count: int) -> dict:
    """Nearest well-known brand by edit distance on the registrable label.

    Two guards keep this from crying wolf:

    * **Exact match short-circuits.** If the label is itself a known brand, the
      domain is that brand (or a subdomain of it) and cannot be a typosquat of
      itself. Without this, `mail.google.com` gets compared against `google` and
      whatever else is nearby.
    * **Distance scales with label length.** On a 3-character label, edit
      distance 2 rewrites the whole word -- `abc` is distance 2 from `xyz`. The
      allowed distance is therefore 1 for short labels and 2 only once the label
      is long enough for two edits to still leave a visual resemblance.
    """
    if not domain:
        return _no_typosquat(count, None, None, "empty domain")

    label = _base_label(domain)
    if not label:
        return _no_typosquat(count, None, None, "could not parse a registrable label")

    if label in labels:
        return _no_typosquat(count, label, 0, "domain is itself a well-known brand")

    # Homoglyph check first: it is exact, so it never fires on an innocent
    # domain the way a loosened distance threshold would. The length floor is
    # load-bearing -- `corn` normalises to `com`, which is a real Tranco label
    # (`com.com`), so without it every innocent word containing `rn` matches.
    normalized = _normalize_homoglyphs(label)
    if normalized != label and len(normalized) >= 5 and normalized in labels:
        match = next((full for lbl, full in buckets.get(len(normalized), ())
                      if lbl == normalized), normalized)
        return {"is_typosquat": True, "closest_match": match, "edit_distance": 1,
                "original_brand": match, "compared_label": label,
                "detection": "homoglyph_substitution",
                "brands_indexed": count}

    # Combosquatting: `netflix-support.tk`, `paypal-verify-account.com`. The
    # brand is spelled correctly, so edit distance against the whole label is
    # large and useless -- the giveaway is the brand sitting as one token beside
    # words like "support" or "verify" on a domain the brand does not own.
    if "-" in label:
        for token in label.split("-"):
            if len(token) >= 4 and token in labels:
                match = next((full for lbl, full in buckets.get(len(token), ())
                              if lbl == token), token)
                return {"is_typosquat": True, "closest_match": match, "edit_distance": 1,
                        "original_brand": match, "compared_label": label,
                        "detection": "combosquatting",
                        "brands_indexed": count}

    if len(label) < 5:
        # Too short for edit distance to mean anything: at this length almost
        # every label is within 2 edits of some brand.
        return _no_typosquat(count, None, None, "label too short for reliable comparison")

    max_distance = 1 if len(label) < 7 else 2

    best_label, best_domain, best_distance = None, None, 99
    for length in range(len(label) - max_distance, len(label) + max_distance + 1):
        for candidate_label, candidate_domain in buckets.get(length, ()):
            distance = Levenshtein.distance(label, candidate_label,
                                            score_cutoff=best_distance)
            if distance < best_distance:
                best_label, best_domain, best_distance = candidate_label, candidate_domain, distance
                if distance == 1:
                    break
        if best_distance == 1:
            break

    if best_label is None:
        return _no_typosquat(count, None, None, "no brand within comparison range")

    is_typosquat = best_distance <= max_distance
    return {
        "is_typosquat": is_typosquat,
        "closest_match": best_domain,
        "edit_distance": best_distance,
        "original_brand": best_domain if is_typosquat else None,
        "compared_label": label,
        "brands_indexed": count,
    }


def _no_typosquat(count: int, closest: str | None, distance: int | None, note: str) -> dict:
    return {"is_typosquat": False, "closest_match": closest, "edit_distance": distance,
            "original_brand": None, "note": note, "brands_indexed": count}


detect_typosquatting = make_brand_detector(DEFAULT_BRANDS)
