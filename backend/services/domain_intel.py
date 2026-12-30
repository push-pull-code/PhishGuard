"""Live domain forensics: WHOIS age, DNS records, typosquatting.

These are the signals the URL string cannot give you. A brand-new domain with
no MX record that is one character away from `paypal.com` is a phishing site
even when the URL itself looks unremarkable -- and conversely, a long ugly URL
on a fifteen-year-old domain with real mail records usually is not.

DNS runs on dnspython's async resolver, so it shares the event loop rather than
occupying a thread. WHOIS has no async implementation worth using, so it stays
on the thread pool behind a hard timeout.
"""

from __future__ import annotations

import asyncio
import logging
import os
from datetime import datetime, timezone
from functools import lru_cache

from rapidfuzz.distance import Levenshtein
import dns.asyncresolver
import dns.exception
import dns.resolver
import tldextract

logger = logging.getLogger("phishguard.domain_intel")

_SERVICE_DIR = os.path.dirname(os.path.abspath(__file__))
_PROJECT_ROOT = os.path.dirname(os.path.dirname(_SERVICE_DIR))
_TRANCO_PATH = os.path.join(_PROJECT_ROOT, "ml", "data", "tranco_top1m.csv")
_TOP_N = 10_000

_EXTRACT = tldextract.TLDExtract(cache_dir=None, suffix_list_urls=(), fallback_to_snapshot=True)

# Fallback when the Tranco CSV is absent (fresh clone without the datasets).
# Small, but it covers the brands actually impersonated in phishing campaigns.
_FALLBACK_BRANDS = [
    "google.com", "youtube.com", "facebook.com", "amazon.com", "apple.com",
    "microsoft.com", "instagram.com", "linkedin.com", "netflix.com", "paypal.com",
    "whatsapp.com", "twitter.com", "wikipedia.org", "yahoo.com", "reddit.com",
    "office.com", "live.com", "outlook.com", "icloud.com", "dropbox.com",
    "adobe.com", "chase.com", "wellsfargo.com", "bankofamerica.com", "citibank.com",
    "hsbc.com", "barclays.co.uk", "dhl.com", "fedex.com", "ups.com", "usps.com",
    "steampowered.com", "roblox.com", "binance.com", "coinbase.com", "flipkart.com",
    "paytm.com", "phonepe.com", "sbi.co.in", "hdfcbank.com", "icicibank.com",
]

_DNS_TIMEOUT = 2.0
WHOIS_TIMEOUT = 3.0

_resolver = dns.asyncresolver.Resolver()
_resolver.timeout = _DNS_TIMEOUT
_resolver.lifetime = _DNS_TIMEOUT


def public_registered_domain(host: str) -> str | None:
    """Return a registrable domain from the bundled public suffix list."""
    domain = _EXTRACT(host)
    if not domain.domain or not domain.suffix:
        return None
    return f"{domain.domain}.{domain.suffix}"

_DNS_EXCEPTIONS = (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer,
                   dns.resolver.NoNameservers, dns.exception.Timeout,
                   dns.exception.DNSException)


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


def _load_brand_index() -> tuple[dict[int, list[tuple[str, str]]], set[str], int]:
    """Length-bucketed brand index.

    Levenshtein distance cannot be less than the difference in string lengths,
    so a candidate whose label differs in length by more than 2 can never be
    within distance 2. Bucketing by length turns a 10,000-comparison scan into
    roughly 400, which is what makes this cheap enough to run inline.
    """
    domains: list[str] = []
    try:
        if os.path.isfile(_TRANCO_PATH):
            import pandas as pd
            frame = pd.read_csv(_TRANCO_PATH, header=None, names=["rank", "domain"],
                                nrows=_TOP_N)
            domains = frame["domain"].astype(str).tolist()
            logger.info("Loaded %d Tranco domains for typosquat detection", len(domains))
        else:
            domains = _FALLBACK_BRANDS
            logger.warning("Tranco list not found at %s - using %d fallback brands",
                           _TRANCO_PATH, len(domains))
    except Exception as exc:
        domains = _FALLBACK_BRANDS
        logger.error("Failed to load Tranco list (%s) - using fallback brands", exc)

    buckets: dict[int, list[tuple[str, str]]] = {}
    labels: set[str] = set()
    for domain in domains:
        label = _base_label(domain)
        if not label:
            continue
        labels.add(label)
        buckets.setdefault(len(label), []).append((label, domain))
    return buckets, labels, len(domains)


_BRAND_BUCKETS, _BRAND_LABELS, _BRAND_COUNT = _load_brand_index()

# Glyph substitutions that survive a glance at the address bar. Edit distance
# scores these badly -- `arnazon` is 2 edits from `amazon`, the same as a pair
# of unrelated typos -- but visually `rn` and `m` are nearly identical at normal
# rendering sizes, which is the entire point of the attack. Normalising first
# and then testing for an *exact* brand match catches them without loosening the
# distance threshold for everything else.
_HOMOGLYPHS = [
    ("rn", "m"), ("vv", "w"), ("nn", "m"), ("cl", "d"),
    ("1", "l"), ("0", "o"), ("5", "s"), ("3", "e"), ("4", "a"), ("@", "a"),
]


def _normalize_homoglyphs(label: str) -> str:
    for glyph, canonical in _HOMOGLYPHS:
        label = label.replace(glyph, canonical)
    return label


# --------------------------------------------------------------------------- #
# WHOIS
# --------------------------------------------------------------------------- #

def get_whois_info(domain: str) -> dict:
    """Blocking WHOIS lookup. Call through `run_in_executor`, never directly."""
    try:
        import whois
        record = whois.whois(domain, timeout=3)
        created = record.creation_date
        if isinstance(created, list):
            created = created[0] if created else None

        age_days = None
        created_iso = None
        if isinstance(created, datetime):
            if created.tzinfo is None:
                created = created.replace(tzinfo=timezone.utc)
            created_iso = created.isoformat()
            age_days = (datetime.now(timezone.utc) - created).days

        registrar = record.registrar
        if isinstance(registrar, list):
            registrar = registrar[0] if registrar else None

        return {
            "available": True,
            "registrar": registrar,
            "creation_date": created_iso,
            "domain_age_days": age_days,
            "is_newly_registered": age_days is not None and age_days < 180,
            "country": getattr(record, "country", None),
        }
    except Exception as exc:
        logger.info("WHOIS lookup failed (%s)", type(exc).__name__)
        return {"available": False, "registrar": None, "creation_date": None,
                "domain_age_days": None, "is_newly_registered": False, "error": "lookup_failed"}


# --------------------------------------------------------------------------- #
# DNS
# --------------------------------------------------------------------------- #

async def _resolve(domain: str, record_type: str) -> list:
    try:
        answer = await _resolver.resolve(domain, record_type)
        return list(answer)
    except _DNS_EXCEPTIONS:
        return []
    except Exception as exc:
        logger.debug("DNS %s lookup for %s failed: %s", record_type, domain, exc)
        return []


async def get_dns_records(domain: str) -> dict:
    """Resolve A, MX and NS concurrently on the event loop."""
    if not domain:
        return {"available": False, "has_a_record": False, "has_mx_record": False,
                "nameservers": [], "ip_addresses": [], "error": "empty domain"}
    try:
        a_records, mx_records, ns_records = await asyncio.gather(
            _resolve(domain, "A"), _resolve(domain, "MX"), _resolve(domain, "NS"))
        return {
            "available": True,
            "ip_addresses": [r.address for r in a_records],
            "has_a_record": bool(a_records),
            "has_mx_record": bool(mx_records),
            "mx_count": len(mx_records),
            "nameservers": [r.target.to_text().rstrip(".") for r in ns_records],
            "resolves": bool(a_records),
        }
    except Exception as exc:
        logger.warning("DNS resolution failed for %s: %s", domain, exc)
        return {"available": False, "has_a_record": False, "has_mx_record": False,
                "nameservers": [], "ip_addresses": [], "error": str(exc)}


# --------------------------------------------------------------------------- #
# Typosquatting
# --------------------------------------------------------------------------- #

@lru_cache(maxsize=4096)
def detect_typosquatting(domain: str) -> dict:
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
        return _no_typosquat(None, None, "empty domain")

    label = _base_label(domain)
    if not label:
        return _no_typosquat(None, None, "could not parse a registrable label")

    if label in _BRAND_LABELS:
        return _no_typosquat(label, 0, "domain is itself a well-known brand")

    # Homoglyph check first: it is exact, so it never fires on an innocent
    # domain the way a loosened distance threshold would. The length floor is
    # load-bearing -- `corn` normalises to `com`, which is a real Tranco label
    # (`com.com`), so without it every innocent word containing `rn` matches.
    normalized = _normalize_homoglyphs(label)
    if normalized != label and len(normalized) >= 5 and normalized in _BRAND_LABELS:
        match = next((full for lbl, full in _BRAND_BUCKETS.get(len(normalized), ())
                      if lbl == normalized), normalized)
        return {"is_typosquat": True, "closest_match": match, "edit_distance": 1,
                "original_brand": match, "compared_label": label,
                "detection": "homoglyph_substitution",
                "brands_indexed": _BRAND_COUNT}

    # Combosquatting: `netflix-support.tk`, `paypal-verify-account.com`. The
    # brand is spelled correctly, so edit distance against the whole label is
    # large and useless -- the giveaway is the brand sitting as one token beside
    # words like "support" or "verify" on a domain the brand does not own.
    if "-" in label:
        for token in label.split("-"):
            if len(token) >= 4 and token in _BRAND_LABELS:
                match = next((full for lbl, full in _BRAND_BUCKETS.get(len(token), ())
                              if lbl == token), token)
                return {"is_typosquat": True, "closest_match": match, "edit_distance": 1,
                        "original_brand": match, "compared_label": label,
                        "detection": "combosquatting",
                        "brands_indexed": _BRAND_COUNT}

    if len(label) < 5:
        # Too short for edit distance to mean anything: at this length almost
        # every label is within 2 edits of some brand.
        return _no_typosquat(None, None, "label too short for reliable comparison")

    max_distance = 1 if len(label) < 7 else 2

    best_label, best_domain, best_distance = None, None, 99
    for length in range(len(label) - max_distance, len(label) + max_distance + 1):
        for candidate_label, candidate_domain in _BRAND_BUCKETS.get(length, ()):
            distance = Levenshtein.distance(label, candidate_label,
                                            score_cutoff=best_distance)
            if distance < best_distance:
                best_label, best_domain, best_distance = candidate_label, candidate_domain, distance
                if distance == 1:
                    break
        if best_distance == 1:
            break

    if best_label is None:
        return _no_typosquat(None, None, "no brand within comparison range")

    is_typosquat = best_distance <= max_distance
    return {
        "is_typosquat": is_typosquat,
        "closest_match": best_domain,
        "edit_distance": best_distance,
        "original_brand": best_domain if is_typosquat else None,
        "compared_label": label,
        "brands_indexed": _BRAND_COUNT,
    }


def _no_typosquat(closest: str | None, distance: int | None, note: str) -> dict:
    return {"is_typosquat": False, "closest_match": closest, "edit_distance": distance,
            "original_brand": None, "note": note, "brands_indexed": _BRAND_COUNT}


async def run_domain_forensics(domain: str, executor=None) -> dict:
    """WHOIS, DNS and typosquatting for one domain, concurrently."""
    loop = asyncio.get_running_loop()
    whois_task = loop.run_in_executor(executor, get_whois_info, domain)
    dns_task = get_dns_records(domain)
    typo_task = loop.run_in_executor(executor, detect_typosquatting, domain)

    whois_data, dns_data, typo_data = await asyncio.gather(
        whois_task, dns_task, typo_task, return_exceptions=True)

    def unwrap(value, fallback):
        return fallback if isinstance(value, BaseException) else value

    return {
        "whois": unwrap(whois_data, {"available": False, "error": str(whois_data)}),
        "dns": unwrap(dns_data, {"available": False, "error": str(dns_data)}),
        "typosquatting": unwrap(typo_data, _no_typosquat(None, None, "check failed")),
    }
