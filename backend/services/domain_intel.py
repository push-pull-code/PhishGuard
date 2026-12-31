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
import dns.asyncresolver
import dns.exception
import dns.resolver
import tldextract

from phishguard_triage._brands import DEFAULT_BRANDS, _base_label, make_brand_detector

logger = logging.getLogger("phishguard.domain_intel")

_SERVICE_DIR = os.path.dirname(os.path.abspath(__file__))
_PROJECT_ROOT = os.path.dirname(os.path.dirname(_SERVICE_DIR))
_TRANCO_PATH = os.path.join(_PROJECT_ROOT, "ml", "data", "tranco_top1m.csv")
_TOP_N = 10_000

_EXTRACT = tldextract.TLDExtract(cache_dir=None, suffix_list_urls=(), fallback_to_snapshot=True)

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


def _load_brands() -> list[str]:
    try:
        if os.path.isfile(_TRANCO_PATH):
            import pandas as pd

            frame = pd.read_csv(_TRANCO_PATH, header=None, names=["rank", "domain"], nrows=_TOP_N)
            domains = frame["domain"].astype(str).tolist()
            logger.info("Loaded %d Tranco domains for typosquat detection", len(domains))
            return domains
    except Exception as exc:
        logger.warning("Failed to load Tranco list (%s)", type(exc).__name__)
    return list(DEFAULT_BRANDS)


detect_typosquatting = make_brand_detector(_load_brands())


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
        "typosquatting": unwrap(typo_data, {"is_typosquat": False, "note": "check failed"}),
    }
