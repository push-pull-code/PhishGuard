"""URL preparation and local indicators shared by the package and API."""

from urllib.parse import ParseResult, urlparse

from ._features import canonicalize, decode_obfuscation, validate_scan_url


def prepare_url(url: str) -> tuple[str, str, ParseResult, str, list[str]]:
    original = validate_scan_url(url)
    decoded = decode_obfuscation(original)
    cleaned = canonicalize(decoded["cleaned_url"])
    parsed = urlparse(cleaned)
    domain = (parsed.hostname or "").removeprefix("www.")
    return original, cleaned, parsed, domain, decoded["obfuscation_techniques_found"]


# Plain-language readings for the features that most often drive a verdict. The
# ensemble spans 135 dimensions and has no readable decision path, so the UI
# surfaces which *inputs* were unusual instead of inventing an explanation.
SIGNAL_LABELS = {
    "tld_is_suspicious": "Top-level domain is over-represented in abuse reports",
    "host_has_ip": "Host is a raw IP address rather than a domain name",
    "host_is_hex_ip": "Host is an obfuscated (hex or octal) IP address",
    "brand_in_subdomain": "A well-known brand name appears in the subdomain",
    "brand_in_path": "A well-known brand name appears in the URL path",
    "tld_in_subdomain": "A TLD-like label is buried inside the subdomain",
    "is_shortener": "URL uses a link shortener",
    "host_has_punycode": "Host uses punycode (possible homograph attack)",
    "host_has_at": "URL contains an @ sign before the host",
    "has_redirect_param": "URL carries a redirect parameter",
    "path_ext_is_executable": "Path points at an executable file",
    "query_has_base64ish": "Query string carries base64-like data",
    "subdomain_depth": "Unusually deep subdomain nesting",
    "num_percent_encodings": "Heavy percent-encoding in the URL",
    "host_has_ip_address": "Host is a raw IP address",
}

# Features whose mere presence means nothing; only an unusual magnitude does.
_MAGNITUDE_FLOORS = {"subdomain_depth": 3, "num_percent_encodings": 3}


def top_signals(features: dict, limit: int = 6) -> list[dict]:
    signals = []
    for name, explanation in SIGNAL_LABELS.items():
        value = features.get(name, 0)
        if value and value >= _MAGNITUDE_FLOORS.get(name, 1):
            signals.append({"feature": name, "value": float(value),
                            "explanation": explanation})
    return signals[:limit]
