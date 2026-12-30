"""Offline lexical URL feature extraction for PhishGuard.

Extracts 135 URL-only features. "URL-only" is deliberate: the model must score a
URL before the browser is allowed to fetch it, so nothing here touches the
network. Live signals (DNS, WHOIS, VirusTotal, URLhaus, PhishTank) are layered
on top by the backend, not by this module.

The single most important invariant in this file is `canonicalize()`. Training
corpora store URLs inconsistently -- ISCX-URL-2016 ships most rows bare
(`br-icloud.com.br`), while Tranco-derived rows and URLhaus rows carry an
explicit scheme. `urlparse` puts a bare host in `path` and leaves `netloc`
empty, so every host-derived feature silently collapsed to zero for the bare
rows. Because the bare rows and the schemed rows came from different sources
with different label distributions, those zeros leaked the *source of the row*
rather than any property of the URL. Canonicalizing before parsing removes the
leak and makes training-time and serving-time features identical.
"""

from __future__ import annotations

import math
import re
import socket
import struct
from collections import Counter
from ipaddress import IPv6Address
from urllib.parse import urlparse, unquote, parse_qsl, urlunparse

import idna
import tldextract

# Offline suffix list: no network fetch at import time, and identical results on
# every machine. Refresh deliberately with `tldextract --update`.
_EXTRACT = tldextract.TLDExtract(cache_dir=None, suffix_list_urls=(), fallback_to_snapshot=True)

_VOWELS = set("aeiou")
_LETTERS = set("abcdefghijklmnopqrstuvwxyz")
_CONSONANTS = _LETTERS - _VOWELS

# Punctuation census. Order is fixed; it feeds the feature vector directly.
_PUNCTUATION = [
    ".", "-", "_", "/", "?", "=", "&", "@", "%", "#", "~",
    "+", "*", ":", ";", ",", "$", "!", "'", "(", ")", " ",
]
_PUNCT_NAMES = {
    ".": "dot", "-": "hyphen", "_": "underscore", "/": "slash", "?": "question",
    "=": "equals", "&": "ampersand", "@": "at", "%": "percent", "#": "hash",
    "~": "tilde", "+": "plus", "*": "asterisk", ":": "colon", ";": "semicolon",
    ",": "comma", "$": "dollar", "!": "exclaim", "'": "quote", "(": "lparen",
    ")": "rparen", " ": "space",
}

_COMMON_TLDS = {
    "com", "net", "org", "edu", "gov", "mil", "int", "io", "co", "uk", "de",
    "jp", "fr", "au", "ca", "in", "nl", "se", "no", "es", "it", "ru", "br",
}

# TLDs repeatedly over-represented in abuse feeds relative to their share of
# registrations (free or near-free registration, weak abuse handling).
_SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "work", "click", "link",
    "loan", "download", "stream", "racing", "win", "bid", "party", "review",
    "country", "science", "gdn", "mom", "lol", "zip", "mov", "rest", "cam",
    "buzz", "icu", "cyou", "sbs", "quest", "monster",
}

_SHORTENERS = {
    "bit.ly", "goo.gl", "tinyurl.com", "t.co", "ow.ly", "is.gd", "buff.ly",
    "adf.ly", "bit.do", "cutt.ly", "shorte.st", "rebrand.ly", "tiny.cc",
    "rb.gy", "s.id", "t.ly", "shorturl.at", "soo.gd", "clck.ru", "v.gd",
}

# Searched as substrings of the lowercased URL. Binary, not counted: a phishing
# URL that says "login" three times is not three times more phishy, and the
# counts correlate hard with url_length, which is already a feature.
_SUSPICIOUS_KEYWORDS = [
    "login", "signin", "secure", "account", "update", "verify", "confirm",
    "banking", "bank", "paypal", "password", "credential", "webscr",
    "ebayisapi", "submit", "wallet", "recover", "unlock", "suspend",
    "invoice", "billing", "support", "service", "alert", "security",
]

# Brands used for the "brand appears outside the registered domain" signal --
# the classic `paypal.com.attacker.tk` and `attacker.tk/paypal/login` shapes.
_BRANDS = {
    "paypal", "apple", "icloud", "microsoft", "office365", "outlook", "google",
    "gmail", "amazon", "netflix", "facebook", "instagram", "whatsapp", "linkedin",
    "twitter", "dropbox", "adobe", "chase", "wellsfargo", "bankofamerica",
    "citibank", "hsbc", "santander", "barclays", "dhl", "fedex", "ups", "usps",
    "steam", "roblox", "binance", "coinbase", "metamask", "sbi", "hdfc", "icici",
    "paytm", "phonepe", "flipkart", "irs", "hmrc", "spotify",
}

# Service and language labels that ordinary sites use as subdomains.
_GENERIC_SUBDOMAINS = {
    "www", "www2", "m", "mobile", "mail", "webmail", "smtp", "imap", "blog",
    "news", "shop", "store", "docs", "doc", "help", "support", "api", "cdn",
    "static", "assets", "img", "images", "media", "video", "download",
    "dev", "test", "staging", "beta", "app", "web", "portal", "my", "account",
    "en", "de", "fr", "es", "it", "pt", "ru", "ja", "zh", "in", "uk", "us",
    "eu", "asia", "forum", "community", "wiki", "search", "maps", "drive",
    "calendar", "groups", "play", "music", "cloud", "git", "code",
}

_REDIRECT_PARAMS = {"url", "redirect", "redirect_uri", "next", "goto", "target",
                    "dest", "destination", "continue", "return", "returnurl", "r", "u"}

_EXEC_EXT = {"exe", "scr", "bat", "cmd", "com", "msi", "apk", "dmg", "jar", "vbs", "ps1"}
_ARCHIVE_EXT = {"zip", "rar", "7z", "tar", "gz", "bz2", "cab", "iso"}
_SCRIPT_EXT = {"js", "php", "asp", "aspx", "jsp", "cgi", "pl", "py", "sh"}
_WEB_EXT = {"html", "htm", "shtml", "xhtml", "css", "png", "jpg", "jpeg", "gif", "svg", "ico"}

_IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")
_HEX_IP_RE = re.compile(r"^0x[0-9a-fA-F]{1,8}$")
_OCTAL_IP_RE = re.compile(r"^(0\d{1,4})\.(0\d{1,4})\.(0\d{1,4})\.(0\d{1,4})$")
_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.\-]*://")
_TOKEN_SPLIT_RE = re.compile(r"[^a-zA-Z0-9]+")
_DIGIT_RUN_RE = re.compile(r"\d+")
_CONSONANT_RUN_RE = re.compile(r"[bcdfghjklmnpqrstvwxyz]+", re.IGNORECASE)
_PERCENT_RE = re.compile(r"%[0-9a-fA-F]{2}")
_EMAIL_RE = re.compile(r"[\w.\-+]+@[\w\-]+\.[a-zA-Z]{2,}")
_BASE64ISH_RE = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")


def canonicalize(url: str) -> str:
    """Give every URL an explicit scheme so `urlparse` populates `netloc`.

    This is what keeps training features and serving features in the same
    space. A bare `example.com/a` and `http://example.com/a` must produce the
    same host features, because the corpora disagree about which form to store
    and the backend always sees the schemed form.
    """
    url = (url or "").strip()
    if not url:
        return ""
    if not _SCHEME_RE.match(url):
        url = "http://" + url
    return url


def _host_and_port(authority: str) -> tuple[str, str]:
    host_port = authority.rsplit("@", 1)[-1]
    if host_port.startswith("["):
        host, _, port = host_port[1:].partition("]")
        return host, port.removeprefix(":")
    host, _, port = host_port.partition(":")
    return host, port


def validate_scan_url(url: str) -> str:
    """Accept HTTP(S) and bare hosts while rejecting ambiguous authorities."""
    if not isinstance(url, str) or not 3 <= len(url) <= 2048:
        raise ValueError("Enter an HTTP(S) URL between 3 and 2048 characters.")
    if any(ord(char) < 32 or ord(char) == 127 or char == "\\" for char in url):
        raise ValueError("URL contains a control character or backslash.")
    trimmed = url.strip()
    if any(char.isspace() for char in trimmed) or not trimmed:
        raise ValueError("URL contains unencoded whitespace.")

    try:
        parsed = urlparse(canonicalize(trimmed))
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError
        # Accessing port applies urllib's numeric and range validation.
        if parsed.port == 0:
            raise ValueError
        authority = parsed.netloc.rsplit("@", 1)[-1]
        if authority.endswith(":"):
            raise ValueError
        raw_host, _ = _host_and_port(parsed.netloc)
        host = unquote(raw_host, errors="strict")
        if authority.startswith("["):
            suffix = authority.partition("]")[2]
            if (suffix and not suffix.startswith(":")) or "%" in host or host != raw_host:
                raise ValueError
            IPv6Address(host)
        else:
            idna.encode(host, uts46=True, std3_rules=True)
    except (ValueError, UnicodeError):
        raise ValueError("Invalid HTTP(S) host or port.") from None
    return trimmed


def had_explicit_scheme(url: str) -> bool:
    return bool(_SCHEME_RE.match((url or "").strip()))


def _entropy(text: str) -> float:
    if not text:
        return 0.0
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in Counter(text).values())


def _ratio(numerator: float, denominator: float) -> float:
    return numerator / denominator if denominator else 0.0


def _tokens(text: str) -> list[str]:
    return [t for t in _TOKEN_SPLIT_RE.split(text) if t]


def _longest_run(pattern: re.Pattern, text: str) -> int:
    return max((len(m.group(0)) for m in pattern.finditer(text)), default=0)


def _char_stats(text: str, prefix: str) -> dict:
    """Character-class census shared by the URL-level and host-level blocks."""
    n = len(text)
    lower = text.lower()
    digits = sum(c.isdigit() for c in text)
    letters = sum(c.isalpha() for c in text)
    upper = sum(c.isupper() for c in text)
    vowels = sum(c in _VOWELS for c in lower)
    special = n - digits - letters
    return {
        f"{prefix}_num_digits": digits,
        f"{prefix}_num_letters": letters,
        f"{prefix}_num_upper": upper,
        f"{prefix}_num_special": special,
        f"{prefix}_digit_ratio": _ratio(digits, n),
        f"{prefix}_letter_ratio": _ratio(letters, n),
        f"{prefix}_upper_ratio": _ratio(upper, n),
        f"{prefix}_special_ratio": _ratio(special, n),
        f"{prefix}_vowel_ratio": _ratio(vowels, letters),
    }


def extract_features(url: str) -> dict:
    """Return the 135-feature dict for `url`.

    Never raises on malformed input: a URL that cannot be parsed yields the
    all-zero vector rather than an exception, because this runs inside a request
    handler and inside a 470k-row training loop.
    """
    canon = canonicalize(url or "")

    try:
        parsed = urlparse(canon)
    except ValueError:
        return {name: 0 for name in FEATURE_NAMES}

    full = canon
    lower_full = full.lower()
    netloc = parsed.netloc or ""
    path = parsed.path or ""
    query = parsed.query or ""
    fragment = parsed.fragment or ""
    userinfo, _, _ = netloc.rpartition("@")
    host, port = _host_and_port(netloc)
    # `www.` is stripped before any host feature is computed. It is a historical
    # convention with no security meaning -- but in ISCX-URL-2016 it appears on
    # 34.2% of phishing rows and only 2.8% of benign ones, a 12x gap that is
    # purely an artefact of how the two halves were collected (the benign crawl
    # normalised it away; the phishing feed did not). Left in, the model learns
    # "starts with www" means phishing, and then flags www.amazon.in,
    # www.bbc.co.uk and every other ordinary site. Real legitimate sites use
    # `www.` constantly, so this correlation inverts in production.
    #
    # Normalising only `host` is not enough, and getting that wrong cost a whole
    # training round: `count_www_occurrences` reads the *full URL string*, so
    # `www.` survived there and became the single strongest feature in the
    # model (+2.4 to +3.7 log-odds toward "phishing" on nytimes.com,
    # icicibank.com and imdb.com). The URL is therefore rebuilt without it, so
    # every url-level feature is www-invariant too.
    if host.lower().startswith("www."):
        host = host[4:]
        rebuilt_netloc = (f"{userinfo}@{host}" if userinfo else host)
        if port:
            rebuilt_netloc += ":" + port
        full = urlunparse((parsed.scheme, rebuilt_netloc, path, parsed.params,
                           query, fragment))
        lower_full = full.lower()
    lower_host = host.lower()

    try:
        ext = _EXTRACT(host)
        subdomain, sld, suffix = ext.subdomain, ext.domain, ext.suffix
    except Exception:
        subdomain, sld, suffix = "", host, ""
    reg_domain = ".".join(p for p in (sld, suffix) if p)

    f: dict = {}

    # ---- A. whole-URL shape -------------------------------------------------
    f["url_length"] = len(full)
    f.update(_char_stats(full, "url"))
    f["url_entropy"] = _entropy(full)
    f["url_max_consecutive_digits"] = _longest_run(_DIGIT_RUN_RE, full)
    f["url_max_consecutive_consonants"] = _longest_run(_CONSONANT_RUN_RE, full)
    url_tokens = _tokens(full)
    f["url_num_tokens"] = len(url_tokens)
    f["url_avg_token_length"] = _ratio(sum(len(t) for t in url_tokens), len(url_tokens))
    f["url_max_token_length"] = max((len(t) for t in url_tokens), default=0)

    # ---- B. punctuation census ---------------------------------------------
    for ch in _PUNCTUATION:
        f[f"count_{_PUNCT_NAMES[ch]}"] = full.count(ch)

    # ---- C. host ------------------------------------------------------------
    f["host_length"] = len(host)
    f["host_entropy"] = _entropy(host)
    f["host_num_dots"] = host.count(".")
    f["host_num_hyphens"] = host.count("-")
    f["host_num_digits"] = sum(c.isdigit() for c in host)
    f["host_digit_ratio"] = _ratio(f["host_num_digits"], len(host))
    f["host_hyphen_ratio"] = _ratio(f["host_num_hyphens"], len(host))
    host_tokens = _tokens(host)
    f["host_num_tokens"] = len(host_tokens)
    f["host_max_token_length"] = max((len(t) for t in host_tokens), default=0)
    f["host_min_token_length"] = min((len(t) for t in host_tokens), default=0)
    f["host_vowel_ratio"] = _ratio(
        sum(c in _VOWELS for c in lower_host), sum(c.isalpha() for c in host)
    )
    f["host_max_consecutive_consonants"] = _longest_run(_CONSONANT_RUN_RE, host)
    f["host_longest_digit_run"] = _longest_run(_DIGIT_RUN_RE, host)
    f["host_has_ip"] = int(bool(_IPV4_RE.match(host)) or ":" in host)
    f["host_is_hex_ip"] = int(bool(_HEX_IP_RE.match(host)) or bool(_OCTAL_IP_RE.match(host)))
    f["host_has_port"] = int(bool(port))
    f["host_port_is_nonstandard"] = int(bool(port) and port not in ("80", "443"))
    f["host_has_at"] = int(bool(userinfo))
    f["host_has_punycode"] = int("xn--" in lower_host)
    f["host_is_non_ascii"] = int(any(ord(c) > 127 for c in host))

    # ---- D. registered domain / subdomain / suffix --------------------------
    f["reg_domain_length"] = len(reg_domain)
    f["sld_length"] = len(sld)
    f["sld_entropy"] = _entropy(sld)
    f["sld_num_digits"] = sum(c.isdigit() for c in sld)
    f["sld_num_hyphens"] = sld.count("-")
    f["sld_has_hyphen"] = int("-" in sld)
    f["subdomain_length"] = len(subdomain)
    f["subdomain_depth"] = len([p for p in subdomain.split(".") if p])
    f["subdomain_has_digit"] = int(any(c.isdigit() for c in subdomain))
    f["subdomain_has_hyphen"] = int("-" in subdomain)
    # Ordinary sites put service or language labels in the subdomain; phishing
    # subdomains carry brand names or random strings. Complements
    # `brand_in_subdomain`, which fires on the opposite case.
    f["subdomain_is_generic"] = int(
        bool(subdomain) and all(label in _GENERIC_SUBDOMAINS
                                for label in subdomain.lower().split(".") if label))
    f["subdomain_entropy"] = _entropy(subdomain)
    # `paypal.com.evil.tk`: a TLD-looking label inside the subdomain is a
    # deliberate attempt to make the real registered domain scroll out of view.
    f["tld_in_subdomain"] = int(
        any(label in _COMMON_TLDS for label in subdomain.lower().split(".") if label)
    )
    f["tld_length"] = len(suffix)
    f["tld_num_dots"] = suffix.count(".")
    f["tld_is_common"] = int(suffix.split(".")[-1] in _COMMON_TLDS if suffix else 0)
    f["tld_is_suspicious"] = int(suffix.split(".")[-1] in _SUSPICIOUS_TLDS if suffix else 0)
    f["has_valid_suffix"] = int(bool(suffix))

    # ---- E. path / query / fragment ----------------------------------------
    path_segments = [p for p in path.split("/") if p]
    f["path_length"] = len(path)
    f["path_depth"] = len(path_segments)
    f["path_num_digits"] = sum(c.isdigit() for c in path)
    f["path_digit_ratio"] = _ratio(f["path_num_digits"], len(path))
    f["path_entropy"] = _entropy(path)
    f["path_max_token_length"] = max((len(t) for t in _tokens(path)), default=0)
    f["path_has_double_slash"] = int("//" in path)
    last_segment = path_segments[-1] if path_segments else ""
    extension = last_segment.rsplit(".", 1)[-1].lower() if "." in last_segment else ""
    f["path_has_extension"] = int(bool(extension))
    f["path_ext_is_executable"] = int(extension in _EXEC_EXT)
    f["path_ext_is_archive"] = int(extension in _ARCHIVE_EXT)
    f["path_ext_is_script"] = int(extension in _SCRIPT_EXT)
    f["path_ext_is_web"] = int(extension in _WEB_EXT)

    try:
        params = parse_qsl(query, keep_blank_values=True)
    except ValueError:
        params = []
    f["query_length"] = len(query)
    f["query_num_params"] = len(params)
    f["query_max_param_len"] = max((len(k) for k, _ in params), default=0)
    f["query_max_value_len"] = max((len(v) for _, v in params), default=0)
    f["query_entropy"] = _entropy(query)
    f["query_has_url"] = int(any("http" in v.lower() or "%3a%2f%2f" in v.lower() for _, v in params))
    f["query_has_email"] = int(bool(_EMAIL_RE.search(query)))
    f["query_has_base64ish"] = int(bool(_BASE64ISH_RE.search(query)))
    f["fragment_length"] = len(fragment)
    f["fragment_has_content"] = int(bool(fragment))

    # ---- F. structural / protocol ------------------------------------------
    # There is deliberately no `scheme_is_https` feature. 71% of ISCX rows are
    # stored without any scheme, so canonicalisation invents `http://` for them,
    # while Tranco-derived rows are synthesised 80% `https://`. Measured over
    # the corpus, P(https | legitimate) = 0.30 against P(https | malicious) =
    # 0.08 -- but broken down by source it is 0.80 for Tranco and 0.04 for ISCX,
    # so the feature separates *corpora*, not URLs. It ranked first by gain
    # importance in an earlier build, which is what exposed it. Real-world HTTPS
    # adoption among phishing sites is now comparable to legitimate sites
    # anyway, so little genuine signal is lost.
    f["host_digit_letter_transitions"] = sum(
        1 for a, b in zip(lower_host, lower_host[1:])
        if a.isdigit() != b.isdigit() and a.isalnum() and b.isalnum()
    )
    f["num_slashes_after_scheme"] = full.split("://", 1)[-1].count("/")
    f["num_subdirectories"] = max(len(path_segments) - 1, 0)
    f["has_redirect_param"] = int(any(k.lower() in _REDIRECT_PARAMS for k, _ in params))
    f["is_shortener"] = int(reg_domain.lower() in _SHORTENERS)
    f["num_percent_encodings"] = len(_PERCENT_RE.findall(full))
    f["has_hex_escapes"] = int("\\x" in lower_full or "0x" in lower_host)
    f["count_www_occurrences"] = lower_full.count("www")
    f["count_com_occurrences"] = lower_full.count("com")
    # "http" reappearing past the scheme is a redirect/obfuscation tell.
    f["count_http_in_body"] = max(lower_full.count("http") - 1, 0)

    # ---- G. suspicious keywords --------------------------------------------
    for keyword in _SUSPICIOUS_KEYWORDS:
        f[f"kw_{keyword}"] = int(keyword in lower_full)

    # ---- H. brand impersonation --------------------------------------------
    lower_sld = sld.lower()
    lower_sub = subdomain.lower()
    lower_path = path.lower()
    f["brand_in_subdomain"] = int(
        any(b in lower_sub for b in _BRANDS) and not any(b == lower_sld for b in _BRANDS)
    )
    f["brand_in_path"] = int(
        any(b in lower_path for b in _BRANDS) and not any(b == lower_sld for b in _BRANDS)
    )

    return f


def _build_feature_names() -> list[str]:
    """Canonical feature order, derived from the extractor itself.

    Deriving the order from a real extraction (rather than hand-maintaining a
    list) makes it impossible for `features.json` to drift out of sync with the
    code that produces the vectors.
    """
    return list(extract_features("http://example.com/path?a=1").keys())


FEATURE_NAMES: list[str] = _build_feature_names()
FEATURE_COUNT: int = len(FEATURE_NAMES)


def extract_feature_vector(url: str, feature_order: list[str] | None = None) -> list[float]:
    """Ordered vector for model input. Serving path uses this, never dict order."""
    feats = extract_features(url)
    order = feature_order or FEATURE_NAMES
    return [float(feats.get(name, 0)) for name in order]


def decode_obfuscation(url: str) -> dict:
    """Unwrap percent-encoding and numeric-IP tricks, reporting what was found.

    Runs before feature extraction in the scan path so the model and the
    forensics services both see the de-obfuscated host.
    """
    techniques_found: list[str] = []
    cleaned = (url or "").strip()
    if _PERCENT_RE.search(cleaned):
        techniques_found.append("percent_encoding")

    try:
        parsed = urlparse(canonicalize(cleaned))
    except ValueError:
        return {"cleaned_url": cleaned, "obfuscation_techniques_found": techniques_found}
    netloc = parsed.netloc or ""
    userinfo, separator, host_port = netloc.rpartition("@")
    if separator:
        techniques_found.append("at_sign_trick")
    raw_host, _ = _host_and_port(netloc)
    host = raw_host
    if "%" in host and not host_port.startswith("["):
        try:
            decoded_host = unquote(host, errors="strict")
            idna.encode(decoded_host, uts46=True, std3_rules=True)
            host = decoded_host
        except (ValueError, UnicodeError):
            pass
    readable_host = host

    hex_match = re.match(r"^0x([0-9a-fA-F]{1,8})$", host, re.IGNORECASE)
    if hex_match:
        try:
            ip_int = int(hex_match.group(1), 16)
            readable_ip = socket.inet_ntoa(struct.pack("!I", ip_int))
            readable_host = readable_ip
            techniques_found.append(f"hex_encoded_ip ({host} -> {readable_ip})")
        except (struct.error, OSError):
            pass

    octal_match = _OCTAL_IP_RE.match(host)
    if octal_match:
        try:
            octets = [int(o, 8) for o in octal_match.groups()]
            if all(0 <= o <= 255 for o in octets):
                readable_ip = ".".join(str(o) for o in octets)
                readable_host = readable_ip
                techniques_found.append(f"octal_encoded_ip ({host} -> {readable_ip})")
        except ValueError:
            pass

    if any(ord(c) > 127 for c in host):
        techniques_found.append("non_ascii_host")
    if "xn--" in host.lower():
        techniques_found.append("punycode_host")

    if readable_host != raw_host:
        # Replace the host in the authority. Preserve userinfo, path, query,
        # fragment and percent-encoded delimiters in each of those components.
        start = len(parsed.scheme) + 3 if had_explicit_scheme(cleaned) else 0
        authority = f"{userinfo}{separator}{readable_host}{host_port[len(raw_host):]}"
        cleaned = f"{cleaned[:start]}{authority}{cleaned[start + len(netloc):]}"

    return {"cleaned_url": cleaned, "obfuscation_techniques_found": techniques_found}


def registered_domain(url: str) -> str:
    """Registered domain for a URL, used to group-split train/test in training."""
    try:
        parsed = urlparse(canonicalize(url))
        host, _ = _host_and_port(parsed.netloc)
        if ":" in host:
            return host.lower()
        ext = _EXTRACT(host)
        if ext.domain and ext.suffix:
            return f"{ext.domain}.{ext.suffix}"
        return host.lower()
    except Exception:
        return ""


if __name__ == "__main__":
    print(f"FEATURE_COUNT = {FEATURE_COUNT}")
    for sample in [
        "br-icloud.com.br",
        "https://google.com/search?q=test",
        "http://0xc0a80101/login",
        "http://paypal.com.secure-verify.tk/account/login.php",
    ]:
        feats = extract_features(sample)
        hot = {k: v for k, v in feats.items() if v not in (0, 0.0)}
        print(f"\n{sample}\n  {len(hot)} non-zero features, e.g. "
              f"{dict(list(hot.items())[:6])}")
