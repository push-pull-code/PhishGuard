"""Generate docs/FEATURES.md from the extractor itself.

Generated rather than hand-written so the reference cannot drift from the code.
Run after changing `feature_extractor.py`:

    python ml/gen_feature_docs.py
"""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ml.feature_extractor import (FEATURE_NAMES, _BRANDS, _PUNCT_NAMES,
                                  _SHORTENERS, _SUSPICIOUS_KEYWORDS,
                                  _SUSPICIOUS_TLDS, extract_features)

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(_ROOT, "docs", "FEATURES.md")

# Groups in emission order, with the rationale for each block.
GROUPS = [
    ("URL shape", lambda n: n.startswith("url_"),
     "Length, character-class ratios and token statistics over the whole URL. "
     "Phishing URLs skew long and punctuation-heavy because they pack "
     "reassuring words and redirect payloads into the path and query."),
    ("Punctuation census", lambda n: n.startswith("count_") and n not in
     {"count_http_in_body", "count_www_occurrences", "count_com_occurrences"},
     "One count per punctuation character. Cheap, and between them they "
     "capture query complexity, path depth and the encoding tricks that "
     "dedicated flags would miss individually."),
    ("Host", lambda n: n.startswith("host_"),
     "Properties of the hostname only. The host is the part a user actually "
     "reads in the address bar, so it carries most of the deception."),
    ("Registered domain, subdomain and TLD",
     lambda n: n.startswith(("reg_", "sld_", "subdomain_", "tld_")) or n == "has_valid_suffix",
     "Split using the public suffix list, not by counting dots. `bbc.co.uk` "
     "has a two-label suffix; naive splitting reads `co` as the registered "
     "domain and mislabels every UK site."),
    ("Path", lambda n: n.startswith("path_"),
     "Path depth, digit density, entropy and the file extension at the end. "
     "An executable extension on a deep path is a malware-distribution shape."),
    ("Query and fragment", lambda n: n.startswith(("query_", "fragment_")),
     "Parameter counts and value shapes. A parameter whose value is itself a "
     "URL, an email address, or a long base64-looking blob is a strong tell."),
    ("Structural and protocol", lambda n: n in {
        "num_slashes_after_scheme", "num_subdirectories", "has_redirect_param",
        "is_shortener", "num_percent_encodings", "has_hex_escapes",
        "count_www_occurrences", "count_com_occurrences", "count_http_in_body",
        "host_digit_letter_transitions"},
     "Redirects, shorteners, repeated `http` past the scheme, and encoding "
     "density. Note the deliberate absence of a `scheme_is_https` feature -- "
     "see the note at the end of this file."),
    ("Suspicious keywords", lambda n: n.startswith("kw_"),
     "Binary substring tests over the lowercased URL. Binary rather than "
     "counted: a URL that says `login` three times is not three times more "
     "phishy, and the counts correlate hard with `url_length`, which is "
     "already a feature."),
    ("Brand impersonation", lambda n: n.startswith("brand_"),
     "Fires when a well-known brand appears somewhere in the URL *other than* "
     "the registered domain -- the `paypal.com.attacker.tk` and "
     "`attacker.tk/paypal/login` shapes."),
]

SPECIFIC = {
    "url_entropy": "Shannon entropy of the whole URL. Algorithmically generated hosts and encoded payloads raise it.",
    "url_max_consecutive_digits": "Longest unbroken run of digits anywhere in the URL.",
    "url_max_consecutive_consonants": "Longest consonant run — high in random-looking strings, low in real words.",
    "url_num_tokens": "Number of alphanumeric tokens after splitting on punctuation.",
    "url_avg_token_length": "Mean token length.",
    "url_max_token_length": "Longest single token.",
    "host_entropy": "Shannon entropy of the hostname.",
    "host_has_ip": "Host is a dotted-quad IPv4 address rather than a domain name.",
    "host_is_hex_ip": "Host is a hex (`0xc0a80101`) or octal (`0300.0250.01.01`) encoded IP.",
    "host_has_port": "An explicit port is present.",
    "host_port_is_nonstandard": "Explicit port that is neither 80 nor 443.",
    "host_has_at": "An `@` appears before the host — everything to its left is ignored by the browser, which is the point.",
    "host_has_punycode": "Host contains `xn--`, the IDN encoding used for homograph attacks.",
    "host_is_non_ascii": "Host contains non-ASCII characters.",
    "host_starts_www": "Host begins with `www.`.",
    "host_min_token_length": "Shortest alphanumeric token in the host — the classic 'shortest word in host' feature.",
    "host_max_token_length": "Longest alphanumeric token in the host.",
    "host_longest_digit_run": "Longest digit run in the host.",
    "host_max_consecutive_consonants": "Longest consonant run in the host.",
    "host_digit_letter_transitions": "Number of digit↔letter boundaries in the host. High in algorithmically generated names like `a1b2c3d4`, zero in real words.",
    "subdomain_depth": "Number of subdomain labels. Deep nesting pushes the real registered domain out of view in a narrow address bar.",
    "tld_in_subdomain": "A TLD-like label (`com`, `org`, …) sits inside the subdomain — the `paypal.com.evil.tk` shape.",
    "tld_is_suspicious": f"TLD is one of {len(_SUSPICIOUS_TLDS)} over-represented in abuse feeds (free or near-free registration, weak abuse handling).",
    "tld_is_common": "TLD is one of the mainstream generic or major country TLDs.",
    "has_valid_suffix": "The host parsed against a recognised public suffix. Zero means a malformed or internal host.",
    "sld_entropy": "Shannon entropy of the registrable label alone.",
    "path_has_double_slash": "`//` inside the path — often an open-redirect or path-traversal artefact.",
    "path_ext_is_executable": "Final path segment ends in an executable extension (`.exe`, `.apk`, `.scr`, …).",
    "path_ext_is_archive": "Final path segment ends in an archive extension.",
    "path_ext_is_script": "Final path segment ends in a server-script extension (`.php`, `.asp`, …).",
    "path_ext_is_web": "Final path segment ends in an ordinary web asset extension.",
    "query_has_url": "A query parameter's value looks like a URL — the open-redirect shape.",
    "query_has_email": "A query parameter contains an email address, often the pre-filled victim address.",
    "query_has_base64ish": "A query parameter contains a long base64-looking run.",
    "has_redirect_param": "A parameter is named `url`, `redirect`, `next`, `goto`, `continue`, …",
    "is_shortener": f"Registered domain is one of {len(_SHORTENERS)} known link shorteners.",
    "num_percent_encodings": "Count of `%XX` escapes.",
    "has_hex_escapes": "Contains `\\x` escapes or a `0x` host.",
    "count_http_in_body": "Occurrences of `http` past the scheme — a nested URL, usually a redirect.",
    "count_www_occurrences": "Occurrences of the literal `www` anywhere.",
    "count_com_occurrences": "Occurrences of the literal `com` anywhere, including inside a subdomain.",
    "num_slashes_after_scheme": "Slash count after `://`.",
    "num_subdirectories": "Path segments beyond the first.",
    "brand_in_subdomain": "A brand name appears in the subdomain while the registered domain is not that brand.",
    "brand_in_path": "A brand name appears in the path while the registered domain is not that brand.",
}

SUFFIX_TEMPLATES = [
    ("_num_digits", "Count of digits in the {scope}."),
    ("_num_letters", "Count of letters in the {scope}."),
    ("_num_upper", "Count of uppercase characters in the {scope}."),
    ("_num_special", "Count of non-alphanumeric characters in the {scope}."),
    ("_digit_ratio", "Digits as a fraction of the {scope}'s length."),
    ("_letter_ratio", "Letters as a fraction of the {scope}'s length."),
    ("_upper_ratio", "Uppercase as a fraction of the {scope}'s length."),
    ("_special_ratio", "Non-alphanumerics as a fraction of the {scope}'s length."),
    ("_vowel_ratio", "Vowels as a fraction of the {scope}'s letters."),
    ("_hyphen_ratio", "Hyphens as a fraction of the {scope}'s length."),
    ("_num_hyphens", "Count of hyphens in the {scope}."),
    ("_num_dots", "Count of dots in the {scope}."),
    ("_num_tokens", "Alphanumeric token count in the {scope}."),
    ("_entropy", "Shannon entropy of the {scope}."),
    ("_length", "Character length of the {scope}."),
    ("_has_digit", "The {scope} contains at least one digit."),
    ("_has_hyphen", "The {scope} contains at least one hyphen."),
    ("_depth", "Segment depth of the {scope}."),
    ("_num_params", "Number of parameters in the {scope}."),
    ("_max_param_len", "Longest parameter name in the {scope}."),
    ("_max_value_len", "Longest parameter value in the {scope}."),
    ("_max_token_length", "Longest alphanumeric token in the {scope}."),
    ("_has_content", "The {scope} is non-empty."),
    ("_has_extension", "The {scope}'s last segment has a file extension."),
]

SCOPES = {"url": "URL", "host": "hostname", "sld": "registrable label",
          "subdomain": "subdomain", "tld": "public suffix", "path": "path",
          "query": "query string", "fragment": "fragment", "reg_domain": "registered domain"}


def describe(name: str) -> str:
    if name in SPECIFIC:
        return SPECIFIC[name]
    if name.startswith("kw_"):
        return f"URL contains the substring `{name[3:]}`."
    if name.startswith("count_"):
        char = next((c for c, n in _PUNCT_NAMES.items() if n == name[6:]), "?")
        display = "space" if char == " " else f"`{char}`"
        return f"Count of {display} in the URL."
    for suffix, template in SUFFIX_TEMPLATES:
        if name.endswith(suffix):
            prefix = name[: -len(suffix)]
            return template.format(scope=SCOPES.get(prefix, prefix.replace("_", " ")))
    return "—"


def main() -> None:
    sample_phish = extract_features(
        "http://paypal.com.account-verify.secure-login.cf/webscr?cmd=_login&id=8823")
    sample_legit = extract_features("https://www.paypal.com/signin")

    assigned: set[str] = set()
    lines = [
        "# Feature reference",
        "",
        "[← README](../README.md) · [Technical report](REPORT.md) · "
        "[Architecture](ARCHITECTURE.md)",
        "",
        f"All **{len(FEATURE_NAMES)}** features PhishGuard extracts from a URL, "
        "grouped as the extractor emits them.",
        "",
        "> **This file is generated.** Run `python ml/gen_feature_docs.py` after "
        "changing `ml/feature_extractor.py`. Do not edit it by hand — it exists "
        "precisely so the documentation cannot drift from the code.",
        "",
        "Every feature is computed from the URL string alone. Nothing here "
        "touches the network: the model must score a URL *before* the browser "
        "is allowed to fetch it, so anything requiring a request would defeat "
        "the purpose. Live signals (DNS, WHOIS, reputation feeds) are layered "
        "on top by the backend — see [ARCHITECTURE.md](ARCHITECTURE.md).",
        "",
        "The two example columns show a phishing URL and a legitimate one:",
        "",
        "- **A** = `http://paypal.com.account-verify.secure-login.cf/webscr?cmd=_login&id=8823`",
        "- **B** = `https://www.paypal.com/signin`",
        "",
        "---",
        "",
    ]

    for title, predicate, rationale in GROUPS:
        members = [n for n in FEATURE_NAMES if predicate(n) and n not in assigned]
        assigned.update(members)
        if not members:
            continue
        lines += [f"## {title} ({len(members)})", "", rationale, "",
                  "| # | Feature | Description | A | B |",
                  "|---|---------|-------------|---|---|"]
        for name in members:
            index = FEATURE_NAMES.index(name)
            a, b = sample_phish[name], sample_legit[name]
            fmt = lambda v: f"{v:.3g}" if isinstance(v, float) else str(v)
            lines.append(f"| {index} | `{name}` | {describe(name)} | "
                         f"{fmt(a)} | {fmt(b)} |")
        lines.append("")

    leftover = [n for n in FEATURE_NAMES if n not in assigned]
    if leftover:
        lines += [f"## Ungrouped ({len(leftover)})", "",
                  "| # | Feature | Description |", "|---|---------|-------------|"]
        for name in leftover:
            lines.append(f"| {FEATURE_NAMES.index(name)} | `{name}` | {describe(name)} |")
        lines.append("")

    lines += [
        "---",
        "",
        "## Why there is no `scheme_is_https` feature",
        "",
        "An earlier build had one, and it ranked **first** by XGBoost gain "
        "importance. That was the clue that something was wrong.",
        "",
        "ISCX-URL-2016 stores 71% of its rows without any scheme "
        "(`br-icloud.com.br`), so canonicalisation invents `http://` for them. "
        "Tranco supplies bare domains, so the training pipeline synthesises "
        "full URLs for them — 80% `https://`. Measured across the corpus:",
        "",
        "| Source | Rows | P(https) | Malicious share |",
        "|--------|------|----------|-----------------|",
        "| ISCX | 355,117 | 0.041 | 0.60 |",
        "| Tranco | 83,277 | 0.801 | 0.00 |",
        "| URLhaus | 12,322 | 0.342 | 1.00 |",
        "",
        "`scheme_is_https` was separating **corpora**, not URLs: it was a "
        "near-proxy for *did this row come from the synthetic generator*, and "
        "the generator only ever produced legitimate URLs. Removing it cost "
        "about one F1 point on the grouped split — a point that was never real.",
        "",
        "Little genuine signal is lost. Free certificate authorities mean HTTPS "
        "adoption among phishing sites is now comparable to legitimate sites, "
        "so the presence of TLS says far less than it did a decade ago.",
        "",
        "See [REPORT.md § Data leakage](REPORT.md#2-the-leak-that-made-the-first-model-meaningless) "
        "for the full account.",
        "",
        "---",
        "",
        "## Related",
        "",
        "- [README](../README.md) — setup and quickstart",
        "- [REPORT.md](REPORT.md) — methodology, results and challenges",
        "- [ARCHITECTURE.md](ARCHITECTURE.md) — where extraction sits in a request",
        "- [`ml/feature_extractor.py`](../ml/feature_extractor.py) — the implementation",
        "",
    ]

    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))
    print(f"[+] Wrote {os.path.relpath(OUT, _ROOT)} "
          f"({len(FEATURE_NAMES)} features, {len(lines)} lines)")


if __name__ == "__main__":
    main()
