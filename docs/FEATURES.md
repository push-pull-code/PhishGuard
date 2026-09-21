# Feature reference

[← README](../README.md) · [Technical report](REPORT.md) · [Architecture](ARCHITECTURE.md)

All **135** features PhishGuard extracts from a URL, grouped as the extractor emits them.

> **This file is generated.** Run `python ml/gen_feature_docs.py` after changing `ml/feature_extractor.py`. Do not edit it by hand — it exists precisely so the documentation cannot drift from the code.

Every feature is computed from the URL string alone. Nothing here touches the network: the model must score a URL *before* the browser is allowed to fetch it, so anything requiring a request would defeat the purpose. Live signals (DNS, WHOIS, reputation feeds) are layered on top by the backend — see [ARCHITECTURE.md](ARCHITECTURE.md).

The two example columns show a phishing URL and a legitimate one:

- **A** = `http://paypal.com.account-verify.secure-login.cf/webscr?cmd=_login&id=8823`
- **B** = `https://www.paypal.com/signin`

---

## URL shape (16)

Length, character-class ratios and token statistics over the whole URL. Phishing URLs skew long and punctuation-heavy because they pack reassuring words and redirect payloads into the path and query.

| # | Feature | Description | A | B |
|---|---------|-------------|---|---|
| 0 | `url_length` | Character length of the URL. | 74 | 25 |
| 1 | `url_num_digits` | Count of digits in the URL. | 4 | 0 |
| 2 | `url_num_letters` | Count of letters in the URL. | 55 | 20 |
| 3 | `url_num_upper` | Count of uppercase characters in the URL. | 0 | 0 |
| 4 | `url_num_special` | Count of non-alphanumeric characters in the URL. | 15 | 5 |
| 5 | `url_digit_ratio` | Digits as a fraction of the URL's length. | 0.0541 | 0 |
| 6 | `url_letter_ratio` | Letters as a fraction of the URL's length. | 0.743 | 0.8 |
| 7 | `url_upper_ratio` | Uppercase as a fraction of the URL's length. | 0 | 0 |
| 8 | `url_special_ratio` | Non-alphanumerics as a fraction of the URL's length. | 0.203 | 0.2 |
| 9 | `url_vowel_ratio` | Vowels as a fraction of the URL's letters. | 0.309 | 0.25 |
| 10 | `url_entropy` | Shannon entropy of the whole URL. Algorithmically generated hosts and encoded payloads raise it. | 4.79 | 3.86 |
| 11 | `url_max_consecutive_digits` | Longest unbroken run of digits anywhere in the URL. | 4 | 0 |
| 12 | `url_max_consecutive_consonants` | Longest consonant run — high in random-looking strings, low in real words. | 4 | 5 |
| 13 | `url_num_tokens` | Number of alphanumeric tokens after splitting on punctuation. | 13 | 4 |
| 14 | `url_avg_token_length` | Mean token length. | 4.54 | 5 |
| 15 | `url_max_token_length` | Longest single token. | 7 | 6 |

## Punctuation census (22)

One count per punctuation character. Cheap, and between them they capture query complexity, path depth and the encoding tricks that dedicated flags would miss individually.

| # | Feature | Description | A | B |
|---|---------|-------------|---|---|
| 16 | `count_dot` | Count of `.` in the URL. | 4 | 1 |
| 17 | `count_hyphen` | Count of `-` in the URL. | 2 | 0 |
| 18 | `count_underscore` | Count of `_` in the URL. | 1 | 0 |
| 19 | `count_slash` | Count of `/` in the URL. | 3 | 3 |
| 20 | `count_question` | Count of `?` in the URL. | 1 | 0 |
| 21 | `count_equals` | Count of `=` in the URL. | 2 | 0 |
| 22 | `count_ampersand` | Count of `&` in the URL. | 1 | 0 |
| 23 | `count_at` | Count of `@` in the URL. | 0 | 0 |
| 24 | `count_percent` | Count of `%` in the URL. | 0 | 0 |
| 25 | `count_hash` | Count of `#` in the URL. | 0 | 0 |
| 26 | `count_tilde` | Count of `~` in the URL. | 0 | 0 |
| 27 | `count_plus` | Count of `+` in the URL. | 0 | 0 |
| 28 | `count_asterisk` | Count of `*` in the URL. | 0 | 0 |
| 29 | `count_colon` | Count of `:` in the URL. | 1 | 1 |
| 30 | `count_semicolon` | Count of `;` in the URL. | 0 | 0 |
| 31 | `count_comma` | Count of `,` in the URL. | 0 | 0 |
| 32 | `count_dollar` | Count of `$` in the URL. | 0 | 0 |
| 33 | `count_exclaim` | Count of `!` in the URL. | 0 | 0 |
| 34 | `count_quote` | Count of `'` in the URL. | 0 | 0 |
| 35 | `count_lparen` | Count of `(` in the URL. | 0 | 0 |
| 36 | `count_rparen` | Count of `)` in the URL. | 0 | 0 |
| 37 | `count_space` | Count of space in the URL. | 0 | 0 |

## Host (21)

Properties of the hostname only. The host is the part a user actually reads in the address bar, so it carries most of the deception.

| # | Feature | Description | A | B |
|---|---------|-------------|---|---|
| 38 | `host_length` | Character length of the hostname. | 41 | 10 |
| 39 | `host_entropy` | Shannon entropy of the hostname. | 4.09 | 2.92 |
| 40 | `host_num_dots` | Count of dots in the hostname. | 4 | 1 |
| 41 | `host_num_hyphens` | Count of hyphens in the hostname. | 2 | 0 |
| 42 | `host_num_digits` | Count of digits in the hostname. | 0 | 0 |
| 43 | `host_digit_ratio` | Digits as a fraction of the hostname's length. | 0 | 0 |
| 44 | `host_hyphen_ratio` | Hyphens as a fraction of the hostname's length. | 0.0488 | 0 |
| 45 | `host_num_tokens` | Alphanumeric token count in the hostname. | 7 | 2 |
| 46 | `host_max_token_length` | Longest alphanumeric token in the host. | 7 | 6 |
| 47 | `host_min_token_length` | Shortest alphanumeric token in the host — the classic 'shortest word in host' feature. | 2 | 3 |
| 48 | `host_vowel_ratio` | Vowels as a fraction of the hostname's letters. | 0.371 | 0.333 |
| 49 | `host_max_consecutive_consonants` | Longest consonant run in the host. | 2 | 2 |
| 50 | `host_longest_digit_run` | Longest digit run in the host. | 0 | 0 |
| 51 | `host_has_ip` | Host is a dotted-quad IPv4 address rather than a domain name. | 0 | 0 |
| 52 | `host_is_hex_ip` | Host is a hex (`0xc0a80101`) or octal (`0300.0250.01.01`) encoded IP. | 0 | 0 |
| 53 | `host_has_port` | An explicit port is present. | 0 | 0 |
| 54 | `host_port_is_nonstandard` | Explicit port that is neither 80 nor 443. | 0 | 0 |
| 55 | `host_has_at` | An `@` appears before the host — everything to its left is ignored by the browser, which is the point. | 0 | 0 |
| 56 | `host_has_punycode` | Host contains `xn--`, the IDN encoding used for homograph attacks. | 0 | 0 |
| 57 | `host_is_non_ascii` | Host contains non-ASCII characters. | 0 | 0 |
| 98 | `host_digit_letter_transitions` | Number of digit↔letter boundaries in the host. High in algorithmically generated names like `a1b2c3d4`, zero in real words. | 0 | 0 |

## Registered domain, subdomain and TLD (18)

Split using the public suffix list, not by counting dots. `bbc.co.uk` has a two-label suffix; naive splitting reads `co` as the registered domain and mislabels every UK site.

| # | Feature | Description | A | B |
|---|---------|-------------|---|---|
| 58 | `reg_domain_length` | Character length of the registered domain. | 15 | 10 |
| 59 | `sld_length` | Character length of the registrable label. | 12 | 6 |
| 60 | `sld_entropy` | Shannon entropy of the registrable label alone. | 3.42 | 1.92 |
| 61 | `sld_num_digits` | Count of digits in the registrable label. | 0 | 0 |
| 62 | `sld_num_hyphens` | Count of hyphens in the registrable label. | 1 | 0 |
| 63 | `sld_has_hyphen` | The registrable label contains at least one hyphen. | 1 | 0 |
| 64 | `subdomain_length` | Character length of the subdomain. | 25 | 0 |
| 65 | `subdomain_depth` | Number of subdomain labels. Deep nesting pushes the real registered domain out of view in a narrow address bar. | 3 | 0 |
| 66 | `subdomain_has_digit` | The subdomain contains at least one digit. | 0 | 0 |
| 67 | `subdomain_has_hyphen` | The subdomain contains at least one hyphen. | 1 | 0 |
| 68 | `subdomain_is_generic` | — | 0 | 0 |
| 69 | `subdomain_entropy` | Shannon entropy of the subdomain. | 3.94 | 0 |
| 70 | `tld_in_subdomain` | A TLD-like label (`com`, `org`, …) sits inside the subdomain — the `paypal.com.evil.tk` shape. | 1 | 0 |
| 71 | `tld_length` | Character length of the public suffix. | 2 | 3 |
| 72 | `tld_num_dots` | Count of dots in the public suffix. | 0 | 0 |
| 73 | `tld_is_common` | TLD is one of the mainstream generic or major country TLDs. | 0 | 1 |
| 74 | `tld_is_suspicious` | TLD is one of 33 over-represented in abuse feeds (free or near-free registration, weak abuse handling). | 1 | 0 |
| 75 | `has_valid_suffix` | The host parsed against a recognised public suffix. Zero means a malformed or internal host. | 1 | 1 |

## Path (12)

Path depth, digit density, entropy and the file extension at the end. An executable extension on a deep path is a malware-distribution shape.

| # | Feature | Description | A | B |
|---|---------|-------------|---|---|
| 76 | `path_length` | Character length of the path. | 7 | 7 |
| 77 | `path_depth` | Segment depth of the path. | 1 | 1 |
| 78 | `path_num_digits` | Count of digits in the path. | 0 | 0 |
| 79 | `path_digit_ratio` | Digits as a fraction of the path's length. | 0 | 0 |
| 80 | `path_entropy` | Shannon entropy of the path. | 2.81 | 2.24 |
| 81 | `path_max_token_length` | Character length of the path max token. | 6 | 6 |
| 82 | `path_has_double_slash` | `//` inside the path — often an open-redirect or path-traversal artefact. | 0 | 0 |
| 83 | `path_has_extension` | The path's last segment has a file extension. | 0 | 0 |
| 84 | `path_ext_is_executable` | Final path segment ends in an executable extension (`.exe`, `.apk`, `.scr`, …). | 0 | 0 |
| 85 | `path_ext_is_archive` | Final path segment ends in an archive extension. | 0 | 0 |
| 86 | `path_ext_is_script` | Final path segment ends in a server-script extension (`.php`, `.asp`, …). | 0 | 0 |
| 87 | `path_ext_is_web` | Final path segment ends in an ordinary web asset extension. | 0 | 0 |

## Query and fragment (10)

Parameter counts and value shapes. A parameter whose value is itself a URL, an email address, or a long base64-looking blob is a strong tell.

| # | Feature | Description | A | B |
|---|---------|-------------|---|---|
| 88 | `query_length` | Character length of the query string. | 18 | 0 |
| 89 | `query_num_params` | Number of parameters in the query string. | 2 | 0 |
| 90 | `query_max_param_len` | Longest parameter name in the query string. | 3 | 0 |
| 91 | `query_max_value_len` | Longest parameter value in the query string. | 6 | 0 |
| 92 | `query_entropy` | Shannon entropy of the query string. | 3.73 | 0 |
| 93 | `query_has_url` | A query parameter's value looks like a URL — the open-redirect shape. | 0 | 0 |
| 94 | `query_has_email` | A query parameter contains an email address, often the pre-filled victim address. | 0 | 0 |
| 95 | `query_has_base64ish` | A query parameter contains a long base64-looking run. | 0 | 0 |
| 96 | `fragment_length` | Character length of the fragment. | 0 | 0 |
| 97 | `fragment_has_content` | The fragment is non-empty. | 0 | 0 |

## Structural and protocol (9)

Redirects, shorteners, repeated `http` past the scheme, and encoding density. Note the deliberate absence of a `scheme_is_https` feature -- see the note at the end of this file.

| # | Feature | Description | A | B |
|---|---------|-------------|---|---|
| 99 | `num_slashes_after_scheme` | Slash count after `://`. | 1 | 1 |
| 100 | `num_subdirectories` | Path segments beyond the first. | 0 | 0 |
| 101 | `has_redirect_param` | A parameter is named `url`, `redirect`, `next`, `goto`, `continue`, … | 0 | 0 |
| 102 | `is_shortener` | Registered domain is one of 20 known link shorteners. | 0 | 0 |
| 103 | `num_percent_encodings` | Count of `%XX` escapes. | 0 | 0 |
| 104 | `has_hex_escapes` | Contains `\x` escapes or a `0x` host. | 0 | 0 |
| 105 | `count_www_occurrences` | Occurrences of the literal `www` anywhere. | 0 | 0 |
| 106 | `count_com_occurrences` | Occurrences of the literal `com` anywhere, including inside a subdomain. | 1 | 1 |
| 107 | `count_http_in_body` | Occurrences of `http` past the scheme — a nested URL, usually a redirect. | 0 | 0 |

## Suspicious keywords (25)

Binary substring tests over the lowercased URL. Binary rather than counted: a URL that says `login` three times is not three times more phishy, and the counts correlate hard with `url_length`, which is already a feature.

| # | Feature | Description | A | B |
|---|---------|-------------|---|---|
| 108 | `kw_login` | URL contains the substring `login`. | 1 | 0 |
| 109 | `kw_signin` | URL contains the substring `signin`. | 0 | 1 |
| 110 | `kw_secure` | URL contains the substring `secure`. | 1 | 0 |
| 111 | `kw_account` | URL contains the substring `account`. | 1 | 0 |
| 112 | `kw_update` | URL contains the substring `update`. | 0 | 0 |
| 113 | `kw_verify` | URL contains the substring `verify`. | 1 | 0 |
| 114 | `kw_confirm` | URL contains the substring `confirm`. | 0 | 0 |
| 115 | `kw_banking` | URL contains the substring `banking`. | 0 | 0 |
| 116 | `kw_bank` | URL contains the substring `bank`. | 0 | 0 |
| 117 | `kw_paypal` | URL contains the substring `paypal`. | 1 | 1 |
| 118 | `kw_password` | URL contains the substring `password`. | 0 | 0 |
| 119 | `kw_credential` | URL contains the substring `credential`. | 0 | 0 |
| 120 | `kw_webscr` | URL contains the substring `webscr`. | 1 | 0 |
| 121 | `kw_ebayisapi` | URL contains the substring `ebayisapi`. | 0 | 0 |
| 122 | `kw_submit` | URL contains the substring `submit`. | 0 | 0 |
| 123 | `kw_wallet` | URL contains the substring `wallet`. | 0 | 0 |
| 124 | `kw_recover` | URL contains the substring `recover`. | 0 | 0 |
| 125 | `kw_unlock` | URL contains the substring `unlock`. | 0 | 0 |
| 126 | `kw_suspend` | URL contains the substring `suspend`. | 0 | 0 |
| 127 | `kw_invoice` | URL contains the substring `invoice`. | 0 | 0 |
| 128 | `kw_billing` | URL contains the substring `billing`. | 0 | 0 |
| 129 | `kw_support` | URL contains the substring `support`. | 0 | 0 |
| 130 | `kw_service` | URL contains the substring `service`. | 0 | 0 |
| 131 | `kw_alert` | URL contains the substring `alert`. | 0 | 0 |
| 132 | `kw_security` | URL contains the substring `security`. | 0 | 0 |

## Brand impersonation (2)

Fires when a well-known brand appears somewhere in the URL *other than* the registered domain -- the `paypal.com.attacker.tk` and `attacker.tk/paypal/login` shapes.

| # | Feature | Description | A | B |
|---|---------|-------------|---|---|
| 133 | `brand_in_subdomain` | A brand name appears in the subdomain while the registered domain is not that brand. | 1 | 0 |
| 134 | `brand_in_path` | A brand name appears in the path while the registered domain is not that brand. | 0 | 0 |

---

## Why there is no `scheme_is_https` feature

An earlier build had one, and it ranked **first** by XGBoost gain importance. That was the clue that something was wrong.

ISCX-URL-2016 stores 71% of its rows without any scheme (`br-icloud.com.br`), so canonicalisation invents `http://` for them. Tranco supplies bare domains, so the training pipeline synthesises full URLs for them — 80% `https://`. Measured across the corpus:

| Source | Rows | P(https) | Malicious share |
|--------|------|----------|-----------------|
| ISCX | 355,117 | 0.041 | 0.60 |
| Tranco | 83,277 | 0.801 | 0.00 |
| URLhaus | 12,322 | 0.342 | 1.00 |

`scheme_is_https` was separating **corpora**, not URLs: it was a near-proxy for *did this row come from the synthetic generator*, and the generator only ever produced legitimate URLs. Removing it cost about one F1 point on the grouped split — a point that was never real.

Little genuine signal is lost. Free certificate authorities mean HTTPS adoption among phishing sites is now comparable to legitimate sites, so the presence of TLS says far less than it did a decade ago.

See [REPORT.md § Data leakage](REPORT.md#2-the-leak-that-made-the-first-model-meaningless) for the full account.

---

## Related

- [README](../README.md) — setup and quickstart
- [REPORT.md](REPORT.md) — methodology, results and challenges
- [ARCHITECTURE.md](ARCHITECTURE.md) — where extraction sits in a request
- [`ml/feature_extractor.py`](../ml/feature_extractor.py) — the implementation
