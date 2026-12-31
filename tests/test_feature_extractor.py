"""Feature extraction tests.

The first class is the important one: it pins the bug that made the original
model's accuracy meaningless. Everything else guards the contract the model
depends on -- a fixed count, a fixed order, and never raising.
"""

from __future__ import annotations

import math

import pytest

from ml.feature_extractor import (FEATURE_COUNT, FEATURE_NAMES, canonicalize,
                                  decode_obfuscation, extract_feature_vector,
                                  extract_features, registered_domain)


class TestNoTrainServeSkew:
    """A bare URL and a schemed URL must produce identical features.

    This is the regression test for the leak that dominated the first model.
    ISCX stores most URLs bare; the backend prepends `http://` before scanning.
    If those two forms disagree, the model is trained in one feature space and
    served in another, and `domain_length == 0` becomes a proxy for "this row
    came from the ISCX CSV" rather than a property of the URL.
    """

    @pytest.mark.parametrize("bare", [
        "br-icloud.com.br",
        "mp3raid.com/music/krizz_kaliko.html",
        "example.com/login?next=/account",
        "sub.domain.co.uk/path",
    ])
    def test_bare_and_schemed_are_identical(self, bare):
        assert extract_features(bare) == extract_features(f"http://{bare}")

    @pytest.mark.parametrize("bare", ["br-icloud.com.br", "example.com/a/b"])
    def test_host_features_are_populated_for_bare_urls(self, bare):
        features = extract_features(bare)
        assert features["host_length"] > 0, (
            "host_length collapsed to 0 - urlparse put the host in .path again")
        assert features["reg_domain_length"] > 0
        assert features["has_valid_suffix"] == 1

    def test_canonicalize_adds_scheme_only_when_missing(self):
        assert canonicalize("example.com") == "http://example.com"
        assert canonicalize("https://example.com") == "https://example.com"
        assert canonicalize("  example.com  ") == "http://example.com"
        assert canonicalize("") == ""

    def test_no_provenance_feature_survives(self):
        """`had_explicit_scheme` was itself a leak and must stay removed."""
        assert "had_explicit_scheme" not in FEATURE_NAMES

    @pytest.mark.parametrize("host", ["amazon.in", "bbc.co.uk", "google.com"])
    def test_www_is_normalised_away(self, host):
        """`www.` must not reach any host feature.

        In ISCX-URL-2016 it sits on 34.2% of phishing rows and 2.8% of benign
        ones -- a 12x gap that is an artefact of how the two halves were
        collected, not a property of phishing. Left in, the model learns
        "starts with www means phishing" and then flags www.amazon.in,
        www.bbc.co.uk and most of the real web.
        """
        with_www = extract_features(f"https://www.{host}/path")
        without = extract_features(f"https://{host}/path")
        # Every feature, not just host-scoped ones. An earlier version of this
        # test only checked `host_*` and friends, and passed while
        # `count_www_occurrences` -- which reads the whole URL string -- was
        # still the strongest feature in the model.
        differing = {k for k in with_www if with_www[k] != without[k]}
        assert not differing, f"www leaked into: {differing}"

    def test_www_normalisation_survives_userinfo_and_ports(self):
        assert (extract_features("http://user@www.a.com:8080/p?q=1")
                == extract_features("http://user@a.com:8080/p?q=1"))

    def test_www_in_a_path_is_still_counted(self):
        """Normalisation targets the host prefix only. `www` appearing inside a
        path is a genuine signal -- `evil.tk/www.paypal.com/login`."""
        assert extract_features(
            "http://evil.tk/www.paypal.com/login")["count_www_occurrences"] == 1
        assert extract_features("https://www.nytimes.com/x")["count_www_occurrences"] == 0

    def test_www_feature_is_gone(self):
        assert "host_starts_www" not in FEATURE_NAMES


class TestFeatureContract:
    def test_exactly_135_features(self):
        assert FEATURE_COUNT == 135
        assert len(FEATURE_NAMES) == 135
        assert len(set(FEATURE_NAMES)) == 135, "duplicate feature name"

    def test_every_url_yields_every_feature(self, phishing_urls, legitimate_urls):
        for url in phishing_urls + legitimate_urls:
            assert set(extract_features(url)) == set(FEATURE_NAMES)

    def test_order_is_stable_across_calls(self):
        a = list(extract_features("https://a.com/x").keys())
        b = list(extract_features("http://totally-different.org/y?z=1").keys())
        assert a == b == FEATURE_NAMES

    def test_vector_matches_requested_order(self):
        url = "http://paypal.com.evil.tk/login"
        features = extract_features(url)
        reversed_order = list(reversed(FEATURE_NAMES))
        vector = extract_feature_vector(url, reversed_order)
        assert vector == [float(features[name]) for name in reversed_order]

    def test_values_are_numeric_and_finite(self, phishing_urls):
        for url in phishing_urls:
            for name, value in extract_features(url).items():
                assert isinstance(value, (int, float)), f"{name} is {type(value)}"
                assert math.isfinite(float(value)), f"{name} is not finite"

    def test_deterministic(self):
        url = "http://a-b-c.example.co.uk/p/q?r=1&s=2#frag"
        assert extract_features(url) == extract_features(url)


class TestMalformedInput:
    """Extraction runs inside a request handler and a 450k-row loop.

    It must degrade to zeros, never raise.
    """

    @pytest.mark.parametrize("url", [
        "", "   ", "http://", "://nonsense", "http://[", "https://:::",
        "ht!tp://bad", "a" * 3000, "http://" + "x" * 2000 + ".com",
        "http://exam ple.com/a b c", "\x00\x01",
    ])
    def test_never_raises(self, url):
        features = extract_features(url)
        assert set(features) == set(FEATURE_NAMES)

    def test_none_is_handled(self):
        assert set(extract_features(None)) == set(FEATURE_NAMES)


class TestSignalCorrectness:
    def test_ip_host_detected(self):
        assert extract_features("http://192.168.1.1/login")["host_has_ip"] == 1
        assert extract_features("https://example.com/")["host_has_ip"] == 0

    def test_hex_ip_detected(self):
        assert extract_features("http://0xc0a80101/x")["host_is_hex_ip"] == 1

    def test_suspicious_tld(self):
        assert extract_features("http://evil.tk/x")["tld_is_suspicious"] == 1
        assert extract_features("https://good.com/x")["tld_is_suspicious"] == 0

    def test_common_tld(self):
        assert extract_features("https://a.com/")["tld_is_common"] == 1
        assert extract_features("http://a.tk/")["tld_is_common"] == 0

    def test_tld_buried_in_subdomain(self):
        assert extract_features("http://paypal.com.evil.tk/x")["tld_in_subdomain"] == 1
        assert extract_features("https://mail.google.com/x")["tld_in_subdomain"] == 0

    def test_brand_in_subdomain_but_not_registered_domain(self):
        assert extract_features("http://paypal.evil.tk/x")["brand_in_subdomain"] == 1
        # paypal.com genuinely owns the registered domain, so this is not
        # impersonation and must not fire.
        assert extract_features("https://www.paypal.com/signin")["brand_in_subdomain"] == 0

    def test_at_sign_before_host(self):
        assert extract_features("http://user@evil.com/x")["host_has_at"] == 1

    def test_shortener(self):
        assert extract_features("https://bit.ly/3abcXYZ")["is_shortener"] == 1
        assert extract_features("https://example.com/3abcXYZ")["is_shortener"] == 0

    def test_redirect_param(self):
        assert extract_features(
            "https://site.com/go?url=http://evil.tk")["has_redirect_param"] == 1
        assert extract_features("https://site.com/go?id=7")["has_redirect_param"] == 0

    def test_no_scheme_feature_exists(self):
        """Scheme is a corpus artefact here, not a URL property.

        71% of ISCX rows carry no scheme, so canonicalisation invents `http://`
        for them, while synthesised Tranco rows are 80% `https://`. A
        `scheme_is_https` feature therefore separates source corpora, and it
        ranked *first* by gain importance until it was removed.
        """
        assert "scheme_is_https" not in FEATURE_NAMES
        # The scheme still contributes one character to url_length and friends,
        # which is unavoidable and harmless; what must not exist is a feature
        # that reads the scheme as a signal in its own right.
        https = extract_features("https://a.com/path")
        http = extract_features("http://a.com/path")
        differing = {k for k in https if https[k] != http[k]}
        assert differing <= {"url_length", "url_num_letters", "url_letter_ratio",
                             "url_special_ratio", "url_vowel_ratio",
                             "url_num_special", "url_entropy",
                             "url_avg_token_length", "url_max_token_length",
                             "url_num_tokens", "url_digit_ratio",
                             "url_upper_ratio", "url_max_consecutive_consonants"}, (
            f"scheme leaked into non-length features: {differing}")

    def test_digit_letter_transitions_flag_random_hosts(self):
        random_host = extract_features("http://a1b2c3d4.tk/")["host_digit_letter_transitions"]
        word_host = extract_features("https://www.google.com/")["host_digit_letter_transitions"]
        assert random_host > word_host == 0

    def test_entropy_rises_with_randomness(self):
        structured = extract_features("http://aaaaaaaaaaaaaaaa.com/")["host_entropy"]
        random_ish = extract_features("http://x7q2mz9kp4bv1n.com/")["host_entropy"]
        assert random_ish > structured

    def test_subdomain_depth(self):
        assert extract_features("http://a.b.c.example.com/")["subdomain_depth"] == 3
        assert extract_features("http://example.com/")["subdomain_depth"] == 0

    def test_path_depth_and_extension(self):
        features = extract_features("http://a.com/one/two/three/file.exe")
        assert features["path_depth"] == 4
        assert features["path_ext_is_executable"] == 1


class TestObfuscationDecoding:
    def test_hex_ip_is_unwrapped(self):
        result = decode_obfuscation("http://0xc0a80101/login")
        assert "192.168.1.1" in result["cleaned_url"]
        assert any("hex_encoded_ip" in t for t in result["obfuscation_techniques_found"])

    def test_octal_ip_is_unwrapped(self):
        result = decode_obfuscation("http://0300.0250.01.01/login")
        assert "192.168.1.1" in result["cleaned_url"]

    def test_percent_encoding_flagged(self):
        result = decode_obfuscation("http://example.com/%61%62%63")
        assert "percent_encoding" in result["obfuscation_techniques_found"]

    def test_encoded_path_and_query_stay_in_their_components(self):
        url = "https://example.com/path%3Fname%23tag?next=%2Fother"
        result = decode_obfuscation(url)
        assert result["cleaned_url"] == url

    def test_decode_numeric_host_without_replacing_matching_userinfo(self):
        url = "http://0xc0a80101@0xc0a80101/path/0xc0a80101"
        assert decode_obfuscation(url)["cleaned_url"] == "http://0xc0a80101@192.168.1.1/path/0xc0a80101"

    def test_at_sign_trick_flagged(self):
        result = decode_obfuscation("http://192.168.1.1@evil.com/x")
        assert "at_sign_trick" in result["obfuscation_techniques_found"]

    def test_punycode_flagged(self):
        result = decode_obfuscation("http://xn--80ak6aa92e.com/")
        assert "punycode_host" in result["obfuscation_techniques_found"]

    def test_clean_url_reports_nothing(self):
        result = decode_obfuscation("https://www.example.com/about")
        assert result["obfuscation_techniques_found"] == []

    def test_never_raises_on_junk(self):
        for url in ["", "http://", "0x", "://", None]:
            decode_obfuscation(url or "")


class TestRegisteredDomain:
    """Used as the cache key and the train/test grouping key, so it has to be
    right on multi-part suffixes."""

    @pytest.mark.parametrize("url,expected", [
        ("https://www.google.com/x", "google.com"),
        ("http://mail.google.com", "google.com"),
        ("https://bbc.co.uk/news", "bbc.co.uk"),
        ("http://a.b.c.example.co.uk/", "example.co.uk"),
        ("example.com/path", "example.com"),
        ("https://en.wikipedia.org/wiki/X", "wikipedia.org"),
        ("https://one.example.test/path", "one.example.test"),
    ])
    def test_extracts_registrable_domain(self, url, expected):
        assert registered_domain(url) == expected

    def test_never_raises(self):
        for url in ["", "http://", "not a url", "\x00"]:
            registered_domain(url)
