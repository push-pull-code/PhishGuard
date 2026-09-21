"""Typosquat detection.

False positives matter more than false negatives here. A missed typosquat still
has the model and three reputation feeds behind it; a false positive tells a
user that their bank's real website is impersonating their bank.
"""

from __future__ import annotations

import pytest

from services.domain_intel import _base_label, detect_typosquatting


class TestRegistrableLabel:
    @pytest.mark.parametrize("domain,expected", [
        ("google.com", "google"),
        ("www.google.com", "google"),
        ("mail.google.com", "google"),
        ("bbc.co.uk", "bbc"),
        ("www.bbc.co.uk", "bbc"),
        ("a.b.c.example.co.uk", "example"),
        ("iitg.ac.in", "iitg"),
    ])
    def test_uses_public_suffix_list(self, domain, expected):
        assert _base_label(domain) == expected


class TestTruePositives:
    @pytest.mark.parametrize("domain,brand", [
        ("faceboook.com", "facebook.com"),
        ("gooogle.com", "google.com"),
        ("micorsoft.com", "microsoft.com"),
    ])
    def test_edit_distance_catches_typos(self, domain, brand):
        result = detect_typosquatting(domain)
        assert result["is_typosquat"] is True
        assert result["original_brand"] == brand

    @pytest.mark.parametrize("domain,brand", [
        ("arnazon.com", "amazon.com"),      # rn -> m
        ("paypa1.com", "paypal.com"),       # 1 -> l
        ("goog1e.com", "google.com"),
        ("micros0ft.com", "microsoft.com"),  # 0 -> o
        ("wellsfarg0.com", "wellsfargo.com"),
    ])
    def test_homoglyphs_are_caught(self, domain, brand):
        """Edit distance alone scores `arnazon` the same as two random typos.

        Visually `rn` and `m` are near-identical, which is the whole attack, so
        normalisation runs before the distance check.
        """
        result = detect_typosquatting(domain)
        assert result["is_typosquat"] is True
        assert result["original_brand"] == brand
        assert result["detection"] == "homoglyph_substitution"

    @pytest.mark.parametrize("domain,brand", [
        ("netflix-support.tk", "netflix.com"),
        ("paypal-verify-account.com", "paypal.com"),
        ("amazon-security-alert.xyz", "amazon.com"),
    ])
    def test_combosquats_are_caught(self, domain, brand):
        """The brand is spelled perfectly, so edit distance against the whole
        label is large and useless. The tell is the brand as a hyphen token."""
        result = detect_typosquatting(domain)
        assert result["is_typosquat"] is True
        assert result["original_brand"] == brand
        assert result["detection"] == "combosquatting"


class TestFalsePositives:
    @pytest.mark.parametrize("domain", [
        "google.com", "www.google.com", "mail.google.com",
        "en.wikipedia.org", "github.com", "stackoverflow.com",
        "bbc.co.uk", "iitg.ac.in", "news.ycombinator.com",
        "docs.python.org", "amazon.com", "paypal.com",
    ])
    def test_legitimate_domains_are_clean(self, domain):
        assert detect_typosquatting(domain)["is_typosquat"] is False

    def test_a_brands_own_subdomains_are_not_typosquats_of_itself(self):
        """Regression: comparing the full host rather than the registrable
        label flagged every subdomain of every legitimate site."""
        for domain in ["mail.google.com", "drive.google.com", "accounts.google.com"]:
            assert detect_typosquatting(domain)["is_typosquat"] is False

    @pytest.mark.parametrize("domain", ["corn.com", "born.com", "torn.com"])
    def test_innocent_words_containing_rn_are_not_homoglyphs(self, domain):
        """`corn` normalises to `com`, which is a real Tranco label (com.com).

        The length floor on the homoglyph check is what stops this.
        """
        assert detect_typosquatting(domain)["is_typosquat"] is False

    @pytest.mark.parametrize("domain", ["coca-cola.com", "t-mobile.com",
                                        "hewlett-packard.com"])
    def test_legitimate_hyphenated_brands_are_clean(self, domain):
        assert detect_typosquatting(domain)["is_typosquat"] is False

    @pytest.mark.parametrize("domain", ["abc.com", "xyz.com", "qed.io"])
    def test_short_labels_are_not_compared(self, domain):
        """At 3-4 characters almost everything is within 2 edits of some brand."""
        assert detect_typosquatting(domain)["is_typosquat"] is False


class TestRobustness:
    @pytest.mark.parametrize("domain", ["", "   ", ".", "...", "localhost",
                                        "192.168.1.1", "a", "\x00"])
    def test_never_raises(self, domain):
        result = detect_typosquatting(domain)
        assert "is_typosquat" in result

    def test_results_are_cached(self):
        """Cached because the scan path calls it on every request and the
        answer for a given domain never changes within a process."""
        detect_typosquatting.cache_clear()
        detect_typosquatting("paypa1.com")
        detect_typosquatting("paypa1.com")
        assert detect_typosquatting.cache_info().hits >= 1

    def test_is_fast_enough_to_run_inline(self):
        """Length bucketing turned ~10,000 comparisons into a few hundred."""
        import time
        detect_typosquatting.cache_clear()
        started = time.perf_counter()
        for i in range(50):
            detect_typosquatting(f"uniquetestdomain{i}.com")
        per_call_ms = (time.perf_counter() - started) * 1000 / 50
        assert per_call_ms < 20, f"{per_call_ms:.1f} ms/call is too slow"
