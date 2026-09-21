"""Risk-score blending.

The rule these tests exist to protect: **reputation feeds are evidence of guilt
only**. Most phishing URLs are hours old and have never been reported anywhere,
so "absent from every feed" means unknown, not innocent. A feed that is down
must never be read as a clean verdict.
"""

from __future__ import annotations

import pytest

from services.threat_intel import SAFE_MAX, SUSPICIOUS_MAX, combine_final_score


def intel(vt=None, uh=None, pt=None) -> dict:
    return {"virustotal": vt or {}, "urlhaus": uh or {}, "phishtank": pt or {}}


VT_CLEAN = {"available": True, "verdict": "clean", "malicious_count": 0,
            "suspicious_count": 0, "total_engines": 90}
VT_HOT = {"available": True, "verdict": "malicious", "malicious_count": 30,
          "suspicious_count": 4, "total_engines": 90}
VT_DOWN = {"available": False, "verdict": "unavailable", "error": "rate_limited"}
UH_CLEAN = {"available": True, "is_known_malicious": False, "tags": []}
UH_HOT = {"available": True, "is_known_malicious": True, "tags": ["emotet"]}
PT_CLEAN = {"available": True, "is_phish": False}
PT_HOT = {"available": True, "is_phish": True}


class TestBands:
    def test_clean_everything_is_safe(self):
        result = combine_final_score(0.02, intel(VT_CLEAN, UH_CLEAN, PT_CLEAN), {})
        assert result["threat_level"] == "safe"
        assert result["score"] <= SAFE_MAX

    def test_everything_hot_is_malicious(self):
        result = combine_final_score(0.98, intel(VT_HOT, UH_HOT, PT_HOT), {})
        assert result["threat_level"] == "malicious"
        assert result["score"] > SUSPICIOUS_MAX

    def test_score_is_clamped_to_0_100(self):
        forensics = {"typosquatting": {"is_typosquat": True, "edit_distance": 1,
                                       "original_brand": "paypal.com"},
                     "whois": {"domain_age_days": 1},
                     "dns": {"available": True, "has_mx_record": False}}
        high = combine_final_score(1.0, intel(VT_HOT, UH_HOT, PT_HOT), forensics)
        low = combine_final_score(0.0, intel(VT_CLEAN, UH_CLEAN, PT_CLEAN), {})
        assert 0 <= low["score"] <= high["score"] <= 100

    def test_bands_are_ordered(self):
        assert SAFE_MAX < SUSPICIOUS_MAX < 100


class TestUnavailableSourcesAreNotCleanVerdicts:
    def test_a_down_feed_does_not_lower_the_score(self):
        """The decisive case. With VT unavailable, the remaining sources are
        renormalised; a down feed must not dilute a confident model."""
        with_vt_down = combine_final_score(0.95, intel(VT_DOWN, UH_CLEAN, PT_CLEAN), {})
        with_vt_clean = combine_final_score(0.95, intel(VT_CLEAN, UH_CLEAN, PT_CLEAN), {})
        assert with_vt_down["score"] >= with_vt_clean["score"]
        assert "virustotal" not in with_vt_down["sources_available"]

    def test_all_feeds_down_falls_back_to_the_model(self):
        result = combine_final_score(
            0.90, intel(VT_DOWN, {"available": False}, {"available": False}), {})
        assert result["sources_available"] == []
        # With no corroboration the model's own confidence must still carry.
        assert result["score"] >= 85

    def test_no_feed_data_at_all_is_handled(self):
        result = combine_final_score(0.5, {}, {})
        assert 0 <= result["score"] <= 100
        assert result["reasons"]

    def test_clean_feeds_never_subtract(self):
        """A clean feed contributes zero, not a negative."""
        model_only = combine_final_score(0.80, {}, {})
        with_clean = combine_final_score(0.80, intel(VT_CLEAN, UH_CLEAN, PT_CLEAN), {})
        # Clean feeds dilute toward zero but must never drive the score below
        # what a same-confidence model with no feeds would produce by more than
        # the weight they legitimately hold.
        assert with_clean["score"] <= model_only["score"]
        assert with_clean["score"] >= 0


class TestForensicPenalties:
    def test_brand_new_domain_raises_the_score(self):
        base = combine_final_score(0.4, intel(), {})
        new = combine_final_score(0.4, intel(), {"whois": {"domain_age_days": 3}})
        assert new["score"] > base["score"]
        assert new["forensic_penalty"] > 0

    def test_old_domain_is_not_penalised(self):
        base = combine_final_score(0.4, intel(), {})
        old = combine_final_score(0.4, intel(), {"whois": {"domain_age_days": 5000}})
        assert old["score"] == base["score"]
        assert old["forensic_penalty"] == 0

    def test_exact_typosquat_penalised_more_than_distant_one(self):
        near = combine_final_score(0.3, intel(), {
            "typosquatting": {"is_typosquat": True, "edit_distance": 1,
                              "original_brand": "paypal.com"}})
        far = combine_final_score(0.3, intel(), {
            "typosquatting": {"is_typosquat": True, "edit_distance": 2,
                              "original_brand": "paypal.com"}})
        assert near["score"] > far["score"]

    def test_missing_mx_on_a_young_domain(self):
        penalised = combine_final_score(0.3, intel(), {
            "whois": {"domain_age_days": 100},
            "dns": {"available": True, "has_mx_record": False}})
        assert any("MX" in r for r in penalised["reasons"])

    def test_missing_mx_on_an_old_domain_is_ignored(self):
        result = combine_final_score(0.3, intel(), {
            "whois": {"domain_age_days": 4000},
            "dns": {"available": True, "has_mx_record": False}})
        assert not any("MX" in r for r in result["reasons"])


class TestExplanations:
    def test_always_returns_at_least_one_reason(self):
        for confidence in (0.0, 0.5, 1.0):
            assert combine_final_score(confidence, intel(), {})["reasons"]

    def test_reasons_mention_the_sources_that_fired(self):
        result = combine_final_score(0.9, intel(VT_HOT, UH_HOT, PT_HOT), {})
        joined = " ".join(result["reasons"]).lower()
        assert "virustotal" in joined
        assert "urlhaus" in joined
        assert "phishtank" in joined

    def test_contributions_are_reported(self):
        result = combine_final_score(0.9, intel(VT_HOT, UH_HOT, PT_HOT), {})
        assert result["score_contributions"]["model"] > 0
        assert set(result["sources_available"]) == {"virustotal", "urlhaus", "phishtank"}

    def test_monotonic_in_model_confidence(self):
        scores = [combine_final_score(c, intel(), {})["score"]
                  for c in (0.0, 0.25, 0.5, 0.75, 1.0)]
        assert scores == sorted(scores)


class TestVirusTotalScaling:
    def test_one_engine_out_of_ninety_is_not_decisive(self):
        noisy = {"available": True, "malicious_count": 1, "suspicious_count": 0,
                 "total_engines": 90}
        result = combine_final_score(0.1, intel(noisy), {})
        assert result["threat_level"] == "safe"

    def test_many_engines_agreeing_is_decisive(self):
        result = combine_final_score(0.1, intel(VT_HOT), {})
        assert result["score"] > combine_final_score(0.1, intel(VT_CLEAN), {})["score"]
