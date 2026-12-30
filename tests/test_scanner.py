"""End-to-end scan pipeline, with the network stubbed.

`services.scanner` is the module both the API and the Streamlit demo call, so
these tests cover the path a user actually exercises in either one.
"""

from __future__ import annotations

import asyncio

import pytest

import services.scanner as scanner


@pytest.fixture
def offline(monkeypatch):
    """Deterministic stand-ins for every outbound call."""
    async def fake_threat_intel(url: str, sources: frozenset[str]) -> dict:
        return {
            "virustotal": {"available": False, "verdict": "unavailable"},
            "urlhaus": {"available": True, "verdict": "clean",
                        "is_known_malicious": False, "tags": []},
            "phishtank": {"available": False, "verdict": "unavailable"},
        }

    async def fake_dns(domain: str) -> dict:
        return {"available": True, "has_a_record": True, "has_mx_record": True,
                "ip_addresses": ["1.2.3.4"], "nameservers": []}

    def fake_whois(domain: str) -> dict:
        return {"available": True, "registrar": "Test", "domain_age_days": 4000,
                "creation_date": "2014-01-01T00:00:00+00:00",
                "is_newly_registered": False}

    monkeypatch.setattr(scanner, "run_threat_intel", fake_threat_intel)
    monkeypatch.setattr(scanner, "get_dns_records", fake_dns)
    monkeypatch.setattr(scanner, "get_whois_info", fake_whois)


def run(coro):
    return asyncio.run(coro)


class TestScanShape:
    def test_returns_all_documented_keys(self, offline):
        result = run(scanner.perform_scan("https://example.com/"))
        for key in ("url", "cleaned_url", "domain", "obfuscation_found", "ml",
                    "threat_intel", "forensics", "final", "response_time_ms",
                    "timings_ms"):
            assert key in result

    def test_works_without_a_model(self, offline):
        """A missing model must degrade to threat-intel-only, not crash."""
        result = run(scanner.perform_scan("https://example.com/", model=None))
        assert result["ml"]["confidence"] is None
        assert result["ml"]["available"] is False
        assert result["ml"]["is_phishing"] is None
        assert result["final"]["threat_level"] == "indeterminate"

    def test_invalid_prediction_never_becomes_a_safe_verdict(self):
        class BrokenModel:
            def predict_proba(self, inputs):
                return [[float("nan"), float("nan")]]

        result = run(scanner.perform_scan("https://example.com/", model=BrokenModel()))
        assert result["ml"]["confidence"] is None
        assert result["final"]["threat_level"] == "indeterminate"

    def test_domain_strips_www(self, offline):
        result = run(scanner.perform_scan("https://www.example.com/path"))
        assert result["domain"] == "example.com"

    def test_timings_are_recorded(self, offline):
        result = run(scanner.perform_scan("https://example.com/"))
        assert result["timings_ms"]["model_ms"] >= 0
        assert result["timings_ms"]["intel_ms"] >= 0


class TestDegradation:
    def test_a_hanging_feed_does_not_hang_the_scan(self, monkeypatch):
        """The budget exists so one slow dependency cannot hold a scan open."""
        async def hangs(url, sources):
            await asyncio.sleep(30)

        async def fast_dns(domain):
            return {"available": True, "has_a_record": True, "has_mx_record": True}

        monkeypatch.setattr(scanner, "run_threat_intel", hangs)
        monkeypatch.setattr(scanner, "get_dns_records", fast_dns)
        monkeypatch.setattr(scanner, "get_whois_info",
                            lambda d: {"available": False, "domain_age_days": None})
        monkeypatch.setattr(scanner, "THREAT_INTEL_BUDGET", 0.2)

        import time
        started = time.perf_counter()
        result = run(scanner.perform_scan("https://example.com/", enrichment=("virustotal",)))
        elapsed = time.perf_counter() - started

        assert elapsed < 5, f"scan took {elapsed:.1f}s despite a 0.2s budget"
        assert result["threat_intel"]["virustotal"]["error"].startswith("timed out")

    def test_a_raising_feed_does_not_fail_the_scan(self, monkeypatch):
        async def explodes(url, sources):
            raise RuntimeError("feed is down")

        async def fast_dns(domain):
            return {"available": True, "has_a_record": True, "has_mx_record": True}

        monkeypatch.setattr(scanner, "run_threat_intel", explodes)
        monkeypatch.setattr(scanner, "get_dns_records", fast_dns)
        monkeypatch.setattr(scanner, "get_whois_info",
                            lambda d: {"available": False, "domain_age_days": None})

        result = run(scanner.perform_scan("https://example.com/", enrichment=("virustotal",)))
        assert result["final"]["threat_level"] == "indeterminate"

    def test_default_avoids_all_lookups(self, monkeypatch):
        called = []

        async def async_lookup(*args):
            called.append(args)
            return {}

        monkeypatch.setattr(scanner, "run_threat_intel", async_lookup)
        monkeypatch.setattr(scanner, "get_dns_records", async_lookup)
        monkeypatch.setattr(scanner, "get_whois_info", lambda host: called.append(host))
        result = run(scanner.perform_scan("https://example.com/"))
        assert called == []
        assert result["timings_ms"]["intel_ms"] == 0.0

    @pytest.mark.parametrize("url", [
        "http://localhost/page", "http://127.0.0.1/page", "https://example.com/page?key=demo",
        "https://example.com/page#fragment", "https://user@example.com/page",
    ])
    def test_provider_is_not_called_for_ineligible_url(self, monkeypatch, url):
        calls = []

        async def fake_provider(target, sources):
            calls.append((target, sources))
            return {}

        monkeypatch.setattr(scanner, "run_threat_intel", fake_provider)
        result = run(scanner.perform_scan(url, enrichment=("virustotal",)))
        assert calls == []
        assert result["threat_intel"]["virustotal"]["error"] == "url_privacy_filter"


class TestObfuscationIntegration:
    def test_hex_ip_is_decoded_before_scoring(self, offline):
        result = run(scanner.perform_scan("http://0xc0a80101/login"))
        assert "192.168.1.1" in result["cleaned_url"]
        assert result["domain"] == "192.168.1.1"

    def test_bare_url_is_canonicalised(self, offline):
        result = run(scanner.perform_scan("example.com/login"))
        assert result["cleaned_url"].startswith("http://")


class TestSignals:
    def test_top_signals_explain_unusual_features(self):
        from ml.feature_extractor import extract_features
        features = extract_features("http://paypal.evil.tk/login")
        signals = scanner.top_signals(features)
        assert signals
        assert all({"feature", "value", "explanation"} <= set(s) for s in signals)

    def test_magnitude_features_need_a_real_magnitude(self):
        """`subdomain_depth = 1` is every `www.` site and means nothing."""
        from ml.feature_extractor import extract_features
        shallow = extract_features("https://www.example.com/")
        names = {s["feature"] for s in scanner.top_signals(shallow)}
        assert "subdomain_depth" not in names

        deep = extract_features("https://a.b.c.d.example.com/")
        names = {s["feature"] for s in scanner.top_signals(deep)}
        assert "subdomain_depth" in names

    def test_clean_url_produces_few_signals(self):
        from ml.feature_extractor import extract_features
        signals = scanner.top_signals(extract_features("https://www.wikipedia.org/"))
        assert len(signals) <= 2
