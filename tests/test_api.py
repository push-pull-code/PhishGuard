"""API-level tests against the real FastAPI app.

Network-bound services are stubbed so the suite is deterministic and runs
offline: what is under test here is the HTTP contract, the cache, coalescing
and the history buffer -- not whether VirusTotal is up.
"""

from __future__ import annotations

import asyncio

import pytest
from fastapi.testclient import TestClient


@pytest.fixture(scope="module")
def client(monkeypatch_module=None):
    """App instance with all outbound network calls stubbed."""
    import services.scanner as scanner
    import services.threat_intel as threat_intel
    import services.domain_intel as domain_intel

    async def fake_threat_intel(url: str) -> dict:
        return {
            "virustotal": {"source": "virustotal", "available": False,
                           "verdict": "unavailable", "error": "stubbed"},
            "urlhaus": {"source": "urlhaus", "available": True, "verdict": "clean",
                        "is_known_malicious": False, "tags": []},
            "phishtank": {"source": "phishtank", "available": False,
                          "verdict": "unavailable", "error": "stubbed"},
        }

    async def fake_dns(domain: str) -> dict:
        return {"available": True, "has_a_record": True, "has_mx_record": True,
                "ip_addresses": ["93.184.216.34"], "nameservers": [], "resolves": True}

    def fake_whois(domain: str) -> dict:
        return {"available": True, "registrar": "Test Registrar",
                "creation_date": "2005-01-01T00:00:00+00:00",
                "domain_age_days": 7000, "is_newly_registered": False}

    scanner.run_threat_intel = fake_threat_intel
    scanner.get_dns_records = fake_dns
    scanner.get_whois_info = fake_whois

    from main import app
    with TestClient(app) as test_client:
        yield test_client


class TestHealth:
    def test_health_reports_readiness(self, client):
        response = client.get("/health/")
        assert response.status_code == 200
        body = response.json()
        assert body["status"] in ("healthy", "degraded")
        assert "model_loaded" in body
        # Readiness, not just liveness: a container that started without
        # model.pkl must be visibly degraded, not silently scoring 0.0.
        assert body["status"] == ("healthy" if body["model_loaded"] else "degraded")


class TestScan:
    def test_scan_returns_the_documented_shape(self, client):
        response = client.post("/scan/", json={"url": "https://example.com/"})
        assert response.status_code == 200
        body = response.json()
        for key in ("url", "cleaned_url", "domain", "ml", "threat_intel",
                    "forensics", "final", "response_time_ms"):
            assert key in body, f"missing {key}"

    def test_final_is_the_verdict_key(self, client):
        """Regression: the extension read `threat_score` and `confidence`,
        which never existed, so every site rendered as SAFE 0/100."""
        body = client.post("/scan/", json={"url": "https://example.com/"}).json()
        assert "threat_score" not in body
        assert body["final"]["threat_level"] in ("safe", "suspicious", "malicious")
        assert isinstance(body["final"]["score"], int)
        assert isinstance(body["ml"]["confidence"], float)

    def test_bare_url_is_canonicalised(self, client):
        body = client.post("/scan/", json={"url": "example.com"}).json()
        assert body["cleaned_url"].startswith("http")
        assert body["domain"] == "example.com"

    def test_obfuscated_host_is_decoded(self, client):
        body = client.post("/scan/", json={"url": "http://0xc0a80101/login"}).json()
        assert any("hex_encoded_ip" in t for t in body["obfuscation_found"])

    def test_empty_url_is_rejected(self, client):
        assert client.post("/scan/", json={"url": ""}).status_code == 422

    def test_missing_url_is_rejected(self, client):
        assert client.post("/scan/", json={}).status_code == 422

    def test_absurdly_long_url_is_rejected(self, client):
        response = client.post("/scan/", json={"url": "http://a.com/" + "x" * 5000})
        assert response.status_code == 422

    def test_response_time_header(self, client):
        response = client.post("/scan/", json={"url": "https://example.com/"})
        assert "X-Response-Time-Ms" in response.headers


class TestCaching:
    def test_only_the_same_url_is_served_from_cache(self, client):
        client.post("/scan/cache/clear")
        urls = ["https://cache-test.example/a", "https://cache-test.example/b",
                "https://cache-test.example/b?view=other"]
        for url in urls:
            result = client.post("/scan/", json={"url": url}).json()
            assert result["cached"] is False
            assert result["url"] == url
        repeat = client.post("/scan/", json={"url": urls[0]}).json()
        assert repeat["cached"] is True
        assert repeat["url"] == urls[0]

    def test_cache_hit_is_faster(self, client):
        client.post("/scan/cache/clear")
        cold = client.post("/scan/", json={"url": "https://speed-test.com/"}).json()
        warm = client.post("/scan/", json={"url": "https://speed-test.com/"}).json()
        assert warm["response_time_ms"] <= cold["response_time_ms"]

    def test_refresh_bypasses_the_cache(self, client):
        client.post("/scan/cache/clear")
        client.post("/scan/", json={"url": "https://refresh-test.com/"})
        forced = client.post("/scan/", json={"url": "https://refresh-test.com/"},
                             params={"refresh": "true"}).json()
        assert forced["cached"] is False

    def test_clear_empties_the_cache(self, client):
        client.post("/scan/", json={"url": "https://clear-test.com/"})
        response = client.post("/scan/cache/clear")
        assert response.status_code == 200
        assert response.json()["cache"]["size"] == 0


class TestObservability:
    def test_metrics_exposes_cache_and_latency(self, client):
        client.post("/scan/", json={"url": "https://metrics-test.com/"})
        body = client.get("/metrics").json()
        for key in ("cache", "in_flight", "latency", "model_loaded", "uptime_seconds"):
            assert key in body
        assert "hit_rate" in body["cache"]
        assert "coalesce_rate" in body["in_flight"]

    def test_model_info_reports_evaluation_results(self, client):
        body = client.get("/model-info").json()
        assert "available" in body
        if body["available"]:
            assert body["ensemble"]["precision"] > 0
            assert body["feature_count"] == 135

    def test_history_records_scans(self, client):
        client.post("/scan/", json={"url": "https://history-test.com/"})
        body = client.get("/scan/history", params={"limit": 5}).json()
        assert body["count"] >= 1
        assert "domain" in body["scans"][0]

    def test_history_limit_is_validated(self, client):
        assert client.get("/scan/history", params={"limit": 0}).status_code == 422
        assert client.get("/scan/history", params={"limit": 9999}).status_code == 422


class TestBatch:
    def test_parallel_urls_coalesce_only_for_identical_inputs(self, client):
        first = "https://parallel.example/a"
        second = "https://parallel.example/b"
        response = client.post("/scan/batch", json={"urls": [first, second, first]})
        assert response.status_code == 200
        results = response.json()["results"]
        assert [result["url"] for result in results] == [first, second, first]
        assert [result["coalesced"] for result in results] == [False, False, True]

    def test_batch_scans_several_urls(self, client):
        response = client.post("/scan/batch", json={
            "urls": ["https://a-batch.com/", "https://b-batch.com/"]})
        assert response.status_code == 200
        body = response.json()
        assert body["count"] == 2
        assert all("final" in r for r in body["results"])

    def test_batch_is_capped(self, client):
        response = client.post("/scan/batch", json={
            "urls": [f"https://cap{i}.com/" for i in range(40)]})
        assert response.status_code == 422


class TestCORS:
    def test_credentials_are_not_combined_with_wildcard_origin(self, client):
        """Browsers reject `Access-Control-Allow-Origin: *` together with
        `Allow-Credentials: true`, so the old config was both permissive and
        non-functional."""
        response = client.get("/health/", headers={"Origin": "http://localhost:3000"})
        assert response.headers.get("access-control-allow-credentials") != "true"
