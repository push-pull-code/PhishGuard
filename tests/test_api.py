"""API-level tests against the real FastAPI app.

Network-bound services are stubbed so the HTTP, caching and privacy tests run offline.
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient


@pytest.fixture(scope="module")
def client():
    """App instance with all outbound network calls stubbed."""
    import services.scanner as scanner

    async def fake_threat_intel(url: str, sources: frozenset[str]) -> dict:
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

    from main import app
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("ENABLED_ENRICHMENT", "dns,virustotal")
        patch.delenv("PHISHGUARD_API_TOKEN", raising=False)
        patch.setattr(scanner, "run_threat_intel", fake_threat_intel)
        patch.setattr(scanner, "get_dns_records", fake_dns)
        patch.setattr(scanner, "get_whois_info", fake_whois)
        with TestClient(app, base_url="http://localhost", client=("127.0.0.1", 52000)) as test_client:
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
        assert body["final"]["threat_level"] in ("safe", "suspicious", "malicious", "indeterminate")
        assert isinstance(body["final"]["score"], int)
        assert body["ml"]["available"] == isinstance(body["ml"]["confidence"], float)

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

    @pytest.mark.parametrize("url", [
        "ftp://example.com/path", "https://", "https://example.com:65536/",
        "https://example.com:0/", "https://example.com:/",
        "https://[2001:db8::1]extra/", "https://example.com/a b",
    ])
    def test_invalid_scheme_host_or_port_is_rejected(self, client, url):
        assert client.post("/scan/", json={"url": url}).status_code == 422

    def test_bracketed_ipv6_and_port(self, client):
        response = client.post("/scan/", json={"url": "http://[2001:db8::1]:8080/path"})
        assert response.status_code == 200
        assert response.json()["domain"] == "2001:db8::1"

    def test_response_time_header(self, client):
        response = client.post("/scan/", json={"url": "https://example.com/"})
        assert "X-Response-Time-Ms" in response.headers
        assert response.headers["Cache-Control"] == "no-store"


class TestCaching:
    def test_only_the_same_url_is_served_from_cache(self, client):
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
        cold = client.post("/scan/", json={"url": "https://speed-test.com/"}).json()
        warm = client.post("/scan/", json={"url": "https://speed-test.com/"}).json()
        assert warm["response_time_ms"] <= cold["response_time_ms"]

    def test_refresh_bypasses_the_cache(self, client):
        client.post("/scan/", json={"url": "https://refresh-test.com/"})
        forced = client.post("/scan/", json={"url": "https://refresh-test.com/"},
                             params={"refresh": "true"}).json()
        assert forced["cached"] is False

    def test_clear_requires_token_and_empties_the_cache(self, client):
        client.post("/scan/", json={"url": "https://clear-test.com/"})
        assert client.post("/scan/cache/clear").status_code == 403

        original_token = client.app.state.api_token
        client.app.state.api_token = "test-token"
        try:
            assert client.post("/scan/cache/clear").status_code == 401
            response = client.post("/scan/cache/clear",
                                   headers={"Authorization": "Bearer test-token"})
            assert response.status_code == 200
            assert response.json()["cache"]["size"] == 0
        finally:
            client.app.state.api_token = original_token

    def test_cache_keeps_offline_and_enriched_verdicts_separate(self, client):
        url = "https://example.com/mode-test"
        default = client.post("/scan/", json={"url": url}).json()
        enriched = client.post("/scan/", json={"url": url, "enrichment": ["dns"]}).json()
        assert default["forensics"]["dns"]["available"] is False
        assert default["threat_intel"] == {}
        assert enriched["cached"] is False
        assert enriched["forensics"]["dns"]["available"] is True
        assert client.post("/scan/", json={"url": url}).json()["cached"] is True

    def test_disabled_enrichment_is_rejected(self, client):
        payload = {"url": "https://example.com/", "enrichment": ["whois"]}
        assert client.post("/scan/", json=payload).status_code == 422
        payload["urls"] = [payload.pop("url")]
        assert client.post("/scan/batch", json=payload).status_code == 422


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

    def test_submitted_urls_are_absent_from_history_and_metrics(self, client):
        client.post("/scan/", json={"url": "https://history-test.com/"})
        assert client.get("/scan/history").status_code == 404
        assert "history-test.com" not in client.get("/metrics").text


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

    def test_invalid_batch_item_is_a_validation_error(self, client):
        response = client.post("/scan/batch", json={"urls": ["https://example.com/", ""]})
        assert response.status_code == 422


def test_default_cors_does_not_allow_an_arbitrary_origin(client):
    response = client.get("/health/", headers={"Origin": "https://example.test"})
    assert "access-control-allow-origin" not in response.headers
