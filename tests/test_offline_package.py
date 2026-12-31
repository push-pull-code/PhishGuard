import socket

import pytest

from phishguard_triage import scan_url


def test_scan_returns_local_evidence_without_network_or_url_query(monkeypatch):
    def unexpected_network(*args, **kwargs):
        pytest.fail("Offline analysis attempted a network lookup")

    monkeypatch.setattr(socket, "getaddrinfo", unexpected_network)
    monkeypatch.setattr(socket.socket, "connect", unexpected_network)
    result = scan_url("https://paypa1.example.test/path?token=fixture-secret")

    assert result["schema_version"] == 1
    assert result["model_available"] is False
    assert "fixture-secret" not in str(result)
    assert scan_url("https://paypa1.com/")["verdict"] == "suspicious"
    assert scan_url("https://example.org/")["verdict"] == "indeterminate"
    with pytest.raises(ValueError):
        scan_url("file:///example")
