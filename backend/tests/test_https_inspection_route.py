"""Tests for the public HTTPS inspection API route.

The service is mocked so route tests never perform real DNS or TLS connections.
"""

from fastapi.testclient import TestClient

from app.main import app
from app.routers import https_inspection as https_router

client = TestClient(app)


def test_https_endpoint_inspects_normalized_hostname_on_port_443(monkeypatch) -> None:
    """Normalize the submitted URL and keep the public endpoint on port 443."""
    captured: dict[str, object] = {}

    def fake_inspect(domain: str, port: int = 443) -> dict[str, object]:
        captured["domain"] = domain
        captured["port"] = port
        return {
            "domain": domain,
            "port": port,
            "https_available": True,
            "connection": {
                "status": "connected",
                "protocol_version": "TLSv1.3",
                "cipher_suite": "TLS_AES_256_GCM_SHA384",
            },
            "certificate": {
                "present": True,
                "trusted": True,
                "hostname_matches": True,
                "status": "valid",
            },
        }

    monkeypatch.setattr(https_router, "inspect_https", fake_inspect)

    response = client.post(
        "/api/v1/scan/https",
        json={"url": "HTTP://Example.COM:80/path"},
    )

    assert response.status_code == 200
    assert captured == {"domain": "example.com", "port": 443}
    assert response.json()["domain"] == "example.com"
    assert response.json()["certificate"]["status"] == "valid"


def test_https_endpoint_rejects_private_ip_before_inspection(monkeypatch) -> None:
    """Reject private literal IP targets before calling the TLS service."""
    def unexpected_inspection(*args, **kwargs):
        raise AssertionError("TLS inspection must not run for a private IP target.")

    monkeypatch.setattr(https_router, "inspect_https", unexpected_inspection)

    response = client.post(
        "/api/v1/scan/https",
        json={"url": "https://192.168.1.10"},
    )

    assert response.status_code == 422
