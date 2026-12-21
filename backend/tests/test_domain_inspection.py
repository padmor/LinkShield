"""Tests for DNS-based domain inspection."""

from fastapi.testclient import TestClient

from app.main import app
from app.routers import domain_inspection as domain_router
from app.services import domain_inspection as domain_service

client = TestClient(app)


def test_inspection_returns_all_expected_record_types(monkeypatch) -> None:
    """Return stable DNS sections even when some record types have no answers."""
    def fake_lookup(domain: str, record_type: str) -> dict[str, object]:
        if record_type == "A":
            return {
                "status": "found",
                "values": ["93.184.216.34", "10.0.0.4"],
                "ttl_seconds": 300,
            }
        return {"status": "no_records", "values": [], "ttl_seconds": None}

    monkeypatch.setattr(domain_service, "_lookup_record", fake_lookup)

    result = domain_service.inspect_domain("example.com")

    assert result["domain"] == "example.com"
    assert list(result["records"]) == ["A", "AAAA", "MX", "NS", "TXT", "CAA", "SOA"]
    assert result["records"]["A"]["status"] == "found"
    assert [item["classification"] for item in result["ip_assessment"]] == [
        "globally_routable",
        "non_public",
    ]


def test_inspection_endpoint_uses_validated_hostname(monkeypatch) -> None:
    """Normalize the submitted URL before passing its hostname to DNS inspection."""
    captured: dict[str, str] = {}

    def fake_inspect(domain: str) -> dict[str, object]:
        captured["domain"] = domain
        return {
            "domain": domain,
            "records": {
                record_type: {
                    "status": "no_records",
                    "values": [],
                    "ttl_seconds": None,
                }
                for record_type in ("A", "AAAA", "MX", "NS", "TXT", "CAA", "SOA")
            },
            "ip_assessment": [],
        }

    monkeypatch.setattr(domain_router, "inspect_domain", fake_inspect)

    response = client.post(
        "/api/v1/scan/domain",
        json={"url": "HTTPS://Example.COM:443/path"},
    )

    assert response.status_code == 200
    assert captured["domain"] == "example.com"
    assert response.json()["domain"] == "example.com"


def test_inspection_endpoint_rejects_private_ip_before_dns() -> None:
    """Reject private literal IP targets before any DNS inspection is attempted."""
    response = client.post(
        "/api/v1/scan/domain",
        json={"url": "http://192.168.1.10"},
    )

    assert response.status_code == 422
