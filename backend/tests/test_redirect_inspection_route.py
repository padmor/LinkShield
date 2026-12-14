"""Tests for the public redirect-inspection API route.

The redirect service is mocked so route tests never perform real DNS or HTTP work.
"""

from fastapi.testclient import TestClient

from app.main import app
from app.routers import redirect_inspection as redirect_router

client = TestClient(app)


def test_redirect_endpoint_returns_inspection_result(monkeypatch) -> None:
    """Normalize the submitted URL and return the service's redirect findings."""
    captured: list[str] = []

    def fake_inspect_redirects(url: str) -> dict[str, object]:
        captured.append(url)
        return {
            "original_url": url,
            "final_url": "https://example.com/home",
            "redirects": [
                {
                    "source_url": url,
                    "destination_url": "https://example.com/home",
                    "status_code": 302,
                    "destination_validation": "accepted",
                    "validation_reason": None,
                }
            ],
            "redirect_count": 1,
            "status": "completed",
            "message": (
                "Redirect inspection reports observed navigation only. "
                "A completed chain does not guarantee that its destination is safe."
            ),
        }

    monkeypatch.setattr(redirect_router, "inspect_redirects", fake_inspect_redirects)

    response = client.post(
        "/api/v1/scan/redirects",
        json={"url": "HTTP://Example.COM:80/start"},
    )

    assert response.status_code == 200
    assert captured == ["http://example.com/start"]
    result = response.json()
    assert result["original_url"] == "http://example.com/start"
    assert result["final_url"] == "https://example.com/home"
    assert result["redirect_count"] == 1
    assert result["status"] == "completed"
    assert result["redirects"][0]["destination_validation"] == "accepted"


def test_redirect_endpoint_returns_blocked_destination_result(monkeypatch) -> None:
    """Preserve a blocked destination outcome from the redirect service."""
    def fake_inspect_redirects(url: str) -> dict[str, object]:
        return {
            "original_url": url,
            "redirects": [
                {
                    "source_url": url,
                    "destination_url": "http://127.0.0.1/admin",
                    "status_code": 302,
                    "destination_validation": "blocked",
                    "validation_reason": "Private or non-public IP addresses are not allowed.",
                }
            ],
            "redirect_count": 1,
            "status": "blocked",
            "message": "A redirect destination was blocked by URL security validation.",
        }

    monkeypatch.setattr(redirect_router, "inspect_redirects", fake_inspect_redirects)

    response = client.post(
        "/api/v1/scan/redirects",
        json={"url": "https://example.com/start"},
    )

    assert response.status_code == 200
    assert response.json()["status"] == "blocked"
    assert response.json()["redirects"][0]["destination_validation"] == "blocked"


def test_redirect_endpoint_rejects_private_ip_before_inspection(monkeypatch) -> None:
    """Reject private literal IP targets before calling the redirect service."""
    def unexpected_inspection(*args, **kwargs):
        raise AssertionError("Redirect inspection must not run for a private IP target.")

    monkeypatch.setattr(redirect_router, "inspect_redirects", unexpected_inspection)

    response = client.post(
        "/api/v1/scan/redirects",
        json={"url": "https://192.168.1.10" },
    )

    assert response.status_code == 422


def test_redirect_endpoint_rejects_missing_url() -> None:
    """Require the URL field in the public request body."""
    response = client.post("/api/v1/scan/redirects", json={})

    assert response.status_code == 422
