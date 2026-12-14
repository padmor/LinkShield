"""Tests for the public phishing detection API route.

The detection service is mocked so these tests do not perform network access.
"""

from fastapi.testclient import TestClient

from app.main import app
from app.routers import phishing_detection as phishing_router

client = TestClient(app)


def test_phishing_endpoint_returns_detection_response(monkeypatch) -> None:
    """Return the typed phishing assessment for a normalized URL."""
    captured: dict[str, str] = {}

    def fake_detect_phishing(url: str) -> dict[str, object]:
        captured["url"] = url
        return {
            "status": "suspicious",
            "risk_level": "medium",
            "url": url,
            "findings": [
                {
                    "category": "url_pattern",
                    "severity": "medium",
                    "description": "The URL contains an encoded control character.",
                    "evidence": "Encoded control-character sequence detected.",
                }
            ],
            "message": "Phishing indicator inspection completed.",
        }

    monkeypatch.setattr(phishing_router, "detect_phishing", fake_detect_phishing)

    response = client.post(
        "/api/v1/scan/phishing",
        json={"url": "HTTP://Example.COM:80/login"},
    )

    assert response.status_code == 200
    assert captured["url"] == "http://example.com/login"
    assert response.json()["status"] == "suspicious"
    assert response.json()["findings"][0]["category"] == "url_pattern"


def test_phishing_endpoint_rejects_private_ip_before_detection(monkeypatch) -> None:
    """Reject private literal IP targets without calling the detection service."""
    def unexpected_detection(*args, **kwargs):
        raise AssertionError("Detection must not run for a private IP target.")

    monkeypatch.setattr(phishing_router, "detect_phishing", unexpected_detection)

    response = client.post(
        "/api/v1/scan/phishing",
        json={"url": "https://192.168.1.10"},
    )

    assert response.status_code == 422
