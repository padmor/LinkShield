"""Tests for the public security reporting API route.

The phishing inspection service is mocked so route tests never access networks.
"""

from fastapi.testclient import TestClient

from app.main import app
from app.routers import security_reporting as reporting_router

client = TestClient(app)


def test_report_endpoint_returns_combined_security_report(monkeypatch) -> None:
    """Return score, findings, and severity totals from one inspection."""
    captured: list[str] = []

    def fake_detect_phishing(url: str) -> dict[str, object]:
        captured.append(url)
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

    monkeypatch.setattr(reporting_router, "detect_phishing", fake_detect_phishing)

    response = client.post(
        "/api/v1/scan/report",
        json={"url": "HTTP://Example.COM:80/login"},
    )

    assert response.status_code == 200
    assert captured == ["http://example.com/login"]
    report = response.json()
    assert report["url"] == "http://example.com/login"
    assert report["status"] == "suspicious"
    assert report["score"] == 85
    assert report["assessment"] == "few_or_no_indicators"
    assert report["deducted_points"] == 15
    assert report["severity_counts"] == {"low": 0, "medium": 1, "high": 0}
    assert len(report["findings"]) == 1


def test_report_endpoint_rejects_private_ip_before_inspection(monkeypatch) -> None:
    """Reject private literal IP targets without running the inspection."""
    def unexpected_detection(*args, **kwargs):
        raise AssertionError("Inspection must not run for a private IP target.")

    monkeypatch.setattr(reporting_router, "detect_phishing", unexpected_detection)

    response = client.post(
        "/api/v1/scan/report",
        json={"url": "https://192.168.1.10"},
    )

    assert response.status_code == 422


def test_report_endpoint_runs_phishing_inspection_only_once(monkeypatch) -> None:
    """Do not repeat the underlying inspection while building the report."""
    calls = 0

    def fake_detect_phishing(url: str) -> dict[str, object]:
        nonlocal calls
        calls += 1
        return {
            "status": "inconclusive",
            "risk_level": "unknown",
            "url": url,
            "findings": [],
            "message": "Inspection evidence was unavailable.",
        }

    monkeypatch.setattr(reporting_router, "detect_phishing", fake_detect_phishing)

    response = client.post(
        "/api/v1/scan/report",
        json={"url": "https://example.com"},
    )

    assert response.status_code == 200
    assert calls == 1
    assert response.json()["score"] is None
    assert response.json()["assessment"] == "inconclusive"
