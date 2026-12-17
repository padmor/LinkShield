"""Tests for the persisted security-report API endpoint."""

from uuid import UUID

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.exc import SQLAlchemyError

from app.database import get_db
from app.main import app
from app.routers import security_reporting as reporting_router

client = TestClient(app)


class FakeSession:
    """Minimal session double that captures the report record."""

    def __init__(self, *, fail_commit: bool = False):
        self.record = None
        self.committed = False
        self.rolled_back = False
        self.fail_commit = fail_commit

    def add(self, record):
        self.record = record

    def commit(self):
        if self.fail_commit:
            raise SQLAlchemyError("simulated database failure")
        self.committed = True

    def rollback(self):
        self.rolled_back = True


@pytest.fixture
def fake_session():
    session = FakeSession()
    app.dependency_overrides[get_db] = lambda: session
    yield session
    app.dependency_overrides.pop(get_db, None)


def test_report_endpoint_persists_the_same_risk_report(fake_session, monkeypatch) -> None:
    captured: list[str] = []

    def fake_detect_phishing(url: str) -> dict[str, object]:
        captured.append(url)
        return {
            "status": "suspicious",
            "risk_level": "high",
            "url": url,
            "findings": [{
                "category": "https",
                "severity": "high",
                "description": "Certificate verification failed.",
                "evidence": "untrusted",
            }],
            "message": "Phishing indicator inspection completed.",
        }

    monkeypatch.setattr(reporting_router, "detect_phishing", fake_detect_phishing)
    response = client.post(
        "/api/v1/scan/report",
        json={"url": "https://Example.COM/private-reset-token?key=secret"},
    )

    assert response.status_code == 200
    assert captured == ["https://example.com/private-reset-token?key=secret"]
    report = response.json()
    assert report["risk_score"] == fake_session.record.risk_score
    assert report["risk_level"] == "moderate"
    assert report["scan_id"] == str(fake_session.record.id)
    assert isinstance(UUID(report["scan_id"]), UUID)
    assert fake_session.record.target == "https://example.com"
    assert fake_session.record.findings["risk_score"] == report["risk_score"]
    assert fake_session.record.findings["risk_level"] == report["risk_level"]
    assert fake_session.committed is True


def test_report_endpoint_rejects_private_ip_before_inspection(fake_session, monkeypatch) -> None:
    def unexpected_detection(*args, **kwargs):
        raise AssertionError("Inspection must not run for a private IP target.")

    monkeypatch.setattr(reporting_router, "detect_phishing", unexpected_detection)
    response = client.post("/api/v1/scan/report", json={"url": "https://192.168.1.10"})
    assert response.status_code == 422
    assert fake_session.record is None


def test_report_endpoint_does_not_return_an_unsaved_score(monkeypatch) -> None:
    session = FakeSession(fail_commit=True)
    app.dependency_overrides[get_db] = lambda: session
    monkeypatch.setattr(
        reporting_router,
        "detect_phishing",
        lambda url: {"status": "no_obvious_threat", "url": url, "findings": []},
    )
    try:
        response = client.post("/api/v1/scan/report", json={"url": "https://example.com"})
    finally:
        app.dependency_overrides.pop(get_db, None)

    assert response.status_code == 503
    assert session.rolled_back is True


def test_report_endpoint_runs_phishing_inspection_only_once(fake_session, monkeypatch) -> None:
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
    response = client.post("/api/v1/scan/report", json={"url": "https://example.com"})
    assert response.status_code == 200
    assert calls == 1
    assert response.json()["risk_score"] is None
