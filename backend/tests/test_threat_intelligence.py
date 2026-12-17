"""Tests for the PhishTank threat-intelligence adapter.

All provider HTTP requests are mocked; tests never contact external services.
"""

import httpx

from app.services.threat_intelligence import phishtank


def _response(payload: dict) -> httpx.Response:
    """Build a successful HTTP response with a predictable JSON body."""
    return httpx.Response(200, json=payload, request=httpx.Request("POST", "https://example.test"))


def test_phishtank_returns_confirmed_match(monkeypatch):
    """Only a verified and currently valid report is a positive match."""
    monkeypatch.setattr(
        phishtank,
        "get_settings",
        lambda: type("Settings", (), {"phishtank_app_key": None})(),
    )
    monkeypatch.setattr(
        phishtank.httpx,
        "post",
        lambda *args, **kwargs: _response(
            {
                "results": {
                    "in_database": True,
                    "verified": "yes",
                    "valid": "yes",
                    "phish_detail_url": "https://www.phishtank.com/phish_detail.php?phish_id=123",
                }
            }
        ),
    )

    result = phishtank.check_url("https://fake-example.test/login")

    assert result["status"] == "match"
    assert result["source"] == "PhishTank"
    assert result["verified"] is True


def test_phishtank_returns_no_match_for_unverified_report(monkeypatch):
    """Unverified database entries are not promoted to confirmed phishing."""
    monkeypatch.setattr(
        phishtank,
        "get_settings",
        lambda: type("Settings", (), {"phishtank_app_key": None})(),
    )
    monkeypatch.setattr(
        phishtank.httpx,
        "post",
        lambda *args, **kwargs: _response(
            {"results": {"in_database": True, "verified": "no", "valid": "yes"}}
        ),
    )

    assert phishtank.check_url("https://example.test/")["status"] == "no_match"


def test_phishtank_provider_failure_is_unavailable(monkeypatch):
    """Timeouts and provider errors are not treated as safe results."""
    monkeypatch.setattr(
        phishtank,
        "get_settings",
        lambda: type("Settings", (), {"phishtank_app_key": None})(),
    )

    def fail_request(*args, **kwargs):
        raise httpx.TimeoutException("provider timed out")

    monkeypatch.setattr(phishtank.httpx, "post", fail_request)

    assert phishtank.check_url("https://example.test/")["status"] == "unavailable"
