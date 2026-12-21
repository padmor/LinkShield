"""Tests for the PhishTank threat-intelligence adapter.

All provider HTTP requests are mocked; tests never contact external services.
"""

import httpx

from app.services.threat_intelligence import phishtank


def _response(payload: dict) -> httpx.Response:
    """Build a successful HTTP response with a predictable JSON body."""
    return httpx.Response(
        200,
        json=payload,
        request=httpx.Request("POST", "https://example.test"),
    )


def _mock_settings(monkeypatch):
    """Provide settings without requiring a local .env file."""
    monkeypatch.setattr(
        phishtank,
        "get_settings",
        lambda: type("Settings", (), {"phishtank_app_key": None})(),
    )


def test_phishtank_returns_confirmed_match(monkeypatch):
    """Parse the documented PhishTank JSON fields and affirmative values."""
    _mock_settings(monkeypatch)
    monkeypatch.setattr(
        phishtank.httpx,
        "post",
        lambda *args, **kwargs: _response(
            {
                "results": {
                    "in_database": True,
                    "verified": "y",
                    "valid": "y",
                    "phish_detail_page": (
                        "http://www.phishtank.com/phish_detail.php?phish_id=123"
                    ),
                }
            }
        ),
    )

    result = phishtank.check_url("https://fake-example.test/login")

    assert result["status"] == "match"
    assert result["source"] == "PhishTank"
    assert result["verified"] is True
    assert result["detail_url"].startswith("http://www.phishtank.com/")


def test_phishtank_returns_no_match_for_unverified_report(monkeypatch):
    """Unverified database entries are not promoted to confirmed phishing."""
    _mock_settings(monkeypatch)
    monkeypatch.setattr(
        phishtank.httpx,
        "post",
        lambda *args, **kwargs: _response(
            {"results": {"in_database": True, "verified": "n", "valid": "y"}}
        ),
    )

    assert phishtank.check_url("https://example.test/")["status"] == "no_match"


def test_phishtank_rejects_untrusted_report_detail_link(monkeypatch):
    """Do not expose a provider-supplied evidence URL on an unrelated host."""
    _mock_settings(monkeypatch)
    monkeypatch.setattr(
        phishtank.httpx,
        "post",
        lambda *args, **kwargs: _response(
            {
                "results": {
                    "in_database": True,
                    "verified": "true",
                    "valid": "true",
                    "phish_detail_page": "https://attacker.example/fake",
                }
            }
        ),
    )

    result = phishtank.check_url("https://example.test/")

    assert result["status"] == "match"
    assert result["detail_url"] is None


def test_phishtank_provider_failure_is_unavailable(monkeypatch):
    """Timeouts and provider errors are not treated as safe results."""
    _mock_settings(monkeypatch)

    def fail_request(*args, **kwargs):
        raise httpx.TimeoutException("provider timed out")

    monkeypatch.setattr(phishtank.httpx, "post", fail_request)

    assert phishtank.check_url("https://example.test/")["status"] == "unavailable"


def test_phishtank_records_exact_url_scope_and_check_time(monkeypatch):
    """A confirmed response records its match scope and UTC retrieval time."""
    _mock_settings(monkeypatch)
    monkeypatch.setattr(
        phishtank.httpx,
        "post",
        lambda *args, **kwargs: _response({
            "results": {
                "in_database": True,
                "verified": True,
                "valid": True,
                "phish_detail_page": "https://www.phishtank.com/phish_detail.php?id=1",
            }
        }),
    )

    result = phishtank.check_url("https://fake-example.test/login")

    assert result["match_scope"] == "exact_url"
    assert result["confidence"] == "high"
    assert result["checked_at"].endswith("+00:00")


def test_phishtank_distinguishes_rate_limit_from_provider_failure(monkeypatch):
    """HTTP 429 remains unavailable but carries a clear diagnostic reason."""
    _mock_settings(monkeypatch)

    def rate_limited(*args, **kwargs):
        request = httpx.Request("POST", "https://checkurl.phishtank.com/checkurl/")
        response = httpx.Response(429, request=request)
        raise httpx.HTTPStatusError("rate limited", request=request, response=response)

    monkeypatch.setattr(phishtank.httpx, "post", rate_limited)

    result = phishtank.check_url("https://example.test/")

    assert result["status"] == "unavailable"
    assert result["reason"] == "rate_limited"
    assert result["checked_at"].endswith("+00:00")
