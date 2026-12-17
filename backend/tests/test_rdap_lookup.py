"""Tests for bounded RDAP registration-age lookup."""
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from app.services import rdap_lookup


def _bootstrap():
    return {"services": [[["com", "net"], ["https://rdap.example.test/"]]]}


def _registration(days_old):
    created = datetime.now(timezone.utc) - timedelta(days=days_old)
    return {"events": [{"eventAction": "registration", "eventDate": created.isoformat()}]}


def _mock_server(monkeypatch, days_old):
    monkeypatch.setattr(rdap_lookup, "_load_bootstrap_cached", lambda key=0: _bootstrap())
    monkeypatch.setattr(rdap_lookup, "_safe_https_url", lambda url: url)
    @contextmanager
    def fake_stream(method, url, **kwargs):
        assert method == "GET"
        assert kwargs["follow_redirects"] is False
        assert kwargs["timeout"] == 3.0
        yield httpx.Response(
            200, json=_registration(days_old), request=httpx.Request("GET", url)
        )
    monkeypatch.setattr(rdap_lookup.httpx, "stream", fake_stream)


def test_recent_registration_is_high_risk_signal(monkeypatch):
    _mock_server(monkeypatch, 5)
    result = rdap_lookup.lookup_domain_age("example.com")
    assert result["status"] == "available"
    assert result["age_days"] == 5
    assert result["severity"] == "high"


def test_registration_from_fourteen_to_thirty_days_is_medium(monkeypatch):
    _mock_server(monkeypatch, 20)
    result = rdap_lookup.lookup_domain_age("example.com")
    assert result["severity"] == "medium"
    assert result["age_days"] == 20


def test_old_registration_has_no_age_warning(monkeypatch):
    _mock_server(monkeypatch, 90)
    result = rdap_lookup.lookup_domain_age("example.com")
    assert result["status"] == "available"
    assert result["severity"] is None


def test_unsupported_gh_tld_is_unavailable(monkeypatch):
    monkeypatch.setattr(rdap_lookup, "_load_bootstrap_cached", lambda key=0: _bootstrap())
    result = rdap_lookup.lookup_domain_age("ucc.edu.gh")
    assert result == {"status": "unavailable", "age_days": None, "severity": None}


def test_provider_failure_is_graceful(monkeypatch):
    def fail(key=0):
        raise rdap_lookup.RDAPLookupError("offline")
    monkeypatch.setattr(rdap_lookup, "_load_bootstrap_cached", fail)
    assert rdap_lookup.lookup_domain_age("example.com")["status"] == "unavailable"


def test_non_https_endpoint_is_rejected():
    with pytest.raises(rdap_lookup.RDAPLookupError):
        rdap_lookup._safe_https_url("http://rdap.example.test/")
