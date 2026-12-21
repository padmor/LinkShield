"""Focused tests for explainable phishing-indicator detection.

All DNS, TLS, and threat-intelligence operations are mocked so tests never
make outbound requests.
"""

import pytest
from fastapi import HTTPException

from app.services import phishing_detection as service


@pytest.fixture(autouse=True)
def mock_rdap_lookup(monkeypatch):
    """Keep RDAP lookups offline and deterministic in phishing tests."""
    monkeypatch.setattr(
        service,
        "lookup_domain_age",
        lambda domain: {"status": "unavailable", "age_days": None, "severity": None},
    )


@pytest.fixture(autouse=True)
def mock_static_page_inspection(monkeypatch):
    """Keep page fetching offline in the existing unit-test suite."""
    from types import SimpleNamespace

    monkeypatch.setattr(
        service,
        "inspect_public_page",
        lambda *args, **kwargs: SimpleNamespace(status="unavailable", findings=()),
    )


@pytest.fixture(autouse=True)
def mock_threat_intelligence(monkeypatch):
    """Keep existing detector tests deterministic unless a case overrides it."""
    monkeypatch.setattr(
        service,
        "check_threat_intelligence",
        lambda url: {"status": "no_match", "source": "PhishTank"},
    )


def _domain_result(address: str = "93.184.216.34") -> dict[str, object]:
    """Return the minimum successful DNS evidence expected by the service."""
    return {
        "records": {
            "A": {"status": "found", "values": [address], "ttl_seconds": 300},
            "AAAA": {"status": "no_records", "values": [], "ttl_seconds": None},
        },
        "ip_assessment": [
            {
                "address": address,
                "version": 4,
                "is_global": address == "93.184.216.34",
                "classification": (
                    "globally_routable" if address == "93.184.216.34" else "non_public"
                ),
            }
        ],
    }


def _tls_result(
    connection_status: str = "connected",
    certificate_status: str = "valid",
) -> dict[str, object]:
    """Return a predictable TLS inspection result."""
    return {
        "connection": {"status": connection_status},
        "certificate": {"status": certificate_status},
    }


def test_detect_phishing_returns_no_obvious_threat_when_checks_succeed(monkeypatch):
    """A clean heuristic result requires usable DNS, TLS, and provider evidence."""
    monkeypatch.setattr(service, "inspect_domain", lambda domain: _domain_result())
    monkeypatch.setattr(service, "inspect_https", lambda domain: _tls_result())

    result = service.detect_phishing("HTTPS://Example.COM:443/")

    assert result["status"] == "no_obvious_threat"
    assert result["risk_level"] == "low"
    assert result["url"] == "https://example.com/"
    assert result["findings"] == []
    assert result["threat_intelligence_status"] == "no_match"


def test_detect_phishing_flags_ip_hostname_and_sensitive_path(monkeypatch):
    """Explain an IP-literal hostname and credential-related URL path."""
    monkeypatch.setattr(service, "inspect_domain", lambda domain: _domain_result())
    monkeypatch.setattr(service, "inspect_https", lambda domain: _tls_result())

    result = service.detect_phishing("https://93.184.216.34/login")

    assert result["status"] == "suspicious"
    assert result["risk_level"] == "medium"
    assert {item["category"] for item in result["findings"]} >= {
        "hostname",
        "url_pattern",
    }


def test_detect_phishing_flags_punycode_and_deep_hostname(monkeypatch):
    """Report hostname characteristics without calling them definitive proof."""
    monkeypatch.setattr(service, "inspect_domain", lambda domain: _domain_result())
    monkeypatch.setattr(service, "inspect_https", lambda domain: _tls_result())

    result = service.detect_phishing("https://xn--e1afmkfd.a.b.c.example.com/")

    categories = {item["category"] for item in result["findings"]}
    assert result["status"] == "suspicious"
    assert "hostname" in categories
    assert "domain_structure" in categories


def test_non_public_dns_answer_makes_inspection_inconclusive_not_malicious(monkeypatch):
    """Private DNS can be local resolver behaviour, not evidence of a scam."""
    monkeypatch.setattr(
        service,
        "inspect_domain",
        lambda domain: _domain_result("192.168.0.52"),
    )
    monkeypatch.setattr(service, "inspect_https", lambda domain: _tls_result())

    result = service.detect_phishing("https://ucc.edu.gh/")

    assert result["status"] == "inconclusive"
    assert result["risk_level"] == "unknown"
    assert not any(item["category"] == "dns" for item in result["findings"])


def test_mixed_public_and_private_dns_answers_are_not_usable(monkeypatch):
    """A mixed answer set remains blocked and cannot produce a clean verdict."""
    result = _domain_result()
    result["ip_assessment"] = [
        {"address": "93.184.216.34", "version": 4, "is_global": True},
        {"address": "192.168.0.52", "version": 4, "is_global": False},
    ]
    monkeypatch.setattr(service, "inspect_domain", lambda domain: result)
    monkeypatch.setattr(service, "inspect_https", lambda domain: _tls_result())

    assessment = service.detect_phishing("https://example.com/")

    assert assessment["status"] == "inconclusive"
    assert assessment["risk_level"] == "unknown"


def test_detect_phishing_flags_certificate_verification_failure(monkeypatch):
    """An invalid TLS certificate is included as medium-severity evidence."""
    monkeypatch.setattr(service, "inspect_domain", lambda domain: _domain_result())
    monkeypatch.setattr(
        service,
        "inspect_https",
        lambda domain: _tls_result("error", "hostname_mismatch"),
    )

    result = service.detect_phishing("https://example.com/")

    assert result["status"] == "suspicious"
    assert any(
        item["category"] == "https" and item["evidence"] == "hostname_mismatch"
        for item in result["findings"]
    )


def test_detect_phishing_is_inconclusive_when_dns_and_tls_evidence_are_missing(monkeypatch):
    """Unavailable DNS and TLS evidence must not be reported as a clean result."""
    monkeypatch.setattr(
        service,
        "inspect_domain",
        lambda domain: {
            "records": {
                "A": {"status": "no_records", "values": [], "ttl_seconds": None},
                "AAAA": {"status": "no_records", "values": [], "ttl_seconds": None},
            },
            "ip_assessment": [],
        },
    )
    monkeypatch.setattr(
        service,
        "inspect_https",
        lambda domain: {
            "connection": {"status": "unavailable"},
            "certificate": None,
        },
    )

    result = service.detect_phishing("https://example.com/")

    assert result["status"] == "inconclusive"
    assert result["risk_level"] == "unknown"


def test_detect_phishing_is_inconclusive_when_inspectors_raise(monkeypatch):
    """Unexpected inspection failures are handled as missing evidence."""
    def fail_inspection(domain):
        raise RuntimeError("simulated inspection failure")

    monkeypatch.setattr(service, "inspect_domain", fail_inspection)
    monkeypatch.setattr(service, "inspect_https", fail_inspection)

    result = service.detect_phishing("https://example.com/")

    assert result["status"] == "inconclusive"
    assert result["risk_level"] == "unknown"


def test_detect_phishing_rejects_private_literal_ip():
    """Reuse URL validation to block private IP targets before network checks."""
    with pytest.raises(HTTPException) as error:
        service.detect_phishing("http://192.168.1.10/")

    assert error.value.status_code == 422


def test_detect_phishing_marks_verified_threat_intelligence_match_high_risk(monkeypatch):
    """A confirmed provider match overrides otherwise clean technical checks."""
    monkeypatch.setattr(service, "inspect_domain", lambda domain: _domain_result())
    monkeypatch.setattr(service, "inspect_https", lambda domain: _tls_result())
    monkeypatch.setattr(
        service,
        "check_threat_intelligence",
        lambda url: {
            "status": "match",
            "source": "PhishTank",
            "detail_url": "https://www.phishtank.com/phish_detail.php?phish_id=123",
        },
    )

    result = service.detect_phishing("https://example.com/")

    assert result["status"] == "suspicious"
    assert result["risk_level"] == "high"
    assert result["threat_intelligence_status"] == "match"
    assert any(item["category"] == "threat_intelligence" for item in result["findings"])


def test_detect_phishing_remains_assessable_when_threat_provider_is_unavailable(monkeypatch):
    """Optional threat-intelligence outages do not erase successful local checks."""
    monkeypatch.setattr(service, "inspect_domain", lambda domain: _domain_result())
    monkeypatch.setattr(service, "inspect_https", lambda domain: _tls_result())
    monkeypatch.setattr(
        service,
        "check_threat_intelligence",
        lambda url: {"status": "unavailable", "source": "PhishTank"},
    )

    result = service.detect_phishing("https://example.com/")

    assert result["status"] == "no_obvious_threat"
    assert result["risk_level"] == "low"
    assert result["threat_intelligence_status"] == "unavailable"

def test_detect_phishing_includes_offline_brand_impersonation_finding(monkeypatch):
    """A lookalike domain is flagged without relying on network providers."""
    monkeypatch.setattr(service, "inspect_domain", lambda domain: _domain_result())
    monkeypatch.setattr(service, "inspect_https", lambda domain: _tls_result())

    result = service.detect_phishing("https://micros0ft.com/login")

    brand_findings = [
        item for item in result["findings"]
        if item["category"] == "brand_impersonation"
    ]
    assert result["status"] == "suspicious"
    assert brand_findings
    assert brand_findings[0]["severity"] in {"medium", "high"}


def test_detect_phishing_does_not_flag_official_brand_domain(monkeypatch):
    """The trusted brand's own domain is not treated as an impersonator."""
    monkeypatch.setattr(service, "inspect_domain", lambda domain: _domain_result())
    monkeypatch.setattr(service, "inspect_https", lambda domain: _tls_result())

    result = service.detect_phishing("https://www.microsoft.com/")

    assert not any(
        item["category"] == "brand_impersonation"
        for item in result["findings"]
    )

def test_detect_phishing_adds_recent_domain_age_as_supporting_finding(monkeypatch):
    """A recently registered domain contributes a warning, not a verdict alone."""
    monkeypatch.setattr(service, "inspect_domain", lambda domain: _domain_result())
    monkeypatch.setattr(service, "inspect_https", lambda domain: _tls_result())
    monkeypatch.setattr(
        service,
        "lookup_domain_age",
        lambda domain: {
            "status": "available",
            "age_days": 4,
            "severity": "high",
        },
    )

    result = service.detect_phishing("https://example.com/")

    assert result["domain_registration_status"] == "available"
    age_finding = next(item for item in result["findings"] if item["category"] == "domain_age")
    assert age_finding["severity"] == "medium"
    assert result["status"] == "suspicious"


def test_unsupported_domain_age_provider_does_not_make_scan_inconclusive(monkeypatch):
    """RDAP unavailability does not override successful DNS and TLS checks."""
    monkeypatch.setattr(service, "inspect_domain", lambda domain: _domain_result())
    monkeypatch.setattr(service, "inspect_https", lambda domain: _tls_result())

    result = service.detect_phishing("https://ucc.edu.gh/")

    assert result["domain_registration_status"] == "unavailable"
    assert result["status"] == "no_obvious_threat"

def test_registered_domain_uses_public_suffix_boundaries():
    """The bundled public suffix data selects the correct eTLD+1."""
    assert service._registered_domain("login.accounts.example.co.uk") == "example.co.uk"
    assert service._registered_domain("www.example.com") == "example.com"
    assert service._registered_domain("ucc.edu.gh") == "ucc.edu.gh"
    assert service._registered_domain("127.0.0.1") is None

def test_recent_domain_age_is_high_only_with_brand_impersonation(monkeypatch):
    """A young lookalike domain combines two independent warning signals."""
    monkeypatch.setattr(service, "inspect_domain", lambda domain: _domain_result())
    monkeypatch.setattr(service, "inspect_https", lambda domain: _tls_result())
    monkeypatch.setattr(
        service,
        "lookup_domain_age",
        lambda domain: {"status": "available", "age_days": 3, "severity": "high"},
    )

    result = service.detect_phishing("https://micros0ft.com/login")

    age_finding = next(item for item in result["findings"] if item["category"] == "domain_age")
    assert age_finding["severity"] == "high"



def test_detect_phishing_includes_brand_claim_in_url_path(monkeypatch):
    """A protected brand in a URL path is surfaced on an unrelated host."""
    monkeypatch.setattr(service, "inspect_domain", lambda domain: _domain_result())
    monkeypatch.setattr(service, "inspect_https", lambda domain: _tls_result())

    result = service.detect_phishing("https://example.net/login/paypal/verify")

    path_findings = [
        item for item in result["findings"]
        if item["category"] == "brand_impersonation"
        and "URL path" in item["evidence"]
    ]
    assert path_findings
    assert path_findings[0]["severity"] == "low"


def test_detect_phishing_keeps_high_severity_findings_before_report_limit(monkeypatch):
    """A large number of weak findings must not hide a confirmed threat match."""
    monkeypatch.setattr(
        service,
        "_inspect_url_patterns",
        lambda url, parsed: [
            {
                "category": "url_pattern",
                "severity": "low",
                "description": "A low priority indicator.",
                "evidence": f"weak indicator {index}",
            }
            for index in range(25)
        ],
    )
    monkeypatch.setattr(service, "_inspect_hostname", lambda hostname: [])
    monkeypatch.setattr(service, "detect_brand_impersonation", lambda *args: [])
    monkeypatch.setattr(service, "inspect_domain", lambda domain: _domain_result())
    monkeypatch.setattr(service, "inspect_https", lambda domain: _tls_result())
    monkeypatch.setattr(
        service,
        "check_threat_intelligence",
        lambda url: {"status": "match", "source": "PhishTank"},
    )

    result = service.detect_phishing("https://example.com/")

    assert len(result["findings"]) == service._MAX_REPORTED_FINDINGS
    assert result["findings"][0]["category"] == "threat_intelligence"
    assert result["findings"][0]["severity"] == "high"
    assert result["status"] == "suspicious"
    assert result["risk_level"] == "high"
