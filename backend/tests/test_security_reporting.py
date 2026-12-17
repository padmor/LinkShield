"""Tests for combining phishing findings, risk scores, and scan coverage."""

from app.services.security_reporting import build_security_report


def test_security_report_combines_findings_and_severity_counts() -> None:
    report = build_security_report({
        "url": "https://example.com/",
        "status": "suspicious",
        "findings": [
            {"category": "url_pattern", "severity": "low", "description": "Long URL.", "evidence": "240 characters"},
            {"category": "https", "severity": "medium", "description": "Certificate issue.", "evidence": "untrusted"},
            {"category": "dns", "severity": "high", "description": "Non-public DNS.", "evidence": "192.0.2.10"},
        ],
    })

    assert report.score == 50
    assert report.assessment == "moderate_risk"
    assert report.deducted_points == 50
    assert report.severity_counts.model_dump() == {"low": 1, "medium": 1, "high": 1}
    assert len(report.findings) == 3


def test_clean_report_keeps_full_risk_score_when_optional_checks_are_missing() -> None:
    report = build_security_report({
        "url": "https://google.com/",
        "status": "no_obvious_threat",
        "findings": [],
        "threat_intelligence_status": "unavailable",
        "domain_registration_status": "unavailable",
        "static_page_inspection_status": "available",
    })

    assert report.score == 100
    assert report.assessment == "few_or_no_indicators"
    assert report.deducted_points == 0
    assert report.inspection_coverage == "partial"
    assert report.completed_checks == 1
    assert report.unavailable_checks == ["threat_intelligence", "domain_registration"]


def test_clean_report_with_all_checks_has_complete_coverage() -> None:
    report = build_security_report({
        "url": "https://example.com/",
        "status": "no_obvious_threat",
        "findings": [],
        "threat_intelligence_status": "no_match",
        "domain_registration_status": "available",
        "static_page_inspection_status": "available",
    })

    assert report.score == 100
    assert report.inspection_coverage == "complete"
    assert report.completed_checks == 3


def test_inconclusive_report_has_no_score() -> None:
    report = build_security_report({
        "url": "https://example.com/",
        "status": "inconclusive",
        "findings": [],
    })

    assert report.status == "inconclusive"
    assert report.score is None
    assert report.assessment == "inconclusive"
    assert report.inspection_coverage == "limited"


def test_security_report_counts_only_supported_severities() -> None:
    report = build_security_report({
        "url": "https://example.com/",
        "status": "suspicious",
        "findings": [
            {"category": "hostname", "severity": "low", "description": "A low indicator.", "evidence": "example"},
            {"severity": "critical"},
            "not-a-finding",
        ],
    })

    assert report.severity_counts.model_dump() == {"low": 1, "medium": 0, "high": 0}
    assert report.score == 95
    assert len(report.findings) == 1
