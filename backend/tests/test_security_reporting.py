"""Tests for validated, deduplicated security report construction."""

from app.services.security_reporting import build_security_report


def test_report_counts_and_scores_the_same_unique_findings() -> None:
    report = build_security_report({
        "url": "https://example.com/",
        "status": "suspicious",
        "findings": [
            {"category": "url_pattern", "severity": "low", "description": "Long URL.", "evidence": "240 characters"},
            {"category": "https", "severity": "medium", "description": "Certificate issue.", "evidence": "untrusted"},
            {"category": "dns", "severity": "high", "description": "Non-public DNS.", "evidence": "192.0.2.10"},
        ],
    })
    assert report.status == "suspicious"
    assert report.risk_score is not None and report.risk_score > 0
    assert report.risk_level in {"moderate", "high", "critical"}
    assert report.severity_counts.model_dump() == {"low": 1, "medium": 1, "high": 1}
    assert len(report.findings) == 3


def test_provider_match_is_marked_confirmed_and_high_confidence() -> None:
    report = build_security_report({
        "url": "https://example.com/",
        "status": "suspicious",
        "findings": [
            {"category": "threat_intelligence", "severity": "high", "description": "Provider match.", "evidence": "Verified report"}
        ],
    })
    assert report.risk_score == 100
    assert report.confirmed_threats == 1
    assert report.findings[0].confidence == "high"
    assert report.findings[0].verification == "provider_confirmed"


def test_duplicate_findings_are_removed_before_counts_and_scoring() -> None:
    finding = {
        "category": "https",
        "severity": "high",
        "description": "Certificate issue.",
        "evidence": "expired certificate",
    }
    report = build_security_report({
        "url": "https://example.com/",
        "status": "suspicious",
        "findings": [finding, dict(finding)],
    })
    assert len(report.findings) == 1
    assert report.duplicate_findings_removed == 1
    assert report.severity_counts.high == 1


def test_suspicious_status_without_valid_findings_becomes_inconclusive() -> None:
    report = build_security_report({
        "url": "https://example.com/",
        "status": "suspicious",
        "findings": [{"category": "unknown", "severity": "critical"}],
    })
    assert report.status == "inconclusive"
    assert report.risk_score is None
    assert report.assessment == "inconclusive"


def test_no_obvious_threat_report_has_zero_risk_and_separate_coverage() -> None:
    report = build_security_report({
        "url": "https://google.com/",
        "status": "no_obvious_threat",
        "findings": [],
        "threat_intelligence_status": "unavailable",
        "domain_registration_status": "unavailable",
        "static_page_inspection_status": "available",
    })
    assert report.risk_score == 0
    assert report.risk_level == "low"
    assert report.score_confidence == "medium"
    assert report.inspection_coverage == "partial"
    assert report.completed_checks == 1
    assert report.unavailable_checks == ["threat_intelligence", "domain_registration"]


def test_inconclusive_report_has_no_score() -> None:
    report = build_security_report({
        "url": "https://example.com/",
        "status": "inconclusive",
        "findings": [],
    })
    assert report.status == "inconclusive"
    assert report.risk_score is None
    assert report.assessment == "inconclusive"
    assert report.inspection_coverage == "limited"


def test_report_preserves_threat_intelligence_source_details():
    """The final report retains provider, match scope, and retrieval time."""
    result = {
        "url": "https://example.com/",
        "status": "no_obvious_threat",
        "findings": [],
    }
    result.update({
        "threat_intelligence_source": "PhishTank",
        "threat_intelligence_match_scope": None,
        "threat_intelligence_checked_at": "2026-12-21T12:00:00+00:00",
        "threat_intelligence_unavailable_reason": None,
    })

    report = build_security_report(result)

    assert report.threat_intelligence_source == "PhishTank"
    assert report.threat_intelligence_checked_at == "2026-12-21T12:00:00+00:00"


def test_report_preserves_page_inspection_failure_explanation():
    """The combined report keeps the safe reason for an unavailable page check."""
    report = build_security_report({
        "url": "https://example.com/",
        "status": "no_obvious_threat",
        "findings": [],
        "static_page_inspection_status": "unavailable",
        "static_page_inspection_reason": "connection_timeout",
        "static_page_inspection_message": "The website did not respond in time.",
    })

    assert report.website_content_unavailable_reason == "connection_timeout"
    assert report.website_content_unavailable_message == "The website did not respond in time."
