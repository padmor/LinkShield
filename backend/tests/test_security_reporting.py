"""Focused tests for combining phishing findings and security scoring.

All inputs are local fixtures; these tests make no network requests.
"""

from app.services.security_reporting import build_security_report


def test_security_report_combines_findings_score_and_severity_counts() -> None:
    """The report should reuse findings and apply the approved deductions."""
    phishing_result = {
        "url": "https://example.com/",
        "status": "suspicious",
        "findings": [
            {
                "category": "url_pattern",
                "severity": "low",
                "description": "The submitted URL is unusually long.",
                "evidence": "URL length: 240 characters",
            },
            {
                "category": "https",
                "severity": "medium",
                "description": "The certificate did not pass verification.",
                "evidence": "untrusted",
            },
            {
                "category": "dns",
                "severity": "high",
                "description": "A DNS answer is not globally routable.",
                "evidence": "192.0.2.10",
            },
        ],
    }

    report = build_security_report(phishing_result)

    assert report.url == "https://example.com/"
    assert report.status == "suspicious"
    assert report.score == 50
    assert report.assessment == "moderate_risk"
    assert report.deducted_points == 50
    assert report.severity_counts.model_dump() == {
        "low": 1,
        "medium": 1,
        "high": 1,
    }
    assert len(report.findings) == 3


def test_security_report_caps_clean_result_when_checks_are_missing() -> None:
    """Missing provider evidence must not turn an empty findings list into 100."""
    report = build_security_report(
        {
            "url": "https://example.com/",
            "status": "no_obvious_threat",
            "findings": [],
        }
    )

    assert report.score == 40
    assert report.assessment == "moderate_risk"
    assert report.deducted_points == 0
    assert report.severity_counts.model_dump() == {
        "low": 0,
        "medium": 0,
        "high": 0,
    }
    assert "guarantee" in report.message.lower()
    assert "safe" in report.message.lower()


def test_security_report_allows_full_score_only_with_complete_checks() -> None:
    """A clean report can reach 100 only when every independent check completed."""
    report = build_security_report(
        {
            "url": "https://example.com/",
            "status": "no_obvious_threat",
            "findings": [],
            "threat_intelligence_status": "no_match",
            "domain_registration_status": "available",
            "static_page_inspection_status": "available",
        }
    )

    assert report.score == 100
    assert report.assessment == "few_or_no_indicators"
    assert report.deducted_points == 0


def test_security_report_keeps_inconclusive_result_unscored() -> None:
    """Unavailable core inspection evidence must never become a numeric score."""
    report = build_security_report(
        {
            "url": "https://example.com/",
            "status": "inconclusive",
            "findings": [],
        }
    )

    assert report.status == "inconclusive"
    assert report.score is None
    assert report.assessment == "inconclusive"
    assert report.deducted_points == 0


def test_security_report_counts_only_supported_severities() -> None:
    """Malformed findings are excluded from the report and its score."""
    report = build_security_report(
        {
            "url": "https://example.com/",
            "status": "suspicious",
            "findings": [
                {
                    "category": "hostname",
                    "severity": "low",
                    "description": "A low indicator.",
                    "evidence": "example",
                },
                {"severity": "critical"},
                "not-a-finding",
            ],
        }
    )

    assert report.severity_counts.model_dump() == {
        "low": 1,
        "medium": 0,
        "high": 0,
    }
    assert report.score == 95
    assert len(report.findings) == 1
