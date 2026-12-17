"""Focused validation tests for the combined security report schema."""

import pytest
from pydantic import ValidationError

from app.schemas.security_report import SecurityReportResponse


def test_security_report_accepts_a_scored_result() -> None:
    report = SecurityReportResponse(
        url="https://example.com/",
        status="suspicious",
        risk_score=80,
        risk_level="critical",
        assessment="critical_risk",
        score_confidence="medium",
        confirmed_threats=1,
        suspicious_indicators=0,
        findings=[{
            "category": "url_pattern",
            "severity": "medium",
            "description": "The URL contains an unusual pattern.",
            "evidence": "encoded control character",
        }],
        severity_counts={"low": 0, "medium": 1, "high": 0},
    )

    assert report.risk_score == 80
    assert report.risk_level == "critical"
    assert report.findings[0].severity == "medium"
    assert report.severity_counts.medium == 1


def test_security_report_accepts_inconclusive_result_without_score() -> None:
    report = SecurityReportResponse(
        url="https://example.com/",
        status="inconclusive",
        risk_score=None,
        risk_level="unknown",
        assessment="inconclusive",
    )

    assert report.risk_score is None
    assert report.assessment == "inconclusive"
    assert report.findings == []


@pytest.mark.parametrize("risk_score", [-1, 101])
def test_security_report_rejects_scores_outside_zero_to_one_hundred(
    risk_score: int,
) -> None:
    with pytest.raises(ValidationError):
        SecurityReportResponse(
            url="https://example.com/",
            status="suspicious",
            risk_score=risk_score,
            risk_level="low",
            assessment="low_risk",
        )


def test_security_report_rejects_unknown_finding_severity() -> None:
    with pytest.raises(ValidationError):
        SecurityReportResponse(
            url="https://example.com/",
            status="suspicious",
            risk_score=10,
            risk_level="low",
            assessment="low_risk",
            findings=[{
                "category": "url_pattern",
                "severity": "critical",
                "description": "Unsupported severity.",
                "evidence": "test",
            }],
        )
