"""Focused validation tests for the combined security report schema."""

import pytest
from pydantic import ValidationError

from app.schemas.security_report import SecurityReportResponse


def test_security_report_accepts_a_scored_result() -> None:
    """A normal report preserves score, findings, and severity totals."""
    report = SecurityReportResponse(
        url="https://example.com/",
        status="suspicious",
        score=80,
        assessment="low_risk",
        deducted_points=20,
        findings=[
            {
                "category": "url_pattern",
                "severity": "medium",
                "description": "The URL contains an unusual pattern.",
                "evidence": "encoded control character",
            }
        ],
        severity_counts={"low": 0, "medium": 1, "high": 0},
    )

    assert report.score == 80
    assert report.findings[0].severity == "medium"
    assert report.severity_counts.medium == 1


def test_security_report_accepts_inconclusive_result_without_score() -> None:
    """An inconclusive inspection can be represented without a numeric score."""
    report = SecurityReportResponse(
        url="https://example.com/",
        status="inconclusive",
        score=None,
        assessment="inconclusive",
        deducted_points=0,
    )

    assert report.score is None
    assert report.assessment == "inconclusive"
    assert report.findings == []


@pytest.mark.parametrize("score", [-1, 101])
def test_security_report_rejects_scores_outside_zero_to_one_hundred(
    score: int,
) -> None:
    """The report schema rejects values outside the approved score range."""
    with pytest.raises(ValidationError):
        SecurityReportResponse(
            url="https://example.com/",
            status="suspicious",
            score=score,
            assessment="low_risk",
            deducted_points=0,
        )


def test_security_report_rejects_unknown_finding_severity() -> None:
    """Findings must use the existing supported severity vocabulary."""
    with pytest.raises(ValidationError):
        SecurityReportResponse(
            url="https://example.com/",
            status="suspicious",
            score=90,
            assessment="few_or_no_indicators",
            deducted_points=10,
            findings=[
                {
                    "category": "url_pattern",
                    "severity": "critical",
                    "description": "Unsupported severity.",
                    "evidence": "test",
                }
            ],
        )
