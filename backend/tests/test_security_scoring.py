"""Focused tests for deterministic security scoring.

These tests use existing inspection findings and perform no network requests.
"""

from app.services.security_scoring import calculate_security_score


def test_security_score_deducts_points_by_finding_severity() -> None:
    """Apply the agreed deductions for low, medium, and high findings."""
    result = calculate_security_score(
        {
            "status": "suspicious",
            "findings": [
                {"severity": "low"},
                {"severity": "medium"},
                {"severity": "high"},
            ],
        }
    )

    assert result == {
        "score": 50,
        "assessment": "moderate_risk",
        "deducted_points": 50,
    }


def test_security_score_is_100_when_no_indicators_are_reported() -> None:
    """A result without indicators receives the full score, not a safety guarantee."""
    result = calculate_security_score(
        {"status": "no_obvious_threat", "findings": []}
    )

    assert result == {
        "score": 100,
        "assessment": "few_or_no_indicators",
        "deducted_points": 0,
    }


def test_security_score_is_clamped_at_zero() -> None:
    """Many severe findings cannot produce a negative score."""
    result = calculate_security_score(
        {
            "status": "suspicious",
            "findings": [{"severity": "high"} for _ in range(5)],
        }
    )

    assert result == {
        "score": 0,
        "assessment": "high_risk",
        "deducted_points": 150,
    }


def test_security_score_is_none_when_inspection_is_inconclusive() -> None:
    """Missing inspection evidence must not be represented by a numeric score."""
    result = calculate_security_score(
        {"status": "inconclusive", "findings": []}
    )

    assert result == {
        "score": None,
        "assessment": "inconclusive",
        "deducted_points": 0,
    }
