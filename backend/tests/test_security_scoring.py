"""Focused tests for deterministic security scoring.

These tests use local inspection results and perform no network requests.
"""

from app.services.security_scoring import calculate_security_score


def _complete_clean_checks() -> dict[str, str]:
    """Represent all independent clean-scan checks completing successfully."""
    return {
        "threat_intelligence_status": "no_match",
        "domain_registration_status": "available",
        "static_page_inspection_status": "available",
    }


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


def test_security_score_reaches_100_only_when_all_clean_checks_complete() -> None:
    """A full score requires all independent checks to return usable evidence."""
    result = calculate_security_score(
        {
            "status": "no_obvious_threat",
            "findings": [],
            **_complete_clean_checks(),
        }
    )

    assert result == {
        "score": 100,
        "assessment": "few_or_no_indicators",
        "deducted_points": 0,
    }


def test_security_score_is_capped_when_one_check_is_unavailable() -> None:
    """One unavailable check prevents a clean result from receiving 100."""
    checks = _complete_clean_checks()
    checks["static_page_inspection_status"] = "unavailable"

    result = calculate_security_score(
        {"status": "no_obvious_threat", "findings": [], **checks}
    )

    assert result == {
        "score": 80,
        "assessment": "low_risk",
        "deducted_points": 0,
    }


def test_security_score_is_capped_when_two_checks_are_unavailable() -> None:
    """Two unavailable checks lower the maximum confidence further."""
    result = calculate_security_score(
        {
            "status": "no_obvious_threat",
            "findings": [],
            "threat_intelligence_status": "unavailable",
            "domain_registration_status": "unavailable",
            "static_page_inspection_status": "available",
        }
    )

    assert result == {
        "score": 60,
        "assessment": "moderate_risk",
        "deducted_points": 0,
    }


def test_security_score_is_capped_when_all_clean_checks_are_unavailable() -> None:
    """No independent provider evidence must never look like a perfect scan."""
    result = calculate_security_score(
        {"status": "no_obvious_threat", "findings": []}
    )

    assert result == {
        "score": 40,
        "assessment": "moderate_risk",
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
    """Missing core inspection evidence must not be represented by a score."""
    result = calculate_security_score(
        {"status": "inconclusive", "findings": []}
    )

    assert result == {
        "score": None,
        "assessment": "inconclusive",
        "deducted_points": 0,
    }
