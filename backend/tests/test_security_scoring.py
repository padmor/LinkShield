"""Focused tests for evidence-based security scoring."""

from app.services.security_scoring import calculate_security_score


def test_security_score_deducts_points_by_finding_severity() -> None:
    result = calculate_security_score({
        "status": "suspicious",
        "findings": [
            {"severity": "low"},
            {"severity": "medium"},
            {"severity": "high"},
        ],
    })

    assert result["score"] == 50
    assert result["assessment"] == "moderate_risk"
    assert result["deducted_points"] == 50


def test_clean_scan_score_is_not_reduced_by_unavailable_optional_checks() -> None:
    result = calculate_security_score({
        "status": "no_obvious_threat",
        "findings": [],
        "threat_intelligence_status": "unavailable",
        "domain_registration_status": "unavailable",
        "static_page_inspection_status": "available",
    })

    assert result["score"] == 100
    assert result["assessment"] == "few_or_no_indicators"
    assert result["deducted_points"] == 0
    assert result["inspection_coverage"] == "partial"
    assert result["completed_checks"] == 1
    assert result["unavailable_checks"] == [
        "threat_intelligence",
        "domain_registration",
    ]


def test_all_completed_clean_checks_report_complete_coverage() -> None:
    result = calculate_security_score({
        "status": "no_obvious_threat",
        "findings": [],
        "threat_intelligence_status": "no_match",
        "domain_registration_status": "available",
        "static_page_inspection_status": "available",
    })

    assert result["score"] == 100
    assert result["inspection_coverage"] == "complete"
    assert result["completed_checks"] == 3
    assert result["unavailable_checks"] == []


def test_findings_reduce_score_even_when_optional_checks_are_missing() -> None:
    result = calculate_security_score({
        "status": "suspicious",
        "findings": [{"severity": "high"}],
        "threat_intelligence_status": "unavailable",
        "domain_registration_status": "unavailable",
        "static_page_inspection_status": "unavailable",
    })

    assert result["score"] == 70
    assert result["deducted_points"] == 30
    assert result["inspection_coverage"] == "limited"


def test_security_score_is_clamped_at_zero() -> None:
    result = calculate_security_score({
        "status": "suspicious",
        "findings": [{"severity": "high"} for _ in range(5)],
    })

    assert result["score"] == 0
    assert result["assessment"] == "high_risk"
    assert result["deducted_points"] == 150


def test_inconclusive_inspection_remains_unscored_and_reports_coverage() -> None:
    result = calculate_security_score({
        "status": "inconclusive",
        "findings": [],
    })

    assert result["score"] is None
    assert result["assessment"] == "inconclusive"
    assert result["deducted_points"] == 0
    assert result["inspection_coverage"] == "limited"
    assert result["completed_checks"] == 0
