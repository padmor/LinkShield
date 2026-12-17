"""Calculate risk from findings and report inspection coverage separately.

A missing optional check is not evidence of danger and must not change the
risk score. Inconclusive core inspections remain unscored.
"""

from typing import Any

# Keep the approved deductions tied to observed finding severity.
_SEVERITY_DEDUCTIONS = {"low": 5, "medium": 15, "high": 30}

# These optional checks affect how complete the assessment is, not its risk score.
_CHECKS = (
    ("threat_intelligence_status", {"match", "no_match"}, "threat_intelligence"),
    ("domain_registration_status", {"available"}, "domain_registration"),
    ("static_page_inspection_status", {"available"}, "website_content"),
)


def _inspection_coverage(result: dict[str, Any]) -> dict[str, Any]:
    """Summarize optional check completion without treating gaps as risk."""
    unavailable = [
        public_name
        for field_name, completed_values, public_name in _CHECKS
        if result.get(field_name) not in completed_values
    ]
    completed = len(_CHECKS) - len(unavailable)
    coverage = "complete" if completed == len(_CHECKS) else (
        "partial" if completed else "limited"
    )
    return {
        "inspection_coverage": coverage,
        "completed_checks": completed,
        "total_checks": len(_CHECKS),
        "unavailable_checks": unavailable,
    }


def calculate_security_score(
    phishing_result: dict[str, Any],
) -> dict[str, Any]:
    """Return an evidence-based risk score plus separate coverage metadata.

    Finding severity determines deductions. Optional provider availability is
    reported separately. An inconclusive core inspection receives no score.
    """
    coverage = _inspection_coverage(phishing_result)

    if phishing_result.get("status") == "inconclusive":
        return {
            "score": None,
            "assessment": "inconclusive",
            "deducted_points": 0,
            **coverage,
        }

    findings = phishing_result.get("findings", [])
    if not isinstance(findings, list):
        findings = []

    deducted_points = sum(
        _SEVERITY_DEDUCTIONS.get(finding.get("severity"), 0)
        for finding in findings
        if isinstance(finding, dict)
    )
    score = max(0, 100 - deducted_points)

    # Assessment bands describe observed risk only, never inspection confidence.
    if score < 40:
        assessment = "high_risk"
    elif score < 70:
        assessment = "moderate_risk"
    elif score < 90:
        assessment = "low_risk"
    else:
        assessment = "few_or_no_indicators"

    return {
        "score": score,
        "assessment": assessment,
        "deducted_points": deducted_points,
        **coverage,
    }
