"""Calculate an explainable security score from existing phishing findings.

The score summarizes observed indicators and inspection coverage; it is not a
guarantee that a site is safe. Inconclusive inspections receive no score.
"""

from typing import Any


# Deduct more points for indicators with greater potential security impact.
_SEVERITY_DEDUCTIONS = {
    "low": 5,
    "medium": 15,
    "high": 30,
}

# A clean result earns a higher score only when each independent provider check
# completed. Missing evidence limits the maximum score instead of implying safety.
_REQUIRED_CLEAN_CHECKS = {
    "threat_intelligence_status": "no_match",
    "domain_registration_status": "available",
    "static_page_inspection_status": "available",
}
_COVERAGE_SCORE_CAPS = {
    0: 40,
    1: 60,
    2: 80,
    3: 100,
}


def calculate_security_score(
    phishing_result: dict[str, Any],
) -> dict[str, int | str | None]:
    """Return a bounded score that accounts for findings and clean-scan coverage.

    Each reported finding contributes one deduction. A result with no findings
    is capped according to the number of independent checks that completed.
    An inconclusive inspection returns None because it lacks core evidence.
    """
    # Do not manufacture confidence when the underlying inspection was inconclusive.
    if phishing_result.get("status") == "inconclusive":
        return {
            "score": None,
            "assessment": "inconclusive",
            "deducted_points": 0,
        }

    # Read only the findings already produced by phishing detection; do not rescan.
    findings = phishing_result.get("findings", [])
    if not isinstance(findings, list):
        findings = []

    deducted_points = sum(
        _SEVERITY_DEDUCTIONS.get(finding.get("severity"), 0)
        for finding in findings
        if isinstance(finding, dict)
    )
    score = max(0, 100 - deducted_points)

    # A no-finding result is only as strong as its completed independent checks.
    if phishing_result.get("status") == "no_obvious_threat" and not findings:
        completed_checks = sum(
            phishing_result.get(check_name) == expected_status
            for check_name, expected_status in _REQUIRED_CLEAN_CHECKS.items()
        )
        score = min(score, _COVERAGE_SCORE_CAPS[completed_checks])

    # Keep assessment bands explicit so reports can explain how a score reads.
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
    }
