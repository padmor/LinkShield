"""Calculate an explainable security score from existing phishing findings.

The score summarizes observed indicators; it is not a guarantee that a site
is safe. Inconclusive inspections deliberately receive no numerical score.
"""

from typing import Any


# Deduct more points for indicators with greater potential security impact.
_SEVERITY_DEDUCTIONS = {
    "low": 5,
    "medium": 15,
    "high": 30,
}


def calculate_security_score(
    phishing_result: dict[str, Any],
) -> dict[str, int | str | None]:
    """Return a bounded score and a cautious assessment of existing findings.

    Each reported finding contributes one deduction. The score starts at 100
    and is clamped at zero. An inconclusive source assessment returns ``None``
    because missing inspection evidence must not be treated as a clean result.
    """
    # Do not manufacture confidence when the underlying inspection lacked evidence.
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
