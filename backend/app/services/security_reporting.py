"""Build a combined report from an existing phishing inspection result.

This service performs no network requests. It reuses validated findings and
the scoring service to produce one consistent response.
"""

from typing import Any

from pydantic import ValidationError

from app.schemas.phishing_detection import PhishingFinding
from app.schemas.security_report import SecurityReportResponse
from app.services.security_scoring import calculate_security_score


def build_security_report(
    phishing_result: dict[str, Any],
) -> SecurityReportResponse:
    """Combine validated findings, risk score, and independent coverage data."""
    raw_findings = phishing_result.get("findings", [])
    valid_findings: list[PhishingFinding] = []

    # Validate findings once so scoring, counts, and displayed evidence agree.
    if isinstance(raw_findings, list):
        for finding in raw_findings:
            if not isinstance(finding, dict):
                continue
            try:
                valid_findings.append(PhishingFinding.model_validate(finding))
            except ValidationError:
                continue

    scoring_input = {
        **phishing_result,
        "findings": [finding.model_dump() for finding in valid_findings],
    }
    scoring = calculate_security_score(scoring_input)

    severity_counts = {"low": 0, "medium": 0, "high": 0}
    for finding in valid_findings:
        severity_counts[finding.severity] += 1

    return SecurityReportResponse(
        url=phishing_result["url"],
        status=phishing_result["status"],
        score=scoring["score"],
        assessment=scoring["assessment"],
        deducted_points=scoring["deducted_points"],
        inspection_coverage=scoring["inspection_coverage"],
        completed_checks=scoring["completed_checks"],
        total_checks=scoring["total_checks"],
        unavailable_checks=scoring["unavailable_checks"],
        findings=valid_findings,
        severity_counts=severity_counts,
    )
