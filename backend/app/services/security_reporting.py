"""Build a combined report from an existing phishing inspection result.

This service performs no network requests. It reuses the detection findings
and the approved scoring service to produce one consistent response.
"""

from typing import Any

from app.schemas.security_report import SecurityReportResponse
from app.services.security_scoring import calculate_security_score


def build_security_report(
    phishing_result: dict[str, Any],
) -> SecurityReportResponse:
    """Combine phishing evidence, severity totals, and the approved score.

    The input is the result of an existing phishing inspection. It is not
    rescanned, and an inconclusive inspection remains unscored.
    """
    # Calculate from the same findings already returned by phishing detection.
    scoring = calculate_security_score(phishing_result)

    # Keep the report counts aligned with the exact findings shown to the user.
    findings = phishing_result.get("findings", [])
    if not isinstance(findings, list):
        findings = []

    severity_counts = {"low": 0, "medium": 0, "high": 0}
    for finding in findings:
        if isinstance(finding, dict):
            severity = finding.get("severity")
            if severity in severity_counts:
                severity_counts[severity] += 1

    # Let the response schema validate and normalize the combined report.
    return SecurityReportResponse(
        url=phishing_result["url"],
        status=phishing_result["status"],
        score=scoring["score"],
        assessment=scoring["assessment"],
        deducted_points=scoring["deducted_points"],
        findings=findings,
        severity_counts=severity_counts,
    )
