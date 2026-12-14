"""Build a combined report from an existing phishing inspection result.

This service performs no network requests. It reuses the detection findings
and the approved scoring service to produce one consistent response.
"""

from typing import Any

from pydantic import ValidationError

from app.schemas.phishing_detection import PhishingFinding
from app.schemas.security_report import SecurityReportResponse
from app.services.security_scoring import calculate_security_score


def build_security_report(
    phishing_result: dict[str, Any],
) -> SecurityReportResponse:
    """Combine valid phishing evidence, severity totals, and the approved score.

    The input is the result of an existing phishing inspection. It is not
    rescanned. Malformed findings are excluded, and an inconclusive inspection
    remains unscored.
    """
    # Validate findings once so scoring, counts, and displayed evidence agree.
    raw_findings = phishing_result.get("findings", [])
    valid_findings: list[PhishingFinding] = []

    if isinstance(raw_findings, list):
        for finding in raw_findings:
            if not isinstance(finding, dict):
                continue

            try:
                valid_findings.append(PhishingFinding.model_validate(finding))
            except ValidationError:
                # Ignore malformed external data instead of failing the report.
                continue

    # Score only the validated findings that will appear in the report.
    scoring_input = {
        **phishing_result,
        "findings": [finding.model_dump() for finding in valid_findings],
    }
    scoring = calculate_security_score(scoring_input)

    # Count the same validated findings shown in the report.
    severity_counts = {"low": 0, "medium": 0, "high": 0}
    for finding in valid_findings:
        severity_counts[finding.severity] += 1

    # Let the response schema validate and normalize the combined report.
    return SecurityReportResponse(
        url=phishing_result["url"],
        status=phishing_result["status"],
        score=scoring["score"],
        assessment=scoring["assessment"],
        deducted_points=scoring["deducted_points"],
        findings=valid_findings,
        severity_counts=severity_counts,
    )
