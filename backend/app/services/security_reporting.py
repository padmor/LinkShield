"""Build a consistent security report from one phishing inspection result."""

from typing import Any

from pydantic import ValidationError

from app.schemas.phishing_detection import PhishingFinding
from app.schemas.security_report import SecurityReportResponse
from app.services.security_scoring import calculate_security_score, deduplicate_findings

_OBSERVED_CATEGORIES = {
    "dns", "https", "credential_form", "script_obfuscation", "page_identity", "scam_behavior",
}


def _prepare_finding(raw_finding: dict[str, Any]) -> PhishingFinding:
    """Attach explicit confidence and verification metadata to each finding."""
    finding = dict(raw_finding)
    category = finding.get("category")

    # This category is emitted only when the threat-intelligence provider confirms a match.
    if category == "threat_intelligence":
        finding["confidence"] = "high"
        finding["verification"] = "provider_confirmed"
    elif category in _OBSERVED_CATEGORIES:
        finding.setdefault("confidence", "medium")
        finding.setdefault("verification", "observed")
    else:
        finding.setdefault("confidence", "medium")
        finding.setdefault("verification", "heuristic")

    return PhishingFinding.model_validate(finding)


def build_security_report(
    phishing_result: dict[str, Any],
) -> SecurityReportResponse:
    """Validate, deduplicate, score, and count the same set of findings."""
    raw_findings = phishing_result.get("findings", [])
    valid_findings: list[PhishingFinding] = []

    if isinstance(raw_findings, list):
        for raw_finding in raw_findings:
            if not isinstance(raw_finding, dict):
                continue
            try:
                valid_findings.append(_prepare_finding(raw_finding))
            except ValidationError:
                # Invalid evidence is excluded from the score and visible report.
                continue

    unique_dicts, duplicate_count = deduplicate_findings(
        [finding.model_dump() for finding in valid_findings]
    )
    unique_findings = [
        PhishingFinding.model_validate(finding) for finding in unique_dicts
    ]

    report_status = phishing_result.get("status", "inconclusive")
    if report_status == "suspicious" and not unique_findings:
        # A suspicious label without valid evidence is not enough to calculate risk.
        report_status = "inconclusive"
    elif report_status == "no_obvious_threat" and unique_findings:
        report_status = "suspicious"

    scoring_input = {
        **phishing_result,
        "status": report_status,
        "findings": [finding.model_dump() for finding in unique_findings],
    }
    scoring = calculate_security_score(scoring_input)

    severity_counts = {"low": 0, "medium": 0, "high": 0}
    for finding in unique_findings:
        severity_counts[finding.severity] += 1

    return SecurityReportResponse(
        url=phishing_result["url"],
        status=report_status,
        risk_score=scoring["risk_score"],
        risk_level=scoring["risk_level"],
        assessment=scoring["assessment"],
        score_confidence=scoring["score_confidence"],
        inspection_coverage=scoring["inspection_coverage"],
        completed_checks=scoring["completed_checks"],
        total_checks=scoring["total_checks"],
        unavailable_checks=scoring["unavailable_checks"],
        website_content_unavailable_reason=phishing_result.get("static_page_inspection_reason"),
        website_content_unavailable_message=phishing_result.get("static_page_inspection_message"),
        threat_intelligence_source=phishing_result.get("threat_intelligence_source"),
        threat_intelligence_match_scope=phishing_result.get("threat_intelligence_match_scope"),
        threat_intelligence_checked_at=phishing_result.get("threat_intelligence_checked_at"),
        threat_intelligence_unavailable_reason=phishing_result.get("threat_intelligence_unavailable_reason"),
        confirmed_threats=scoring["confirmed_threats"],
        suspicious_indicators=scoring["suspicious_indicators"],
        duplicate_findings_removed=duplicate_count,
        evidence_breakdown=scoring["evidence_breakdown"],
        findings=unique_findings,
        severity_counts=severity_counts,
    )
