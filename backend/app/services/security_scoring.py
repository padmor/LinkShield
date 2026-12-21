"""Calculate a transparent, evidence-weighted LinkShield risk index.

The index is a ranking aid, not a probability. Each unique finding is weighted
by severity, evidence confidence, and verification method. Correlated findings
share a group so repeated or related evidence cannot inflate the score.
"""

from typing import Any

_SEVERITY_POINTS = {"low": 10, "medium": 25, "high": 60}
_CONFIDENCE_MULTIPLIERS = {"low": 0.4, "medium": 0.7, "high": 1.0}
_VERIFICATION_MULTIPLIERS = {
    "heuristic": 0.5,
    "observed": 0.85,
    "provider_confirmed": 1.0,
}

_CATEGORY_GROUPS = {
    "threat_intelligence": "threat_intelligence",
    "hostname": "domain_identity",
    "domain_structure": "domain_identity",
    "brand_impersonation": "domain_identity",
    "domain_age": "domain_identity",
    "page_identity": "domain_identity",
    "dns": "infrastructure",
    "https": "infrastructure",
    "credential_form": "page_content",
    "script_obfuscation": "page_content",
    "scam_behavior": "page_content",
    "url_pattern": "url_structure",
}

_CHECKS = (
    ("threat_intelligence_status", {"match", "no_match"}, "threat_intelligence"),
    ("domain_registration_status", {"available"}, "domain_registration"),
    ("static_page_inspection_status", {"available"}, "website_content"),
)


def _inspection_coverage(result: dict[str, Any]) -> dict[str, Any]:
    """Report optional inspection coverage independently from risk."""
    unavailable = [
        public_name
        for field_name, completed_values, public_name in _CHECKS
        if result.get(field_name) not in completed_values
    ]
    completed = len(_CHECKS) - len(unavailable)
    coverage = "complete" if completed == len(_CHECKS) else (
        "partial" if completed else "limited"
    )
    confidence = "high" if coverage == "complete" else (
        "medium" if coverage == "partial" else "low"
    )
    return {
        "inspection_coverage": coverage,
        "completed_checks": completed,
        "total_checks": len(_CHECKS),
        "unavailable_checks": unavailable,
        "score_confidence": confidence,
    }


def _finding_group(finding: dict[str, Any]) -> str:
    """Map related evidence to one independent scoring group."""
    return _CATEGORY_GROUPS.get(str(finding.get("category", "")), "other")


def deduplicate_findings(
    findings: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], int]:
    """Keep the strongest copy of repeated evidence within each group."""
    severity_rank = {"low": 1, "medium": 2, "high": 3}
    unique: dict[tuple[str, str], dict[str, Any]] = {}
    for finding in findings:
        group = _finding_group(finding)
        evidence = " ".join(str(finding.get("evidence", "")).casefold().split())
        key = (group, evidence)
        existing = unique.get(key)
        if existing is None or severity_rank.get(
            str(finding.get("severity", "")), 0
        ) > severity_rank.get(str(existing.get("severity", "")), 0):
            unique[key] = finding
    cleaned = list(unique.values())
    return cleaned, len(findings) - len(cleaned)


def _finding_points(finding: dict[str, Any]) -> int:
    """Calculate one finding's contribution from its evidence quality."""
    severity = str(finding.get("severity", "low"))
    confidence = str(finding.get("confidence", "medium"))
    verification = str(finding.get("verification", "heuristic"))

    # A current provider-confirmed phishing match is conclusive threat evidence.
    if verification == "provider_confirmed":
        return 100

    base = _SEVERITY_POINTS.get(severity, 0)
    confidence_factor = _CONFIDENCE_MULTIPLIERS.get(confidence, 0.4)
    verification_factor = _VERIFICATION_MULTIPLIERS.get(verification, 0.5)
    return round(base * confidence_factor * verification_factor)


def _risk_level(score: int) -> str:
    """Translate the numeric index into a readable qualitative risk level."""
    if score >= 70:
        return "critical"
    if score >= 45:
        return "high"
    if score >= 20:
        return "moderate"
    return "low"


def calculate_security_score(
    phishing_result: dict[str, Any],
) -> dict[str, Any]:
    """Return risk index, evidence counts, confidence, and coverage.

    Inconclusive inspections are unscored. Missing optional checks lower
    confidence but never add risk points.
    """
    coverage = _inspection_coverage(phishing_result)
    raw_findings = phishing_result.get("findings", [])
    findings = raw_findings if isinstance(raw_findings, list) else []
    findings = [item for item in findings if isinstance(item, dict)]
    unique_findings, duplicate_count = deduplicate_findings(findings)

    if phishing_result.get("status") == "inconclusive":
        return {
            "risk_score": None,
            "risk_level": "unknown",
            "assessment": "inconclusive",
            "confirmed_threats": 0,
            "suspicious_indicators": len(unique_findings),
            "duplicate_findings_removed": duplicate_count,
            "evidence_breakdown": {},
            **coverage,
        }

    # Only the strongest item in each correlated group contributes to the index.
    group_scores: dict[str, int] = {}
    for finding in unique_findings:
        group = _finding_group(finding)
        group_scores[group] = max(
            group_scores.get(group, 0),
            _finding_points(finding),
        )

    # Independent evidence groups add together; the index is capped at 100.
    risk_score = min(100, sum(group_scores.values()))
    risk_level = _risk_level(risk_score)
    confirmed_threats = sum(
        1 for finding in unique_findings
        if finding.get("verification") == "provider_confirmed"
    )

    return {
        "risk_score": risk_score,
        "risk_level": risk_level,
        "assessment": f"{risk_level}_risk",
        "confirmed_threats": confirmed_threats,
        "suspicious_indicators": len(unique_findings) - confirmed_threats,
        "duplicate_findings_removed": duplicate_count,
        "evidence_breakdown": group_scores,
        **coverage,
    }
