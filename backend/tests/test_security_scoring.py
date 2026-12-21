"""Tests for evidence-weighted risk scoring and duplicate handling."""

from app.services.security_scoring import calculate_security_score


def _finding(category: str, severity: str, evidence: str, **extra):
    return {
        "category": category,
        "severity": severity,
        "evidence": evidence,
        "confidence": extra.get("confidence", "medium"),
        "verification": extra.get("verification", "heuristic"),
    }


def test_clean_scan_has_zero_risk_index_not_a_safety_score() -> None:
    result = calculate_security_score({
        "status": "no_obvious_threat",
        "findings": [],
        "threat_intelligence_status": "no_match",
        "domain_registration_status": "available",
        "static_page_inspection_status": "available",
    })
    assert result["risk_score"] == 0
    assert result["risk_level"] == "low"
    assert result["score_confidence"] == "high"
    assert result["inspection_coverage"] == "complete"


def test_verified_threat_intelligence_match_is_critical() -> None:
    result = calculate_security_score({
        "status": "suspicious",
        "findings": [_finding(
            "threat_intelligence", "high", "Verified provider match",
            confidence="high", verification="provider_confirmed",
        )],
    })
    assert result["risk_score"] == 100
    assert result["risk_level"] == "critical"
    assert result["confirmed_threats"] == 1


def test_repeated_evidence_does_not_inflate_risk() -> None:
    repeated = _finding("https", "high", "certificate expired", verification="observed")
    result = calculate_security_score({"status": "suspicious", "findings": [repeated, dict(repeated)]})
    assert result["duplicate_findings_removed"] == 1
    assert result["suspicious_indicators"] == 1
    assert result["risk_score"] == 36


def test_independent_evidence_groups_combine() -> None:
    result = calculate_security_score({
        "status": "suspicious",
        "findings": [
            _finding("dns", "high", "private DNS answer", confidence="high", verification="observed"),
            _finding("credential_form", "high", "credential form on suspicious page", confidence="high", verification="observed"),
        ],
    })
    assert result["risk_score"] == 100
    assert result["risk_level"] == "critical"
    assert set(result["evidence_breakdown"]) == {"infrastructure", "page_content"}


def test_correlated_indicators_only_contribute_the_strongest_per_group() -> None:
    result = calculate_security_score({
        "status": "suspicious",
        "findings": [
            _finding("hostname", "medium", "lookalike host"),
            _finding("brand_impersonation", "high", "brand name in host"),
        ],
    })
    assert result["risk_score"] == 21
    assert result["evidence_breakdown"] == {"domain_identity": 21}


def test_missing_optional_checks_reduce_confidence_not_risk() -> None:
    result = calculate_security_score({
        "status": "no_obvious_threat",
        "findings": [],
        "threat_intelligence_status": "unavailable",
        "domain_registration_status": "unavailable",
        "static_page_inspection_status": "unavailable",
    })
    assert result["risk_score"] == 0
    assert result["score_confidence"] == "low"
    assert result["inspection_coverage"] == "limited"


def test_inconclusive_inspection_has_no_risk_score() -> None:
    result = calculate_security_score({
        "status": "inconclusive",
        "findings": [_finding("https", "high", "certificate error")],
    })
    assert result["risk_score"] is None
    assert result["risk_level"] == "unknown"
    assert result["assessment"] == "inconclusive"
