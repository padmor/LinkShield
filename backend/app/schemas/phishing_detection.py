"""Response models for explainable phishing-indicator inspection."""

from typing import Literal

from pydantic import BaseModel, Field


class PhishingFinding(BaseModel):
    """Describe one suspicious indicator with reviewable evidence."""

    category: Literal[
        "url_pattern", "hostname", "domain_structure", "dns", "https",
        "threat_intelligence", "brand_impersonation", "domain_age",
        "credential_form", "script_obfuscation", "page_identity", "scam_behavior",
    ]
    severity: Literal["low", "medium", "high"]
    description: str
    evidence: str

    # Confidence describes evidence strength; verification describes its source.
    confidence: Literal["low", "medium", "high"] = "medium"
    verification: Literal["heuristic", "observed", "provider_confirmed"] = "heuristic"


class PhishingDetectionResponse(BaseModel):
    """Return an explainable phishing assessment for one submitted URL."""

    status: Literal["suspicious", "no_obvious_threat", "inconclusive"]
    # Preserve the phishing endpoint's existing qualitative response values.
    risk_level: Literal["low", "medium", "high", "unknown"] = "unknown"
    url: str
    findings: list[PhishingFinding] = Field(default_factory=list)
    threat_intelligence_status: Literal["match", "no_match", "unavailable"] = "unavailable"
    threat_intelligence_source: str | None = None
    threat_intelligence_match_scope: Literal["exact_url"] | None = None
    threat_intelligence_checked_at: str | None = None
    threat_intelligence_unavailable_reason: Literal[
        "rate_limited", "provider_error", "provider_unavailable", "invalid_response"
    ] | None = None
    domain_registration_status: Literal["available", "unavailable"] = "unavailable"
    static_page_inspection_status: Literal["available", "unavailable"] = "unavailable"
    # Keep the internal reason separate from the safe explanation shown to users.
    static_page_inspection_reason: str | None = None
    static_page_inspection_message: str | None = None
    message: str = (
        "Phishing indicator inspection completed. Automated findings are "
        "informational and cannot guarantee that a website is safe."
    )
