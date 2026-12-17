"""Response models for explainable phishing-indicator inspection.

These models report observable URL and hostname indicators. They do not
claim that a site is definitively malicious or guaranteed to be safe.
"""

from typing import Literal

from pydantic import BaseModel, Field


class PhishingFinding(BaseModel):
    """Describe one suspicious indicator with evidence the user can review."""

    # Keep finding types stable so the frontend can present them consistently.
    category: Literal[
        "url_pattern",
        "hostname",
        "domain_structure",
        "dns",
        "https",
        "threat_intelligence",
        "brand_impersonation",
        "domain_age",
        "credential_form",
        "script_obfuscation",
        "page_identity",
    ]

    # Severity describes this individual indicator, not an overall security score.
    severity: Literal["low", "medium", "high"]

    # Explain the observation and retain the exact evidence that triggered it.
    description: str
    evidence: str


class PhishingDetectionResponse(BaseModel):
    """Return an explainable phishing assessment for one submitted URL."""

    # These outcomes avoid presenting heuristic results as definitive verdicts.
    status: Literal["suspicious", "no_obvious_threat", "inconclusive"]

    # Overall risk is a qualitative summary; numerical scoring is a later module.
    risk_level: Literal["low", "medium", "high", "unknown"] = "unknown"

    # Keep the submitted target visible so the report is tied to its scan input.
    url: str

    # An empty list means no supported indicators were identified.
    findings: list[PhishingFinding] = Field(default_factory=list)

    # Expose provider availability so an inconclusive lookup is not mistaken for safety.
    threat_intelligence_status: Literal["match", "no_match", "unavailable"] = "unavailable"

    # RDAP is optional; unsupported TLDs and provider outages remain non-fatal.
    domain_registration_status: Literal["available", "unavailable"] = "unavailable"

    # Static HTML inspection can be unavailable without invalidating other checks.
    static_page_inspection_status: Literal["available", "unavailable"] = "unavailable"

    # Remind clients that absence of indicators is not proof of safety.
    message: str = (
        "Phishing indicator inspection completed. Automated findings are "
        "informational and cannot guarantee that a website is safe."
    )
