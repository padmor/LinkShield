"""Response models for combined LinkShield security scan reports."""

from typing import Literal
from uuid import UUID

from pydantic import BaseModel, Field

from app.schemas.phishing_detection import PhishingFinding


class SeverityCounts(BaseModel):
    """Count reported findings by their established severity level."""

    low: int = Field(default=0, ge=0)
    medium: int = Field(default=0, ge=0)
    high: int = Field(default=0, ge=0)


class SecurityReportResponse(BaseModel):
    """Return a risk index and explainable evidence for one URL scan."""

    scan_id: UUID | None = None
    url: str
    status: Literal["suspicious", "no_obvious_threat", "inconclusive"]

    # Higher values mean stronger evidence of risk; this is not a probability.
    risk_score: int | None = Field(default=None, ge=0, le=100)
    risk_level: Literal["low", "moderate", "high", "critical", "unknown"]
    assessment: Literal[
        "low_risk", "moderate_risk", "high_risk", "critical_risk", "inconclusive"
    ]

    # Confidence and coverage describe evidence completeness, not danger.
    score_confidence: Literal["low", "medium", "high", "unknown"] = "unknown"
    inspection_coverage: Literal["complete", "partial", "limited"] = "limited"
    completed_checks: int = Field(default=0, ge=0, le=3)
    total_checks: int = Field(default=3, ge=1, le=3)
    unavailable_checks: list[
        Literal["threat_intelligence", "domain_registration", "website_content"]
    ] = Field(default_factory=list)
    website_content_unavailable_reason: str | None = None
    website_content_unavailable_message: str | None = None

    threat_intelligence_source: str | None = None
    threat_intelligence_match_scope: Literal["exact_url"] | None = None
    threat_intelligence_checked_at: str | None = None
    threat_intelligence_unavailable_reason: Literal[
        "rate_limited", "provider_error", "provider_unavailable", "invalid_response"
    ] | None = None

    confirmed_threats: int = Field(default=0, ge=0)
    suspicious_indicators: int = Field(default=0, ge=0)
    duplicate_findings_removed: int = Field(default=0, ge=0)
    evidence_breakdown: dict[str, int] = Field(default_factory=dict)
    scoring_model_version: str = "2.0"

    findings: list[PhishingFinding] = Field(default_factory=list)
    severity_counts: SeverityCounts = Field(default_factory=SeverityCounts)
    message: str = (
        "The risk index summarizes unique security evidence. It is not a "
        "probability, and no automated scan can guarantee that a website is safe."
    )
