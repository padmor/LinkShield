"""Response models for combined LinkShield security scan reports.

Risk scores summarize observed indicators. Coverage fields describe which
optional checks completed; neither field guarantees that a website is safe.
"""

from typing import Literal

from pydantic import BaseModel, Field

from app.schemas.phishing_detection import PhishingFinding


class SeverityCounts(BaseModel):
    """Count reported findings by their established severity level."""

    low: int = Field(default=0, ge=0)
    medium: int = Field(default=0, ge=0)
    high: int = Field(default=0, ge=0)


class SecurityReportResponse(BaseModel):
    """Return one consistent, explainable report for a completed URL scan."""

    url: str
    status: Literal["suspicious", "no_obvious_threat", "inconclusive"]

    # The score reflects observed findings, not the number of providers available.
    score: int | None = Field(default=None, ge=0, le=100)
    assessment: Literal[
        "high_risk",
        "moderate_risk",
        "low_risk",
        "few_or_no_indicators",
        "inconclusive",
    ]
    deducted_points: int = Field(ge=0)

    # Coverage is independent from risk and remains visible when checks are missing.
    inspection_coverage: Literal["complete", "partial", "limited"] = "limited"
    completed_checks: int = Field(default=0, ge=0, le=3)
    total_checks: int = Field(default=3, ge=1, le=3)
    unavailable_checks: list[
        Literal["threat_intelligence", "domain_registration", "website_content"]
    ] = Field(default_factory=list)

    findings: list[PhishingFinding] = Field(default_factory=list)
    severity_counts: SeverityCounts = Field(default_factory=SeverityCounts)

    message: str = (
        "This report summarizes observable security indicators. "
        "No automated scan can guarantee that a website is safe."
    )
