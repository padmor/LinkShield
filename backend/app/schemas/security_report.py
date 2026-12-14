"""Response models for combined LinkShield security scan reports.

The report combines existing phishing findings with the deterministic score.
It describes observed indicators and never guarantees that a website is safe.
"""

from typing import Literal

from pydantic import BaseModel, Field

from app.schemas.phishing_detection import PhishingFinding


class SeverityCounts(BaseModel):
    """Count reported findings by their established severity level."""

    # Non-negative counts keep report summaries safe for frontend display.
    low: int = Field(default=0, ge=0)
    medium: int = Field(default=0, ge=0)
    high: int = Field(default=0, ge=0)


class SecurityReportResponse(BaseModel):
    """Return one consistent, explainable report for a completed URL scan."""

    # Preserve the normalized target and cautious detection outcome.
    url: str
    status: Literal["suspicious", "no_obvious_threat", "inconclusive"]

    # Inconclusive inspections have no numeric score or ordinary risk band.
    score: int | None = Field(default=None, ge=0, le=100)
    assessment: Literal[
        "high_risk",
        "moderate_risk",
        "low_risk",
        "few_or_no_indicators",
        "inconclusive",
    ]
    deducted_points: int = Field(ge=0)

    # Reuse the established finding model so report details stay consistent.
    findings: list[PhishingFinding] = Field(default_factory=list)
    severity_counts: SeverityCounts = Field(default_factory=SeverityCounts)

    # A missing indicator is not proof that a website is safe.
    message: str = (
        "This report summarizes observable security indicators. "
        "No automated scan can guarantee that a website is safe."
    )
