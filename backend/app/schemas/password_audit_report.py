"""Typed response models for password-audit security reports.

The report contains finding metadata only; uploaded source and credential values
must never be included in this public response.
"""

from typing import Literal

from pydantic import BaseModel, Field, model_validator


PasswordFindingSource = Literal["plaintext_storage", "insecure_handling"]
PasswordFindingSeverity = Literal["low", "medium", "high"]
PasswordFindingConfidence = Literal["low", "medium", "high"]
PasswordFindingCategory = Literal[
    "plaintext_password_storage",
    "possible_plaintext_password_storage",
    "weak_password_hash",
    "empty_password_hash_salt",
    "reversible_password_encryption",
    "password_logging",
    "hardcoded_password",
]


class PasswordAuditFinding(BaseModel):
    """Describe one password-security concern without exposing source content."""

    # Keep evidence traceable to a location while excluding the source line itself.
    filename: str = Field(min_length=1, max_length=255)
    line_number: int = Field(gt=0)
    source: PasswordFindingSource
    category: PasswordFindingCategory
    severity: PasswordFindingSeverity
    confidence: PasswordFindingConfidence
    description: str = Field(min_length=1, max_length=500)


class PasswordAuditSeverityCounts(BaseModel):
    """Count returned findings by impact severity."""

    low: int = Field(default=0, ge=0)
    medium: int = Field(default=0, ge=0)
    high: int = Field(default=0, ge=0)


class PasswordAuditConfidenceCounts(BaseModel):
    """Count returned findings by evidence confidence."""

    low: int = Field(default=0, ge=0)
    medium: int = Field(default=0, ge=0)
    high: int = Field(default=0, ge=0)


class PasswordAuditReportResponse(BaseModel):
    """Summarize a completed source-code password audit."""

    # A report may be complete while still carrying heuristic limitations.
    status: Literal["completed", "completed_with_warnings"]
    files_inspected: int = Field(gt=0)
    findings: list[PasswordAuditFinding] = Field(default_factory=list)
    severity_counts: PasswordAuditSeverityCounts
    confidence_counts: PasswordAuditConfidenceCounts
    findings_truncated: bool = False
    message: str = Field(min_length=1, max_length=500)

    @model_validator(mode="after")
    def validate_finding_counts(self) -> "PasswordAuditReportResponse":
        """Ensure summary counts describe exactly the findings in this response."""
        expected_severity = {"low": 0, "medium": 0, "high": 0}
        expected_confidence = {"low": 0, "medium": 0, "high": 0}

        for finding in self.findings:
            expected_severity[finding.severity] += 1
            expected_confidence[finding.confidence] += 1

        if self.severity_counts.model_dump() != expected_severity:
            raise ValueError("Severity counts must match the returned findings.")

        if self.confidence_counts.model_dump() != expected_confidence:
            raise ValueError("Confidence counts must match the returned findings.")

        return self
