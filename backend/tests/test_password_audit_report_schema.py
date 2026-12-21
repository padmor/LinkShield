"""Tests for password-audit report response validation."""

import pytest
from pydantic import ValidationError

from app.schemas.password_audit_report import PasswordAuditReportResponse


def _report(**overrides: object) -> dict[str, object]:
    """Build a valid report fixture that individual tests can adjust."""
    report: dict[str, object] = {
        "status": "completed",
        "files_inspected": 1,
        "findings": [
            {
                "filename": "accounts.py",
                "line_number": 12,
                "source": "insecure_handling",
                "category": "password_logging",
                "severity": "high",
                "confidence": "high",
                "description": "A logging call references a password identifier.",
            }
        ],
        "severity_counts": {"low": 0, "medium": 0, "high": 1},
        "confidence_counts": {"low": 0, "medium": 0, "high": 1},
        "findings_truncated": False,
        "message": "Static analysis is heuristic and requires human review.",
    }
    report.update(overrides)
    return report


def test_accepts_a_valid_password_audit_report() -> None:
    """Validate a report with consistent finding and summary data."""
    response = PasswordAuditReportResponse.model_validate(_report())

    assert response.files_inspected == 1
    assert response.findings[0].category == "password_logging"
    assert response.severity_counts.high == 1


def test_accepts_a_clean_report_without_findings() -> None:
    """Represent a completed audit that found no matching patterns."""
    report = _report(
        findings=[],
        severity_counts={"low": 0, "medium": 0, "high": 0},
        confidence_counts={"low": 0, "medium": 0, "high": 0},
    )

    response = PasswordAuditReportResponse.model_validate(report)

    assert response.findings == []
    assert response.severity_counts.high == 0


def test_accepts_report_with_possible_finding_and_low_confidence() -> None:
    """Keep low-confidence SQL placeholder evidence distinct from severity."""
    finding = {
        "filename": "queries.sql",
        "line_number": 8,
        "source": "plaintext_storage",
        "category": "possible_plaintext_password_storage",
        "severity": "medium",
        "confidence": "low",
        "description": "A SQL placeholder needs bound-value review.",
    }
    report = _report(
        findings=[finding],
        severity_counts={"low": 0, "medium": 1, "high": 0},
        confidence_counts={"low": 1, "medium": 0, "high": 0},
    )

    response = PasswordAuditReportResponse.model_validate(report)

    assert response.findings[0].severity == "medium"
    assert response.findings[0].confidence == "low"


def test_rejects_zero_files_inspected() -> None:
    """A report must represent at least one validated source file."""
    with pytest.raises(ValidationError):
        PasswordAuditReportResponse.model_validate(
            _report(files_inspected=0)
        )


def test_rejects_unknown_finding_source_or_category() -> None:
    """Prevent unsupported finding types from entering the report contract."""
    finding = dict(_report()["findings"][0])
    finding["source"] = "unknown_detector"
    with pytest.raises(ValidationError):
        PasswordAuditReportResponse.model_validate(
            _report(findings=[finding])
        )


def test_rejects_nonpositive_line_number() -> None:
    """Require source locations to use positive, one-based line numbers."""
    finding = dict(_report()["findings"][0])
    finding["line_number"] = 0
    with pytest.raises(ValidationError):
        PasswordAuditReportResponse.model_validate(
            _report(findings=[finding])
        )


def test_rejects_severity_counts_that_do_not_match_findings() -> None:
    """Do not allow contradictory report totals."""
    with pytest.raises(ValidationError, match="Severity counts"):
        PasswordAuditReportResponse.model_validate(
            _report(severity_counts={"low": 0, "medium": 0, "high": 0})
        )


def test_rejects_confidence_counts_that_do_not_match_findings() -> None:
    """Do not allow contradictory confidence totals."""
    with pytest.raises(ValidationError, match="Confidence counts"):
        PasswordAuditReportResponse.model_validate(
            _report(confidence_counts={"low": 0, "medium": 1, "high": 0})
        )


def test_report_schema_does_not_define_source_or_secret_fields() -> None:
    """The public report contract must not expose source text or credentials."""
    fields = set(PasswordAuditReportResponse.model_fields)
    finding_fields = set(PasswordAuditReportResponse.model_fields["findings"].annotation.__args__[0].model_fields)

    assert "source_code" not in fields
    assert "password" not in fields
    assert "source_line" not in finding_fields
    assert "credential_value" not in finding_fields
