"""Focused tests for combined password-audit report generation."""

import pytest

from app.schemas.password_audit_report import PasswordAuditReportResponse
from app.services.password_audit_files import validate_password_audit_files
from app.services.password_audit_reporting import (
    MAX_PASSWORD_AUDIT_REPORT_FINDINGS,
    generate_password_audit_report,
)


def _report(source: str) -> PasswordAuditReportResponse:
    """Validate a source fixture before building its password-audit report."""
    files = validate_password_audit_files([("sample.py", source.encode("utf-8"))])
    return generate_password_audit_report(files)


def test_combines_plaintext_and_insecure_handling_findings() -> None:
    """Include both detector sources with separate severity and confidence."""
    report = _report(
        "password = request.form['password']\n"
        "user.password = password\n"
        "db.add(user)\n"
        "digest = hashlib.sha256(password.encode()).hexdigest()\n"
    )

    assert report.files_inspected == 1
    assert {finding.source for finding in report.findings} == {
        "plaintext_storage",
        "insecure_handling",
    }
    assert report.severity_counts.high >= 1
    assert report.confidence_counts.high >= 1
    assert report.confidence_counts.medium >= 1
    assert report.status == "completed_with_warnings"


def test_returns_a_valid_clean_report() -> None:
    """A clean source file still receives an explicit heuristic limitation."""
    report = _report("def greet():\n    return 'hello'\n")

    assert report.findings == []
    assert report.files_inspected == 1
    assert report.severity_counts.model_dump() == {
        "low": 0,
        "medium": 0,
        "high": 0,
    }
    assert report.confidence_counts.model_dump() == {
        "low": 0,
        "medium": 0,
        "high": 0,
    }
    assert report.findings_truncated is False
    assert "heuristic" in report.message.lower()


def test_maps_possible_plaintext_storage_to_medium_severity_and_low_confidence() -> None:
    """Keep SQL placeholder uncertainty distinct from the issue severity."""
    report = _report(
        "cursor.execute('INSERT INTO users (password) VALUES (?)', (value,))\n"
    )

    finding = report.findings[0]
    assert finding.category == "possible_plaintext_password_storage"
    assert finding.severity == "medium"
    assert finding.confidence == "low"


def test_does_not_return_source_lines_or_credential_values() -> None:
    """The combined report must contain metadata, never source or secret text."""
    secret = "must-never-appear-in-report-5901"
    report = _report(
        f"password = '{secret}'\n"
        "user.password = password\n"
        "db.add(user)\n"
        "logger.info(password)\n"
    )

    serialized = report.model_dump_json()
    assert secret not in serialized
    assert "user.password = password" not in serialized
    assert "logger.info(password)" not in serialized
    assert all(
        set(type(finding).model_fields) == {
            "filename",
            "line_number",
            "source",
            "category",
            "severity",
            "confidence",
            "description",
        }
        for finding in report.findings
    )


def test_rejects_empty_validated_file_collection() -> None:
    """Do not generate a report without any inspected files."""
    with pytest.raises(ValueError, match="At least one"):
        generate_password_audit_report([])


def test_combined_findings_are_capped_and_summaries_match_returned_items() -> None:
    """Apply one report-wide cap across both detector result sets."""
    source_parts = ["password = request.form['password']"]
    for index in range(60):
        source_parts.extend(
            [
                f"user_{index}.password = password",
                f"db.add(user_{index})",
            ]
        )
    source_parts.extend(
        f"password = 'hardcoded-example-{index}'" for index in range(60)
    )
    report = _report("\n".join(source_parts) + "\n")

    assert len(report.findings) == MAX_PASSWORD_AUDIT_REPORT_FINDINGS
    assert report.findings_truncated is True
    assert sum(report.severity_counts.model_dump().values()) == len(report.findings)
    assert sum(report.confidence_counts.model_dump().values()) == len(report.findings)


def test_inspects_every_validated_file() -> None:
    """Report the number of files passed to the analysis service."""
    files = validate_password_audit_files(
        [
            ("first.py", b"password = request.form['password']\n"),
            ("second.sql", b"SELECT id FROM users;\n"),
        ]
    )

    report = generate_password_audit_report(files)

    assert report.files_inspected == 2
