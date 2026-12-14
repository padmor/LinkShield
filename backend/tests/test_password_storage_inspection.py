"""Focused tests for static password-storage practice inspection."""

import pytest

from app.services.password_audit_files import validate_password_audit_files
from app.services.password_storage_inspection import (
    MAX_INSPECTION_FINDINGS,
    inspect_password_storage_practices,
)


def _inspect(source: str) -> dict[str, object]:
    """Validate a source fixture before passing it to the inspection service."""
    files = validate_password_audit_files([("sample.py", source.encode("utf-8"))])
    return inspect_password_storage_practices(files)


def test_collects_password_hashing_and_storage_indicators() -> None:
    """Report safe categories and line numbers for relevant code patterns."""
    result = _inspect(
        "password = request.form['password']\n"
        "password_hash = bcrypt.hashpw(password, bcrypt.gensalt())\n"
        "cursor.execute('INSERT INTO users (password_hash) VALUES (?)', password_hash)\n"
    )

    findings = result["findings"]
    assert isinstance(findings, list)
    assert result["status"] == "inspection_completed"
    assert result["files_inspected"] == 1
    assert any(item["category"] == "password_reference" for item in findings)
    assert any(item["category"] == "hashing_reference" for item in findings)
    assert any(item["category"] == "storage_reference" for item in findings)
    assert all(item["filename"] == "sample.py" for item in findings)
    assert all(isinstance(item["line_number"], int) for item in findings)


def test_does_not_return_source_lines_or_password_values() -> None:
    """Keep potentially sensitive source text out of returned evidence."""
    secret_value = "user-secret-value-9381"
    result = _inspect(f"password = '{secret_value}'\n")

    assert secret_value not in repr(result)
    assert "password = " not in repr(result)
    assert all(
        set(item) == {"filename", "line_number", "category", "description"}
        for item in result["findings"]
    )


def test_reports_hashing_api_without_storage_reference() -> None:
    """Recognize hashing APIs even when no persistence operation is present."""
    result = _inspect(
        "password_hash = hashlib.pbkdf2_hmac('sha256', data, salt, 1000)\n"
    )

    assert any(item["category"] == "hashing_reference" for item in result["findings"])
    assert not any(item["category"] == "storage_reference" for item in result["findings"])


def test_ignores_unrelated_storage_operations() -> None:
    """Do not label ordinary database operations as password persistence."""
    result = _inspect("cursor.execute('INSERT INTO audit_log (event) VALUES (?)')\n")

    assert result["findings"] == []
    assert result["findings_truncated"] is False


def test_rejects_empty_file_collection() -> None:
    """Require validated source files before inspection."""
    with pytest.raises(ValueError, match="At least one"):
        inspect_password_storage_practices([])


def test_caps_findings_and_reports_actual_truncation() -> None:
    """Stop collecting evidence at the cap and flag omitted findings."""
    source = "".join(
        "password = 'placeholder'\n"
        for _ in range(MAX_INSPECTION_FINDINGS + 1)
    )
    result = _inspect(source)

    assert len(result["findings"]) == MAX_INSPECTION_FINDINGS
    assert result["findings_truncated"] is True


def test_exactly_maximum_findings_are_not_marked_truncated() -> None:
    """Do not claim truncation when the final finding exactly reaches the cap."""
    source = "".join(
        "password = 'placeholder'\n"
        for _ in range(MAX_INSPECTION_FINDINGS)
    )
    result = _inspect(source)

    assert len(result["findings"]) == MAX_INSPECTION_FINDINGS
    assert result["findings_truncated"] is False
