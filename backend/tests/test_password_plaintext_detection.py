"""Focused tests for plaintext password-storage detection."""

import pytest

from app.services.password_audit_files import validate_password_audit_files
from app.services.password_plaintext_detection import (
    MAX_DETECTION_FINDINGS,
    detect_plaintext_password_storage,
)


def _detect(source: str) -> dict[str, object]:
    """Validate a source fixture before running static detection."""
    files = validate_password_audit_files([("sample.py", source.encode("utf-8"))])
    return detect_plaintext_password_storage(files)


def test_detects_raw_password_assigned_to_orm_field_then_saved() -> None:
    """Flag a raw password assigned to a model field before persistence."""
    result = _detect(
        "password = request.form['password']\n"
        "user.password = password\n"
        "db.add(user)\n"
        "db.commit()\n"
    )

    findings = result["findings"]
    assert len(findings) == 1
    assert findings[0]["category"] == "plaintext_password_storage"
    assert findings[0]["confidence"] == "high"
    assert findings[0]["line_number"] == 2


def test_does_not_flag_password_input_without_persistence() -> None:
    """A password variable alone is not evidence of stored plaintext."""
    assert _detect("password = request.form['password']\n")["findings"] == []


def test_does_not_flag_hashing_before_orm_assignment() -> None:
    """Recognized password hashing before storage should not be reported."""
    result = _detect(
        "password = request.form['password']\n"
        "password_hash = bcrypt.hashpw(password, bcrypt.gensalt())\n"
        "user.password = password_hash\n"
        "db.add(user)\n"
    )

    assert result["findings"] == []


def test_detects_sql_password_column_write_with_raw_bound_value() -> None:
    """Flag a SQL write mapping a raw password variable to the password column."""
    result = _detect(
        "password = request.form['password']\n"
        "cursor.execute('INSERT INTO users (password) VALUES (password)')\n"
    )

    assert any(
        item["category"] == "plaintext_password_storage"
        for item in result["findings"]
    )


def test_marks_sql_placeholder_as_possible_until_parameter_is_verified() -> None:
    """Treat unknown SQL bound parameters as lower-confidence evidence."""
    result = _detect(
        "cursor.execute('INSERT INTO users (password) VALUES (?)', (value,))\n"
    )

    assert result["findings"][0]["category"] == "possible_plaintext_password_storage"
    assert result["findings"][0]["confidence"] == "low"


def test_does_not_flag_password_hash_column() -> None:
    """Derived password-hash columns are outside plaintext detection."""
    result = _detect(
        "password_hash = bcrypt.hashpw(password, bcrypt.gensalt())\n"
        "cursor.execute('INSERT INTO users (password_hash) VALUES (?)')\n"
    )

    assert result["findings"] == []


def test_does_not_flag_unrelated_sql_column_with_password_parameter() -> None:
    """A password variable must not make an unrelated SQL column a finding."""
    result = _detect(
        "password = request.form['password']\n"
        "cursor.execute('INSERT INTO users (email) VALUES (?)')\n"
    )

    assert result["findings"] == []


def test_does_not_flag_password_column_when_hash_variable_is_written() -> None:
    """Do not report a password column when the value expression is a known hash."""
    result = _detect(
        "password = request.form['password']\n"
        "secured_value = bcrypt.hashpw(password, bcrypt.gensalt())\n"
        "cursor.execute('INSERT INTO users (password) VALUES (secured_value)')\n"
    )

    assert result["findings"] == []


def test_does_not_report_comment_only_password_storage_example() -> None:
    """Ignore commented-out ORM code rather than reporting it as active storage."""
    result = _detect(
        "# user.password = password\n"
        "# db.add(user)\n"
        "password = request.form['password']\n"
    )

    assert result["findings"] == []


def test_does_not_return_source_or_password_values() -> None:
    """Never expose source snippets or literal credential values in findings."""
    secret = "never-return-this-secret-4812"
    result = _detect(
        f"password = '{secret}'\n"
        "user.password = password\n"
        "db.add(user)\n"
    )

    assert secret not in repr(result)
    assert "user.password = " not in repr(result)


def test_detects_raw_password_alias_assigned_to_model_field() -> None:
    """Track a simple raw-password variable alias to an ORM field."""
    result = _detect(
        "password = request.form['password']\n"
        "submitted_value = password\n"
        "user.password = submitted_value\n"
        "db.add(user)\n"
    )

    assert any(
        item["category"] == "plaintext_password_storage"
        for item in result["findings"]
    )


def test_rejects_empty_file_collection() -> None:
    """Require at least one validated source file."""
    with pytest.raises(ValueError, match="At least one"):
        detect_plaintext_password_storage([])


def test_caps_findings_and_marks_only_omitted_findings_truncated() -> None:
    """Bound the response and report truncation only when evidence is omitted."""
    source = "".join(
        "password = request.form['password']\n"
        "user.password = password\n"
        "db.add(user)\n"
        for _ in range(MAX_DETECTION_FINDINGS + 1)
    )
    result = _detect(source)

    assert len(result["findings"]) == MAX_DETECTION_FINDINGS
    assert result["findings_truncated"] is True


def test_exact_finding_limit_is_not_marked_truncated() -> None:
    """An exact-cap result is complete when no additional finding exists."""
    source = "".join(
        "password = request.form['password']\n"
        "user.password = password\n"
        "db.add(user)\n"
        for _ in range(MAX_DETECTION_FINDINGS)
    )
    result = _detect(source)

    assert len(result["findings"]) == MAX_DETECTION_FINDINGS
    assert result["findings_truncated"] is False


def test_detects_sql_update_of_password_column() -> None:
    """Recognize an UPDATE statement that writes a raw password variable."""
    result = _detect(
        "password = request.form['password']\\n"
        "cursor.execute('UPDATE users SET password = password')\\n"
    )

    assert any(
        item["category"] == "plaintext_password_storage"
        for item in result["findings"]
    )
