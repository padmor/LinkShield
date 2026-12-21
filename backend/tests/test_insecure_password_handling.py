"""Focused tests for insecure password-handling pattern identification."""

import pytest

from app.services.insecure_password_handling import (
    MAX_INSECURE_HANDLING_FINDINGS,
    identify_insecure_password_handling,
)
from app.services.password_audit_files import validate_password_audit_files


def _identify(source: str) -> dict[str, object]:
    """Validate a source fixture before passing it to the analysis service."""
    files = validate_password_audit_files([("sample.py", source.encode("utf-8"))])
    return identify_insecure_password_handling(files)


def test_detects_fast_hash_used_with_password() -> None:
    """Flag fast general-purpose hashing when the input is a password."""
    result = _identify(
        "password = request.form['password']\n"
        "digest = hashlib.sha256(password.encode()).hexdigest()\n"
    )

    findings = result["findings"]
    assert len(findings) == 1
    assert findings[0]["category"] == "weak_password_hash"
    assert findings[0]["severity"] == "high"
    assert findings[0]["line_number"] == 2


def test_tracks_simple_raw_password_aliases() -> None:
    """Follow a simple alias before identifying a fast hash call."""
    result = _identify(
        "password = request.form['password']\n"
        "submitted_secret = password\n"
        "digest = hashlib.sha1(submitted_secret.encode()).hexdigest()\n"
    )

    assert any(
        item["category"] == "weak_password_hash"
        for item in result["findings"]
    )


def test_does_not_flag_fast_hash_without_password_reference() -> None:
    """Avoid classifying unrelated uses of general-purpose hashes."""
    result = _identify("checksum = hashlib.sha256(file_bytes).hexdigest()\n")

    assert result["findings"] == []


def test_does_not_flag_recognized_password_hashing_api() -> None:
    """Do not report a dedicated password-hashing API as a fast hash."""
    result = _identify(
        "password = request.form['password']\n"
        "password_hash = bcrypt.hashpw(password, salt)\n"
    )

    assert result["findings"] == []


def test_detects_explicit_empty_salt_in_password_kdf() -> None:
    """Flag a PBKDF2 call that explicitly supplies an empty salt."""
    result = _identify(
        "password = request.form['password']\n"
        "derived = hashlib.pbkdf2_hmac('sha256', password, b'', 100000)\n"
    )

    assert any(
        item["category"] == "empty_password_hash_salt"
        for item in result["findings"]
    )


def test_does_not_flag_nonempty_password_kdf_salt() -> None:
    """Do not flag a KDF call that supplies a nonempty salt variable."""
    result = _identify(
        "password = request.form['password']\n"
        "derived = hashlib.pbkdf2_hmac('sha256', password, salt, 100000)\n"
    )

    assert not any(
        item["category"] == "empty_password_hash_salt"
        for item in result["findings"]
    )


def test_detects_reversible_encryption_of_password() -> None:
    """Flag an encryption call that directly references a password."""
    result = _identify(
        "password = request.form['password']\n"
        "encrypted = cipher.encrypt(password.encode())\n"
    )

    assert any(
        item["category"] == "reversible_password_encryption"
        for item in result["findings"]
    )


def test_detects_password_written_to_logging_output() -> None:
    """Flag password references passed to common logging/output functions."""
    result = _identify(
        "password = request.form['password']\n"
        "logger.info('Submitted password: %s', password)\n"
    )

    assert any(
        item["category"] == "password_logging"
        for item in result["findings"]
    )


def test_detects_hardcoded_password_literal_without_returning_value() -> None:
    """Report a hardcoded password assignment without exposing its literal."""
    secret = "do-not-return-this-secret-7219"
    result = _identify(f"password = '{secret}'\n")

    assert any(
        item["category"] == "hardcoded_password"
        for item in result["findings"]
    )
    assert secret not in repr(result)


def test_ignores_comment_only_examples() -> None:
    """Do not report insecure examples that appear only in comments."""
    result = _identify(
        "# password = 'commented-out-secret'\n"
        "# digest = hashlib.md5(password)\n"
        "# logger.info(password)\n"
    )

    assert result["findings"] == []


def test_does_not_return_source_lines_or_credential_values() -> None:
    """Keep raw source and literal credentials out of finding metadata."""
    secret = "never-expose-this-password-3491"
    source = (
        f"password = '{secret}'\n"
        "logger.info(password)\n"
    )
    result = _identify(source)

    assert secret not in repr(result)
    assert "logger.info(password)" not in repr(result)
    assert all(
        set(item) == {
            "filename",
            "line_number",
            "category",
            "severity",
            "description",
        }
        for item in result["findings"]
    )


def test_rejects_empty_file_collection() -> None:
    """Require at least one validated source file."""
    with pytest.raises(ValueError, match="At least one"):
        identify_insecure_password_handling([])


def test_caps_findings_and_reports_actual_truncation() -> None:
    """Stop at the finding limit and mark omitted findings as truncated."""
    source = "".join(
        "password = 'example-secret'\n"
        for _ in range(MAX_INSECURE_HANDLING_FINDINGS + 1)
    )
    result = _identify(source)

    assert len(result["findings"]) == MAX_INSECURE_HANDLING_FINDINGS
    assert result["findings_truncated"] is True


def test_exact_finding_limit_is_not_marked_truncated() -> None:
    """Do not mark an exact-cap result as truncated when no finding is omitted."""
    source = "".join(
        "password = 'example-secret'\n"
        for _ in range(MAX_INSECURE_HANDLING_FINDINGS)
    )
    result = _identify(source)

    assert len(result["findings"]) == MAX_INSECURE_HANDLING_FINDINGS
    assert result["findings_truncated"] is False
