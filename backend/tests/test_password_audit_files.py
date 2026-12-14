"""Focused tests for in-memory password-audit file validation."""

import pytest
from pydantic import ValidationError

from app.schemas.password_audit import (
    MAX_FILE_SIZE_BYTES,
    MAX_FILES_PER_SUBMISSION,
)
from app.services.password_audit_files import validate_password_audit_files


def test_accepts_valid_utf8_source_files() -> None:
    """Return decoded source text alongside validated file metadata."""
    result = validate_password_audit_files(
        [
            ("app.py", b"password_hash = hash_password(password)\\n"),
            ("queries.sql", "SELECT * FROM users; -- café".encode("utf-8")),
        ]
    )

    assert len(result) == 2
    assert result[0].metadata.filename == "app.py"
    assert result[0].metadata.file_size_bytes == len(
        b"password_hash = hash_password(password)\\n"
    )
    assert result[0].text_content.endswith("\\n")
    assert "café" in result[1].text_content


def test_accepts_file_at_exact_size_limit() -> None:
    """Accept a UTF-8 source file whose actual byte count equals the limit."""
    content = b"a" * MAX_FILE_SIZE_BYTES

    result = validate_password_audit_files([("large.py", content)])

    assert result[0].metadata.file_size_bytes == MAX_FILE_SIZE_BYTES
    assert len(result[0].text_content) == MAX_FILE_SIZE_BYTES


def test_rejects_file_over_actual_byte_limit() -> None:
    """Enforce the size limit using actual bytes, not client-declared metadata."""
    content = b"a" * (MAX_FILE_SIZE_BYTES + 1)

    with pytest.raises(ValidationError):
        validate_password_audit_files([("large.py", content)])


@pytest.mark.parametrize(
    "filename",
    ["notes.txt", "../app.py", "folder/app.py", r"folder\\app.py"],
)
def test_rejects_unsupported_or_path_like_filenames(filename: str) -> None:
    """Reuse the schema's extension allowlist and safe filename validation."""
    with pytest.raises(ValidationError):
        validate_password_audit_files([(filename, b"print('safe')")])


@pytest.mark.parametrize(
    "content",
    [
        b"\\x00binary\\x00content",
        b"invalid utf-8: \\xff",
        b"source\\x01control",
        b"source\\x7fcontrol",
    ],
)
def test_rejects_binary_or_invalid_text_content(content: bytes) -> None:
    """Reject NUL bytes, undecodable bytes, and unsupported control characters."""
    with pytest.raises(ValueError):
        validate_password_audit_files([("app.py", content)])


def test_rejects_empty_file_content() -> None:
    """Do not accept empty files because the metadata schema requires positive size."""
    with pytest.raises(ValidationError):
        validate_password_audit_files([("empty.py", b"")])


def test_rejects_empty_batch() -> None:
    """Require at least one source file in each validation request."""
    with pytest.raises(ValueError, match="At least one"):
        validate_password_audit_files([])


def test_rejects_more_than_maximum_files() -> None:
    """Enforce the batch limit before decoding individual file contents."""
    files = [
        (f"module_{index}.py", b"pass")
        for index in range(MAX_FILES_PER_SUBMISSION + 1)
    ]

    with pytest.raises(ValueError, match="No more than"):
        validate_password_audit_files(files)


def test_rejects_duplicate_filenames_case_insensitively() -> None:
    """Reuse submission metadata validation to reject duplicate file names."""
    with pytest.raises(ValidationError):
        validate_password_audit_files(
            [
                ("App.py", b"first = True"),
                ("app.PY", b"second = True"),
            ]
        )


def test_rejects_non_bytes_file_content() -> None:
    """Require raw bytes from the upload layer before decoding."""
    with pytest.raises(ValueError, match="must be bytes"):
        validate_password_audit_files([("app.py", "print('not bytes')")])  # type: ignore[list-item]
