"""Tests for password-audit file metadata validation."""

import pytest
from pydantic import ValidationError

from app.schemas.password_audit import (
    ALLOWED_SOURCE_EXTENSIONS,
    MAX_FILE_SIZE_BYTES,
    MAX_FILES_PER_SUBMISSION,
    PasswordAuditFileMetadata,
    PasswordAuditSubmissionMetadata,
)


@pytest.mark.parametrize("extension", sorted(ALLOWED_SOURCE_EXTENSIONS))
def test_accepts_supported_source_extensions(extension: str) -> None:
    """Allow every source/config extension in the explicit allowlist."""
    metadata = PasswordAuditFileMetadata(
        filename=f"application{extension}",
        file_size_bytes=128,
    )

    assert metadata.filename == f"application{extension}"


def test_accepts_uppercase_extension() -> None:
    """Treat extension casing consistently across operating systems."""
    metadata = PasswordAuditFileMetadata(
        filename="APPLICATION.PY",
        file_size_bytes=128,
    )

    assert metadata.filename == "APPLICATION.PY"


@pytest.mark.parametrize(
    "filename",
    [
        "notes.txt",
        "archive.zip",
        "image.png",
        "program.exe",
        "Dockerfile",
    ],
)
def test_rejects_unsupported_extensions(filename: str) -> None:
    """Reject documents, archives, binaries, and files without an allowed suffix."""
    with pytest.raises(ValidationError):
        PasswordAuditFileMetadata(filename=filename, file_size_bytes=128)


@pytest.mark.parametrize(
    "filename",
    [
        "../app.py",
        "folder/app.py",
        r"folder\\app.py",
        "",
    ],
)
def test_rejects_path_like_or_empty_filenames(filename: str) -> None:
    """Do not allow client-supplied directory paths in file metadata."""
    with pytest.raises(ValidationError):
        PasswordAuditFileMetadata(filename=filename, file_size_bytes=128)


def test_rejects_empty_or_oversized_files() -> None:
    """Enforce a positive file size and the one-megabyte per-file limit."""
    for size in (0, MAX_FILE_SIZE_BYTES + 1):
        with pytest.raises(ValidationError):
            PasswordAuditFileMetadata(filename="app.py", file_size_bytes=size)


def test_accepts_file_at_maximum_size() -> None:
    """Allow a source file exactly at the configured size boundary."""
    metadata = PasswordAuditFileMetadata(
        filename="app.py",
        file_size_bytes=MAX_FILE_SIZE_BYTES,
    )

    assert metadata.file_size_bytes == MAX_FILE_SIZE_BYTES


def test_rejects_empty_submission() -> None:
    """Require at least one file for an audit submission."""
    with pytest.raises(ValidationError):
        PasswordAuditSubmissionMetadata(files=[])


def test_rejects_more_than_maximum_files() -> None:
    """Limit one submission to the configured maximum number of files."""
    files = [
        PasswordAuditFileMetadata(
            filename=f"module_{index}.py",
            file_size_bytes=128,
        )
        for index in range(MAX_FILES_PER_SUBMISSION + 1)
    ]

    with pytest.raises(ValidationError):
        PasswordAuditSubmissionMetadata(files=files)


def test_accepts_submission_with_unique_filenames() -> None:
    """Accept a batch when every filename is unique."""
    submission = PasswordAuditSubmissionMetadata(
        files=[
            PasswordAuditFileMetadata(filename="app.py", file_size_bytes=128),
            PasswordAuditFileMetadata(filename="queries.sql", file_size_bytes=256),
        ]
    )

    assert len(submission.files) == 2


def test_rejects_duplicate_filenames_case_insensitively() -> None:
    """Avoid duplicate names that differ only by letter casing."""
    with pytest.raises(ValidationError):
        PasswordAuditSubmissionMetadata(
            files=[
                PasswordAuditFileMetadata(filename="App.py", file_size_bytes=128),
                PasswordAuditFileMetadata(filename="app.PY", file_size_bytes=128),
            ]
        )
