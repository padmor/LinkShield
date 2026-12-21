"""Validate uploaded password-audit source files without storing them.

The service accepts filename/byte-content pairs, enforces the existing metadata
rules against actual bytes, and returns decoded text for the next in-memory
analysis stage. It does not write files or log their contents.
"""

from dataclasses import dataclass
from typing import Sequence

from app.schemas.password_audit import (
    MAX_FILES_PER_SUBMISSION,
    PasswordAuditFileMetadata,
    PasswordAuditSubmissionMetadata,
)


@dataclass(frozen=True)
class ValidatedPasswordAuditFile:
    """Hold validated metadata and decoded text only for the current request."""

    metadata: PasswordAuditFileMetadata
    text_content: str


def _decode_source_text(content: bytes, filename: str) -> str:
    """Decode UTF-8 source text and reject common binary/control-byte signals."""
    if not isinstance(content, bytes):
        raise ValueError(f"{filename}: file content must be bytes.")

    # A NUL byte is a strong indicator that the upload is binary, not source text.
    if b"\x00" in content:
        raise ValueError(f"{filename}: binary files are not accepted.")

    try:
        decoded = content.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ValueError(f"{filename}: file must contain valid UTF-8 text.") from exc

    # Permit normal source-file whitespace while rejecting other control characters.
    if any(
        (ord(character) < 32 and character not in "\t\n\r\f")
        or ord(character) == 127
        for character in decoded
    ):
        raise ValueError(f"{filename}: binary or unsupported control characters detected.")

    return decoded


def validate_password_audit_files(
    files: Sequence[tuple[str, bytes]],
) -> list[ValidatedPasswordAuditFile]:
    """Validate a complete batch and return decoded files without persisting them."""
    if not files:
        raise ValueError("At least one source file is required.")

    if len(files) > MAX_FILES_PER_SUBMISSION:
        raise ValueError(
            f"No more than {MAX_FILES_PER_SUBMISSION} files may be submitted."
        )

    validated_files: list[ValidatedPasswordAuditFile] = []
    metadata_items: list[PasswordAuditFileMetadata] = []

    # Validate actual byte lengths and content before passing text to analysis.
    for filename, content in files:
        if not isinstance(content, bytes):
            raise ValueError(f"{filename}: file content must be bytes.")

        metadata = PasswordAuditFileMetadata(
            filename=filename,
            file_size_bytes=len(content),
        )
        text_content = _decode_source_text(content, filename)

        metadata_items.append(metadata)
        validated_files.append(
            ValidatedPasswordAuditFile(
                metadata=metadata,
                text_content=text_content,
            )
        )

    # Reuse batch validation for duplicate names and submission constraints.
    PasswordAuditSubmissionMetadata(files=metadata_items)

    return validated_files
