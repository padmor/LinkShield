"""Shared bounded upload handling for password-audit API routes.

This module keeps multipart limits and source validation consistent across the
metadata-only upload endpoint and the report-generation endpoint.
"""

from fastapi import HTTPException, status
from pydantic import ValidationError
from starlette.datastructures import UploadFile

from app.schemas.password_audit import (
    MAX_FILE_SIZE_BYTES,
    MAX_FILES_PER_SUBMISSION,
)
from app.services.password_audit_files import (
    ValidatedPasswordAuditFile,
    validate_password_audit_files,
)

# The existing per-file and file-count limits cap one batch at ten megabytes.
MAX_TOTAL_UPLOAD_SIZE_BYTES = MAX_FILE_SIZE_BYTES * MAX_FILES_PER_SUBMISSION
READ_CHUNK_SIZE_BYTES = 64 * 1024


async def _read_limited_upload(upload: UploadFile, remaining_total: int) -> bytes:
    """Read one upload incrementally without crossing file or batch limits."""
    content = bytearray()

    # Read at most one byte beyond a limit so oversize input is detected early.
    while True:
        per_file_remaining = MAX_FILE_SIZE_BYTES - len(content)
        total_remaining = remaining_total - len(content)

        if per_file_remaining < 0 or total_remaining < 0:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail="The upload exceeds the configured size limit.",
            )

        read_size = min(
            READ_CHUNK_SIZE_BYTES,
            per_file_remaining + 1,
            total_remaining + 1,
        )
        chunk = await upload.read(read_size)

        if not chunk:
            break

        content.extend(chunk)

        if len(content) > MAX_FILE_SIZE_BYTES:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail="An uploaded file exceeds the 1 MB limit.",
            )

        if len(content) > remaining_total:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail="The upload batch exceeds the 10 MB limit.",
            )

    return bytes(content)


async def read_and_validate_password_audit_uploads(
    uploads: list[UploadFile],
) -> tuple[list[ValidatedPasswordAuditFile], int]:
    """Return validated in-memory files and total bytes, never source in a response."""
    if not uploads:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="At least one source file is required.",
        )

    file_contents: list[tuple[str, bytes]] = []
    total_size_bytes = 0

    # Enforce the aggregate budget while reading each file in bounded chunks.
    for upload in uploads:
        remaining_total = MAX_TOTAL_UPLOAD_SIZE_BYTES - total_size_bytes
        content = await _read_limited_upload(upload, remaining_total)
        total_size_bytes += len(content)
        file_contents.append((upload.filename or "", content))

    try:
        # Reuse the same filename, extension, duplicate, and UTF-8 validation.
        validated_files = validate_password_audit_files(file_contents)
    except (ValueError, ValidationError) as exc:
        # Keep internal validation details and uploaded source out of HTTP errors.
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="One or more uploaded files failed validation.",
        ) from exc

    return validated_files, total_size_bytes
