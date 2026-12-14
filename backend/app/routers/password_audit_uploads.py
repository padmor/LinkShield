"""Public API endpoint for validating password-audit source uploads.

Multipart parsing enforces the file-count boundary before the route receives
uploads. File bytes are then read with strict limits and validated in memory.
No source content is persisted, analyzed, returned, or logged by this endpoint.
"""

from fastapi import APIRouter, HTTPException, Request, status
from pydantic import ValidationError
from starlette.datastructures import UploadFile

from app.schemas.password_audit import (
    MAX_FILE_SIZE_BYTES,
    MAX_FILES_PER_SUBMISSION,
)
from app.schemas.password_audit_upload import (
    PasswordAuditUploadResponse,
    PasswordAuditUploadedFileResponse,
)
from app.services.password_audit_files import validate_password_audit_files

# The existing limits imply a maximum batch of ten one-megabyte files.
MAX_TOTAL_UPLOAD_SIZE_BYTES = MAX_FILE_SIZE_BYTES * MAX_FILES_PER_SUBMISSION
READ_CHUNK_SIZE_BYTES = 64 * 1024

router = APIRouter(prefix="/api/v1/scan", tags=["Password audit uploads"])


async def _read_limited_upload(upload: UploadFile, remaining_total: int) -> bytes:
    """Read one upload incrementally without exceeding per-file or batch limits."""
    content = bytearray()

    # Read at most one byte beyond a limit so oversize uploads are detected early.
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


async def _validate_upload_batch(
    files: list[UploadFile],
) -> PasswordAuditUploadResponse:
    """Validate bounded uploads and construct a metadata-only response."""
    if not files:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="At least one source file is required.",
        )

    file_contents: list[tuple[str, bytes]] = []
    total_size_bytes = 0

    # Read each upload incrementally and enforce the aggregate request budget.
    for upload in files:
        remaining_total = MAX_TOTAL_UPLOAD_SIZE_BYTES - total_size_bytes
        content = await _read_limited_upload(upload, remaining_total)
        total_size_bytes += len(content)
        file_contents.append((upload.filename or "", content))

    try:
        # Reuse the tested validator for names, extensions, bytes, and UTF-8.
        validated_files = validate_password_audit_files(file_contents)
    except (ValueError, ValidationError) as exc:
        # Avoid returning uploaded contents or internal validation details.
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="One or more uploaded files failed validation.",
        ) from exc

    # Only safe metadata leaves the request; decoded source text is not returned.
    return PasswordAuditUploadResponse(
        accepted_files=[
            PasswordAuditUploadedFileResponse(
                filename=item.metadata.filename,
                file_size_bytes=item.metadata.file_size_bytes,
            )
            for item in validated_files
        ],
        total_size_bytes=total_size_bytes,
    )


@router.post(
    "/password-audit/files",
    response_model=PasswordAuditUploadResponse,
    status_code=status.HTTP_200_OK,
)
async def upload_password_audit_files(request: Request) -> PasswordAuditUploadResponse:
    """Parse at most ten multipart files, validate them, and return metadata only."""
    # Starlette enforces max_files during parsing, before this endpoint receives files.
    async with request.form(
        max_files=MAX_FILES_PER_SUBMISSION,
        max_fields=0,
    ) as form:
        uploads = form.getlist("files")

        # Reject unexpected form values and fields with names other than "files".
        if len(uploads) != len(form) or not all(
            isinstance(item, UploadFile) for item in uploads
        ):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Submit source files using the 'files' field only.",
            )

        # FormData's context manager closes all spooled uploads after processing.
        return await _validate_upload_batch(uploads)
