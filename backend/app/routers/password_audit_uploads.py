"""Public API endpoint for validating password-audit source uploads.

Multipart parsing enforces the file-count boundary before the route receives
uploads. File bytes are then read with shared limits and validated in memory.
No source content is persisted, analyzed, returned, or logged by this endpoint.
"""

from fastapi import APIRouter, HTTPException, Request, status
from starlette.datastructures import UploadFile

from app.schemas.password_audit import MAX_FILES_PER_SUBMISSION
from app.schemas.password_audit_upload import (
    PasswordAuditUploadResponse,
    PasswordAuditUploadedFileResponse,
)
from app.routers.password_audit_upload_helpers import (
    read_and_validate_password_audit_uploads,
)

router = APIRouter(prefix="/api/v1/scan", tags=["Password audit uploads"])


@router.post(
    "/password-audit/files",
    response_model=PasswordAuditUploadResponse,
    status_code=status.HTTP_200_OK,
    # The route parses Request manually to enforce Starlette's max_files limit.
    # Document the multipart contract explicitly so Swagger renders file inputs.
    openapi_extra={
        "requestBody": {
            "required": True,
            "content": {
                "multipart/form-data": {
                    "schema": {
                        "type": "object",
                        "required": ["files"],
                        "properties": {
                            "files": {
                                "type": "array",
                                "items": {"type": "string", "format": "binary"},
                                "description": (
                                    "Source files to validate (up to ten files)."
                                ),
                            }
                        },
                    }
                }
            },
        }
    },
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

        # Close spooled uploads after validation and expose only safe metadata.
        validated_files, total_size_bytes = (
            await read_and_validate_password_audit_uploads(uploads)
        )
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
