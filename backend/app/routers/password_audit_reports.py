"""API endpoint for generating password-audit security reports.

The endpoint analyzes validated uploads in memory and returns only bounded
finding metadata. Uploaded source and credential values are never returned.
"""

from fastapi import APIRouter, HTTPException, Request, status
from starlette.datastructures import UploadFile

from app.routers.password_audit_upload_helpers import (
    read_and_validate_password_audit_uploads,
)
from app.schemas.password_audit import MAX_FILES_PER_SUBMISSION
from app.schemas.password_audit_report import PasswordAuditReportResponse
from app.services.password_audit_reporting import generate_password_audit_report

router = APIRouter(prefix="/api/v1/scan", tags=["Password audit reporting"])


@router.post(
    "/password-audit/report",
    response_model=PasswordAuditReportResponse,
    status_code=status.HTTP_200_OK,
    # Manual multipart parsing requires an explicit schema for Swagger's file picker.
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
                                    "Source files to inspect (up to ten files)."
                                ),
                            }
                        },
                    }
                }
            },
        }
    },
)
async def create_password_audit_report(
    request: Request,
) -> PasswordAuditReportResponse:
    """Validate multipart source files and return their combined audit report."""
    # Apply the same parser-level file count and form-field limits as file uploads.
    async with request.form(
        max_files=MAX_FILES_PER_SUBMISSION,
        max_fields=0,
    ) as form:
        uploads = form.getlist("files")

        # Reject unexpected fields before any uploaded source reaches analysis.
        if len(uploads) != len(form) or not all(
            isinstance(item, UploadFile) for item in uploads
        ):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Submit source files using the 'files' field only.",
            )

        # The shared helper enforces per-file, aggregate, filename, and text limits.
        validated_files, _total_size_bytes = (
            await read_and_validate_password_audit_uploads(uploads)
        )

        # Analysis runs synchronously in memory; the report contains metadata only.
        return generate_password_audit_report(validated_files)
