"""Response models for the password-audit file upload endpoint."""

from pydantic import BaseModel, Field


class PasswordAuditUploadedFileResponse(BaseModel):
    """Expose accepted file metadata without returning uploaded source contents."""

    # Keep the response limited to safe descriptive metadata.
    filename: str = Field(min_length=1, max_length=255)
    file_size_bytes: int = Field(gt=0)


class PasswordAuditUploadResponse(BaseModel):
    """Summarize a validated in-memory upload batch."""

    # Return metadata only; source text remains inside the request lifecycle.
    accepted_files: list[PasswordAuditUploadedFileResponse] = Field(min_length=1)
    total_size_bytes: int = Field(gt=0)
