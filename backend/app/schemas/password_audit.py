"""Validation models and upload limits for password-audit source files."""

from pathlib import PurePath

from pydantic import BaseModel, Field, field_validator, model_validator

# Keep the first upload milestone limited to small, readable source/config files.
MAX_FILE_SIZE_BYTES = 1_048_576
MAX_FILES_PER_SUBMISSION = 10

# Explicit allowlist prevents arbitrary documents and executable binaries.
ALLOWED_SOURCE_EXTENSIONS = frozenset(
    {
        ".py",
        ".js",
        ".ts",
        ".jsx",
        ".tsx",
        ".php",
        ".java",
        ".cs",
        ".go",
        ".rb",
        ".sql",
        ".yaml",
        ".yml",
        ".toml",
        ".ini",
    }
)


class PasswordAuditFileMetadata(BaseModel):
    """Describe one file without retaining its uploaded contents."""

    # Bound the filename and declared byte count before reading file contents.
    filename: str = Field(min_length=1, max_length=255)
    file_size_bytes: int = Field(gt=0, le=MAX_FILE_SIZE_BYTES)

    @field_validator("filename")
    @classmethod
    def validate_filename(cls, value: str) -> str:
        """Accept only a plain filename with an explicitly supported extension."""
        if value != PurePath(value).name or "/" in value or "\\" in value:
            raise ValueError("Filename must not contain directory paths.")

        if value in {".", ".."} or "\x00" in value:
            raise ValueError("Filename is invalid.")

        # Compare extensions without case sensitivity.
        if PurePath(value).suffix.lower() not in ALLOWED_SOURCE_EXTENSIONS:
            raise ValueError("File extension is not supported for password audits.")

        return value


class PasswordAuditSubmissionMetadata(BaseModel):
    """Validate the number and uniqueness of files in one audit submission."""

    # Require at least one file and cap the batch to keep processing predictable.
    files: list[PasswordAuditFileMetadata] = Field(
        min_length=1,
        max_length=MAX_FILES_PER_SUBMISSION,
    )

    @model_validator(mode="after")
    def validate_unique_filenames(self) -> "PasswordAuditSubmissionMetadata":
        """Prevent ambiguous duplicate filenames within one submission."""
        names = [item.filename.casefold() for item in self.files]
        if len(names) != len(set(names)):
            raise ValueError("Filenames must be unique within a submission.")

        return self
