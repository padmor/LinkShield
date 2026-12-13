"""Request and response models for submitting URLs to LinkShield."""

from pydantic import BaseModel, Field


class URLSubmissionRequest(BaseModel):
    """Accept one URL from the public scanner without requiring an account."""

    # Bound input size to avoid accepting unnecessarily large request payloads.
    url: str = Field(min_length=1, max_length=2048)


class URLSubmissionResponse(BaseModel):
    """Return the safely normalized URL details for the next scan stage."""

    normalized_url: str
    scheme: str
    hostname: str
    port: int | None = None
    message: str = "URL accepted for security inspection."
