"""Public API endpoint for submitting a URL for security inspection."""

from fastapi import APIRouter, HTTPException

from app.schemas.url_submission import URLSubmissionRequest, URLSubmissionResponse
from app.services.url_submission import normalize_submitted_url

router = APIRouter(prefix="/api/v1/scan", tags=["URL security"])


@router.post("/url", response_model=URLSubmissionResponse, status_code=202)
def submit_url(request: URLSubmissionRequest) -> URLSubmissionResponse:
    """Validate a submitted URL and return its normalized target.

    This first stage accepts the target only. It does not fetch the website,
    follow redirects, perform DNS lookups, or claim that the URL is safe.
    """
    try:
        normalized = normalize_submitted_url(request.url)
    except HTTPException:
        # Preserve deliberate validation errors for clear client feedback.
        raise

    return URLSubmissionResponse(**normalized)
