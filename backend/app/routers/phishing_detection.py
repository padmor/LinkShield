"""Public API endpoint for phishing-indicator inspection.

The route validates submitted URLs before passing them to the existing
phishing detection service. The service performs bounded DNS and TLS checks.
"""

from fastapi import APIRouter, HTTPException

from app.schemas.phishing_detection import PhishingDetectionResponse
from app.schemas.url_submission import URLSubmissionRequest
from app.services.phishing_detection import detect_phishing
from app.services.url_submission import normalize_submitted_url

router = APIRouter(prefix="/api/v1/scan", tags=["Phishing detection"])


@router.post("/phishing", response_model=PhishingDetectionResponse, status_code=200)
def inspect_submitted_url(
    request: URLSubmissionRequest,
) -> PhishingDetectionResponse:
    """Validate a submitted URL and return its explainable phishing assessment."""
    try:
        # Apply the same URL rules used by the other public scan endpoints.
        normalized = normalize_submitted_url(request.url)
    except HTTPException:
        # Preserve the established validation status and message for callers.
        raise

    # Pass only the normalized URL into the existing inspection service.
    result = detect_phishing(str(normalized["normalized_url"]))
    return PhishingDetectionResponse(**result)
