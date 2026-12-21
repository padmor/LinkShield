"""Public API endpoint for bounded HTTP redirect inspection.

The route validates and normalizes the submitted URL before delegating to
the redirect service, which validates every destination before connecting.
"""

from fastapi import APIRouter, HTTPException

from app.schemas.redirect_inspection import RedirectInspectionResponse
from app.schemas.url_submission import URLSubmissionRequest
from app.services.redirect_inspection import inspect_redirects
from app.services.url_submission import normalize_submitted_url

router = APIRouter(prefix="/api/v1/scan", tags=["Redirect inspection"])


@router.post("/redirects", response_model=RedirectInspectionResponse, status_code=200)
def inspect_submitted_redirects(
    request: URLSubmissionRequest,
) -> RedirectInspectionResponse:
    """Validate a submitted URL and inspect its bounded redirect chain."""
    try:
        # Apply the shared URL policy before the redirect service performs network work.
        normalized = normalize_submitted_url(request.url)
    except HTTPException:
        # Preserve the same validation response used by the URL submission endpoint.
        raise

    # The service manually checks each hop and never follows redirects automatically.
    result = inspect_redirects(str(normalized["normalized_url"]))
    return RedirectInspectionResponse(**result)
