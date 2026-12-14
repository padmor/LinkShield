"""Public API endpoint for HTTPS and TLS certificate inspection.

The route validates the submitted URL with the existing URL rules, then
checks only the hostname on the standard HTTPS port (443).
"""

from fastapi import APIRouter, HTTPException

from app.schemas.https_inspection import HTTPSInspectionResponse
from app.schemas.url_submission import URLSubmissionRequest
from app.services.https_inspection import inspect_https
from app.services.url_submission import normalize_submitted_url

router = APIRouter(prefix="/api/v1/scan", tags=["HTTPS inspection"])


@router.post("/https", response_model=HTTPSInspectionResponse, status_code=200)
def inspect_submitted_https(
    request: URLSubmissionRequest,
) -> HTTPSInspectionResponse:
    """Validate a URL and inspect TLS for its normalized hostname."""
    try:
        # Reuse URL validation to reject malformed and non-public literal targets.
        normalized = normalize_submitted_url(request.url)
    except HTTPException:
        # Keep the same validation status and message used by URL submission.
        raise

    # The public endpoint always checks HTTPS on port 443; callers cannot choose ports.
    findings = inspect_https(str(normalized["hostname"]), port=443)
    return HTTPSInspectionResponse(**findings)
