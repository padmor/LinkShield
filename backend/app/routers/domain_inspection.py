"""Public API endpoint for DNS-based domain inspection."""

from fastapi import APIRouter, HTTPException

from app.schemas.domain_inspection import DomainInspectionResponse
from app.schemas.url_submission import URLSubmissionRequest
from app.services.domain_inspection import inspect_domain
from app.services.url_submission import normalize_submitted_url

router = APIRouter(prefix="/api/v1/scan", tags=["Domain inspection"])


@router.post("/domain", response_model=DomainInspectionResponse, status_code=200)
def inspect_submitted_domain(
    request: URLSubmissionRequest,
) -> DomainInspectionResponse:
    """Validate the submitted URL, then inspect DNS records for its hostname."""
    try:
        # Reuse the existing URL validation to reject local and malformed targets.
        normalized = normalize_submitted_url(request.url)
    except HTTPException:
        # Preserve the established URL validation response for invalid input.
        raise

    # DNS inspection is passive: it does not fetch the website or connect to IPs.
    findings = inspect_domain(str(normalized["hostname"]))
    return DomainInspectionResponse(**findings)
