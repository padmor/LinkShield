"""Public API endpoint for combined URL security reports.

The route validates the submitted URL, runs the existing phishing inspection
once, and converts its findings into the established security report schema.
"""

from fastapi import APIRouter, HTTPException

from app.schemas.security_report import SecurityReportResponse
from app.schemas.url_submission import URLSubmissionRequest
from app.services.phishing_detection import detect_phishing
from app.services.security_reporting import build_security_report
from app.services.url_submission import normalize_submitted_url

router = APIRouter(prefix="/api/v1/scan", tags=["Security reporting"])


@router.post("/report", response_model=SecurityReportResponse, status_code=200)
def create_security_report(
    request: URLSubmissionRequest,
) -> SecurityReportResponse:
    """Validate a URL and return one combined security inspection report."""
    try:
        # Apply the shared URL validation before starting any inspection.
        normalized = normalize_submitted_url(request.url)
    except HTTPException:
        # Preserve the existing validation response for invalid destinations.
        raise

    # Run the established phishing inspection once; it performs bounded checks.
    phishing_result = detect_phishing(str(normalized["normalized_url"]))

    # Build the report from that result without repeating network inspections.
    return build_security_report(phishing_result)
