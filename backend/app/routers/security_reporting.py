"""Public API endpoint for combined and persisted URL security reports."""

from datetime import UTC, datetime
from uuid import uuid4
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import ScanRecord
from app.schemas.security_report import SecurityReportResponse
from app.schemas.url_submission import URLSubmissionRequest
from app.services.phishing_detection import detect_phishing
from app.services.security_reporting import build_security_report
from app.services.url_submission import normalize_submitted_url

router = APIRouter(prefix="/api/v1/scan", tags=["Security reporting"])


def _safe_scan_target(url: str) -> str:
    """Persist only the origin; URL paths and query strings may contain secrets."""
    parsed = urlsplit(url)
    return f"{parsed.scheme}://{parsed.netloc}"


@router.post("/report", response_model=SecurityReportResponse, status_code=200)
def create_security_report(
    request: URLSubmissionRequest,
    db: Session = Depends(get_db),
) -> SecurityReportResponse:
    """Inspect a URL once, then save the exact report returned to the client."""
    try:
        normalized = normalize_submitted_url(request.url)
    except HTTPException:
        raise

    phishing_result = detect_phishing(str(normalized["normalized_url"]))
    report = build_security_report(phishing_result)

    # Existing scan_records columns store the score and the complete non-secret report.
    record = ScanRecord(
        id=uuid4(),
        scan_type="link",
        target=_safe_scan_target(report.url),
        status="completed",
        risk_score=report.risk_score,
        findings=report.model_dump(mode="json", exclude={"url", "scan_id"}),
        completed_at=datetime.now(UTC),
    )

    try:
        db.add(record)
        db.commit()
        report.scan_id = record.id
    except SQLAlchemyError as exc:
        db.rollback()
        # Never return an unsaved score as though it were synchronized.
        raise HTTPException(
            status_code=503,
            detail="The scan completed, but its report could not be saved. Please try again.",
        ) from exc

    return report
