"""FastAPI application entry point and basic health endpoints.

Feature-specific API routes are registered here while their implementation
remains separated into small, independently testable modules.
"""

from fastapi import FastAPI, HTTPException
from sqlalchemy import text

from app.database import get_engine
from app.routers.domain_inspection import router as domain_inspection_router
from app.routers.https_inspection import router as https_inspection_router
from app.routers.password_audit_reports import router as password_audit_reports_router
from app.routers.password_audit_uploads import router as password_audit_uploads_router
from app.routers.phishing_detection import router as phishing_detection_router
from app.routers.redirect_inspection import router as redirect_inspection_router
from app.routers.security_reporting import router as security_reporting_router
from app.routers.url_scans import router as url_scans_router

# Define API metadata shown in the interactive OpenAPI documentation.
app = FastAPI(
    title="LinkShield API",
    description="Public website and password-handling security scanner API.",
    version="0.1.0",
)

# Register the public URL, domain, HTTPS, phishing, reporting, redirect, and audit routes.
app.include_router(url_scans_router)
app.include_router(domain_inspection_router)
app.include_router(https_inspection_router)
app.include_router(phishing_detection_router)
app.include_router(security_reporting_router)
app.include_router(redirect_inspection_router)
app.include_router(password_audit_uploads_router)
app.include_router(password_audit_reports_router)


@app.get("/health", tags=["health"])
def health_check() -> dict[str, str]:
    """Confirm that the API process is running; this does not test PostgreSQL."""
    return {"status": "ok"}


@app.get("/health/database", tags=["health"])
def database_health_check() -> dict[str, str]:
    """Run a lightweight database query without exposing connection details."""
    try:
        # Open a short-lived connection and execute a read-only connectivity check.
        with get_engine().connect() as connection:
            connection.execute(text("SELECT 1"))
    except Exception as exc:
        # Keep credentials and provider error details out of the public HTTP response.
        raise HTTPException(
            status_code=503, detail="Database is not configured or unavailable"
        ) from exc

    return {"status": "ok", "database": "connected"}
