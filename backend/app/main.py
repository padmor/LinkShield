"""FastAPI application entry point and basic health endpoints."""

from fastapi import FastAPI, HTTPException
from sqlalchemy import text

from app.database import get_engine

app = FastAPI(
    title="LinkShield API",
    description="Public website and password-handling security scanner API.",
    version="0.1.0",
)


@app.get("/health", tags=["health"])
def health_check() -> dict[str, str]:
    """Confirm that the API process is running."""
    return {"status": "ok"}


@app.get("/health/database", tags=["health"])
def database_health_check() -> dict[str, str]:
    """Check PostgreSQL connectivity without exposing connection details."""
    try:
        with get_engine().connect() as connection:
            connection.execute(text("SELECT 1"))
    except Exception as exc:
        # Keep credentials and provider error details out of the HTTP response.
        raise HTTPException(
            status_code=503, detail="Database is not configured or unavailable"
        ) from exc
    return {"status": "ok", "database": "connected"}
