"""SQLAlchemy models for persisted LinkShield scan metadata.

Only scan metadata and findings belong in this table. Submitted passwords,
API keys, database credentials, and raw secrets must never be persisted.
"""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import CheckConstraint, DateTime, Integer, String, Text, func
from sqlalchemy.dialects.postgresql import JSONB, UUID as PostgreSQLUUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    """Base class shared by all SQLAlchemy models in the backend."""


class ScanRecord(Base):
    """Represent one scan request and its non-secret result metadata."""

    __tablename__ = "scan_records"

    # Database constraints protect the allowed values even if an API check is missed.
    __table_args__ = (
        CheckConstraint(
            "scan_type IN ('link', 'password_audit')",
            name="ck_scan_records_scan_type",
        ),
        CheckConstraint(
            "status IN ('pending', 'completed', 'failed')",
            name="ck_scan_records_status",
        ),
        CheckConstraint(
            "risk_score IS NULL OR (risk_score >= 0 AND risk_score <= 100)",
            name="ck_scan_records_risk_score",
        ),
    )

    # Generate a unique identifier in Python when a new record is created.
    id: Mapped[UUID] = mapped_column(
        PostgreSQLUUID(as_uuid=True), primary_key=True, default=uuid4
    )

    # Store the type and target of a scan, not any password submitted for inspection.
    scan_type: Mapped[str] = mapped_column(String(32), nullable=False)
    target: Mapped[str] = mapped_column(Text, nullable=False)

    # Track lifecycle and optional risk score for the scan.
    status: Mapped[str] = mapped_column(String(16), nullable=False, default="pending")
    risk_score: Mapped[int | None] = mapped_column(Integer, nullable=True)

    # JSONB stores structured findings; callers must ensure findings contain no secrets.
    findings: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)

    # Let PostgreSQL assign the creation timestamp consistently.
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    completed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
