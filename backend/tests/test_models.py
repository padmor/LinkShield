"""Unit tests for the scan-record schema and its privacy boundaries."""

from app.models import ScanRecord


def test_scan_record_has_only_expected_metadata_columns():
    """Ensure the table stores scan metadata rather than account credentials."""
    assert set(ScanRecord.__table__.columns.keys()) == {
        "id",
        "scan_type",
        "target",
        "status",
        "risk_score",
        "findings",
        "created_at",
        "completed_at",
    }


def test_scan_record_has_validation_constraints():
    """Keep scan types, states, and risk scores within the agreed domain."""
    constraint_names = {
        constraint.name for constraint in ScanRecord.__table__.constraints
    }

    assert "ck_scan_records_scan_type" in constraint_names
    assert "ck_scan_records_status" in constraint_names
    assert "ck_scan_records_risk_score" in constraint_names
