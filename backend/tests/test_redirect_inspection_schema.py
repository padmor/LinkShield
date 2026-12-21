"""Tests for the redirect inspection response models."""

import pytest
from pydantic import ValidationError

from app.schemas.redirect_inspection import (
    RedirectHop,
    RedirectInspectionResponse,
)


def test_redirect_hop_records_accepted_destination() -> None:
    """Represent a redirect whose destination passed security validation."""
    hop = RedirectHop(
        source_url="https://example.com/start",
        destination_url="https://example.org/next",
        status_code=302,
        destination_validation="accepted",
    )

    assert hop.status_code == 302
    assert hop.destination_validation == "accepted"
    assert hop.validation_reason is None


def test_redirect_hop_records_blocked_destination() -> None:
    """Keep blocked redirect evidence available for the security report."""
    hop = RedirectHop(
        source_url="https://example.com/",
        destination_url="http://127.0.0.1/admin",
        status_code=301,
        destination_validation="blocked",
        validation_reason="Private or non-public IP addresses are not allowed.",
    )

    assert hop.destination_validation == "blocked"
    assert "Private" in hop.validation_reason


def test_redirect_response_supports_loop_detection() -> None:
    """Expose a loop outcome without treating the chain as completed."""
    response = RedirectInspectionResponse(
        original_url="https://example.com/",
        redirects=[],
        redirect_count=0,
        status="loop_detected",
    )

    assert response.status == "loop_detected"
    assert response.final_url is None


def test_redirect_response_rejects_non_redirect_status_code() -> None:
    """Only HTTP 3xx responses can be represented as redirect hops."""
    with pytest.raises(ValidationError):
        RedirectHop(
            source_url="https://example.com/",
            destination_url="https://example.org/",
            status_code=200,
            destination_validation="accepted",
        )


def test_redirect_response_rejects_negative_redirect_count() -> None:
    """Keep redirect counts non-negative in API responses."""
    with pytest.raises(ValidationError):
        RedirectInspectionResponse(
            original_url="https://example.com/",
            redirect_count=-1,
            status="unavailable",
        )
