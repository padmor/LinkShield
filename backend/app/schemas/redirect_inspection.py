"""Response models for bounded, security-aware HTTP redirect inspection.

Redirect destinations are untrusted input. A later inspection service must
validate every destination before connecting and must never follow redirects
automatically through an unrestricted HTTP client.
"""

from typing import Literal

from pydantic import BaseModel, Field


class RedirectHop(BaseModel):
    """Describe one redirect response and the validation of its destination."""

    # Keep each hop visible so callers can understand where a URL attempted to go.
    source_url: str = Field(max_length=2048)
    destination_url: str = Field(max_length=2048)
    status_code: int = Field(ge=300, le=399)

    # A destination is accepted only after URL and public-address checks succeed.
    destination_validation: Literal["accepted", "blocked"]
    validation_reason: str | None = None


class RedirectInspectionResponse(BaseModel):
    """Return the bounded redirect chain and the reason inspection stopped."""

    # The initial URL is retained to tie the chain to the submitted scan target.
    original_url: str = Field(max_length=2048)
    final_url: str | None = Field(default=None, max_length=2048)

    # Each item represents a redirect observed and validated before the next hop.
    redirects: list[RedirectHop] = Field(default_factory=list)
    redirect_count: int = Field(ge=0)

    # Explicit outcomes prevent blocked or incomplete chains from appearing safe.
    status: Literal[
        "completed",
        "blocked",
        "loop_detected",
        "max_redirects_exceeded",
        "unavailable",
        "invalid_redirect",
    ]

    # The scanner reports observations only; it does not certify the destination.
    message: str = (
        "Redirect inspection reports observed navigation only. "
        "A completed chain does not guarantee that its destination is safe."
    )
