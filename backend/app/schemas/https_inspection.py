"""Response models for HTTPS and TLS certificate inspection.

These models describe connection and certificate evidence separately so a
failed TLS handshake does not get mistaken for a valid or invalid certificate.
"""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field


class TLSConnectionResult(BaseModel):
    """Describe the outcome and negotiated settings of an HTTPS connection."""

    # Keep connection outcomes explicit for callers and frontend result states.
    status: Literal["connected", "unavailable", "timeout", "blocked", "error"]
    protocol_version: str | None = None
    cipher_suite: str | None = None


class CertificateResult(BaseModel):
    """Summarize the peer certificate without storing its private material."""

    # A missing certificate is different from a certificate that failed checks.
    present: bool
    trusted: bool | None = None
    hostname_matches: bool | None = None
    valid_from: datetime | None = None
    expires_at: datetime | None = None
    days_until_expiry: int | None = None

    # Issuer and subject contain descriptive certificate metadata only.
    issuer: dict[str, str] = Field(default_factory=dict)
    subject: dict[str, str] = Field(default_factory=dict)

    # This field gives clients a concise result while detailed flags remain available.
    status: Literal[
        "valid",
        "expired",
        "not_yet_valid",
        "hostname_mismatch",
        "untrusted",
        "unavailable",
        "unknown",
    ] = "unknown"


class HTTPSInspectionResponse(BaseModel):
    """Return HTTPS and certificate findings for one validated hostname."""

    domain: str
    port: int = 443
    https_available: bool
    connection: TLSConnectionResult
    certificate: CertificateResult | None = None
    message: str = (
        "HTTPS inspection completed. Findings describe the observed TLS "
        "connection and certificate."
    )
