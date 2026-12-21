"""Response models for DNS-based domain inspection."""

from pydantic import BaseModel, Field


class DNSRecordResult(BaseModel):
    """Represent one DNS record lookup and its outcome."""

    status: str
    values: list[str] = Field(default_factory=list)
    ttl_seconds: int | None = None


class IPAssessment(BaseModel):
    """Describe whether a resolved IP address is globally routable."""

    address: str
    version: int
    is_global: bool
    classification: str


class DomainInspectionResponse(BaseModel):
    """Return DNS evidence without claiming that a domain is safe or malicious."""

    domain: str
    records: dict[str, DNSRecordResult]
    ip_assessment: list[IPAssessment] = Field(default_factory=list)
    message: str = "Domain DNS inspection completed. Findings are informational."
