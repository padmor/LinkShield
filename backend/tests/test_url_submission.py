"""Tests for URL submission validation and normalization."""

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from app.main import app
from app.services.url_submission import normalize_submitted_url

client = TestClient(app)


@pytest.mark.parametrize(
    ("submitted", "expected"),
    [
        ("HTTPS://Example.COM:443", "https://example.com/"),
        ("http://example.com:80/path", "http://example.com/path"),
        ("https://example.com/a?b=1#section", "https://example.com/a?b=1#section"),
    ],
)
def test_normalizes_valid_urls(submitted: str, expected: str) -> None:
    """Normalize scheme/host casing and remove default ports."""
    assert normalize_submitted_url(submitted)["normalized_url"] == expected


@pytest.mark.parametrize(
    "submitted",
    [
        "ftp://example.com",
        "javascript:alert(1)",
        "http://localhost",
        "http://service.local",
        "http://service.internal",
        "http://127.0.0.1",
        "http://10.0.0.5",
        "http://192.168.1.10",
        "http://[::1]",
        "http://user:secret@example.com",
        "https://example.com:99999",
        "https://not a domain",
        "https://example",
    ],
)
def test_rejects_unsupported_or_unsafe_urls(submitted: str) -> None:
    """Reject non-web schemes, local targets, credentials, and malformed hosts."""
    with pytest.raises(HTTPException) as error:
        normalize_submitted_url(submitted)

    assert error.value.status_code == 422


def test_submission_endpoint_accepts_valid_url() -> None:
    """Expose URL validation through the public POST endpoint."""
    response = client.post("/api/v1/scan/url", json={"url": "https://example.com"})
    assert response.status_code == 202
    assert response.json()["normalized_url"] == "https://example.com/"


def test_submission_endpoint_rejects_private_ip() -> None:
    """Do not accept private IP targets through the public API."""
    response = client.post("/api/v1/scan/url", json={"url": "http://192.168.1.1"})
    assert response.status_code == 422
