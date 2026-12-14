"""Focused tests for safe redirect-chain inspection."""

from fastapi import HTTPException

from app.services import redirect_inspection


def test_inspect_redirects_completes_safe_relative_redirect(monkeypatch) -> None:
    """Follow a validated relative redirect and report the final URL."""
    monkeypatch.setattr(
        redirect_inspection,
        "_resolve_public_addresses",
        lambda hostname: ["93.184.216.34"],
    )
    responses = iter([(302, "/next"), (200, None)])
    monkeypatch.setattr(
        redirect_inspection,
        "_request_redirect_response",
        lambda url, address: next(responses),
    )

    result = redirect_inspection.inspect_redirects("https://example.com/start")

    assert result["status"] == "completed"
    assert result["final_url"] == "https://example.com/next"
    assert result["redirect_count"] == 1
    assert result["redirects"][0]["destination_validation"] == "accepted"


def test_inspect_redirects_blocks_private_literal_destination(monkeypatch) -> None:
    """Never connect to a private IP supplied by a Location header."""
    monkeypatch.setattr(
        redirect_inspection,
        "_resolve_public_addresses",
        lambda hostname: ["93.184.216.34"],
    )
    monkeypatch.setattr(
        redirect_inspection,
        "_request_redirect_response",
        lambda url, address: (302, "http://127.0.0.1/admin"),
    )

    result = redirect_inspection.inspect_redirects("https://example.com/")

    assert result["status"] == "blocked"
    assert result["redirects"][0]["destination_validation"] == "blocked"
    assert "non-public" in result["redirects"][0]["validation_reason"].lower()


def test_inspect_redirects_blocks_non_public_dns_destination(monkeypatch) -> None:
    """Reject a redirect hostname when DNS returns a private address."""
    def resolve(hostname: str) -> list[str]:
        if hostname == "example.com":
            return ["93.184.216.34"]
        raise ValueError("DNS returned a private or non-public address.")

    monkeypatch.setattr(redirect_inspection, "_resolve_public_addresses", resolve)
    monkeypatch.setattr(
        redirect_inspection,
        "_request_redirect_response",
        lambda url, address: (302, "https://redirect.example/path"),
    )

    result = redirect_inspection.inspect_redirects("https://example.com/")

    assert result["status"] == "blocked"
    assert result["redirects"][0]["destination_validation"] == "blocked"


def test_inspect_redirects_detects_redirect_loop(monkeypatch) -> None:
    """Stop when a validated redirect points to an already visited URL."""
    monkeypatch.setattr(
        redirect_inspection,
        "_resolve_public_addresses",
        lambda hostname: ["93.184.216.34"],
    )
    monkeypatch.setattr(
        redirect_inspection,
        "_request_redirect_response",
        lambda url, address: (301, "https://example.com/"),
    )

    result = redirect_inspection.inspect_redirects("https://example.com/")

    assert result["status"] == "loop_detected"
    assert result["redirect_count"] == 1


def test_inspect_redirects_enforces_redirect_limit(monkeypatch) -> None:
    """Do not connect to a destination after the configured redirect limit."""
    monkeypatch.setattr(
        redirect_inspection,
        "_resolve_public_addresses",
        lambda hostname: ["93.184.216.34"],
    )
    responses = iter([(302, "/second"), (302, "/third")])
    requested_urls: list[str] = []

    def request(url: str, address: str) -> tuple[int, str | None]:
        requested_urls.append(url)
        return next(responses)

    monkeypatch.setattr(redirect_inspection, "_request_redirect_response", request)

    result = redirect_inspection.inspect_redirects(
        "https://example.com/first",
        max_redirects=1,
    )

    assert result["status"] == "max_redirects_exceeded"
    assert result["redirect_count"] == 2
    # The third URL was recorded but was never contacted.
    assert requested_urls == [
        "https://example.com/first",
        "https://example.com/second",
    ]


def test_inspect_redirects_blocks_non_standard_port(monkeypatch) -> None:
    """Do not turn the scanner into a general-purpose port checker."""
    request_called = False

    def request(url: str, address: str) -> tuple[int, str | None]:
        nonlocal request_called
        request_called = True
        return 200, None

    monkeypatch.setattr(
        redirect_inspection,
        "_resolve_public_addresses",
        lambda hostname: ["93.184.216.34"],
    )
    monkeypatch.setattr(redirect_inspection, "_request_redirect_response", request)

    result = redirect_inspection.inspect_redirects("https://example.com:8443/")

    assert result["status"] == "blocked"
    assert request_called is False


def test_inspect_redirects_rejects_invalid_redirect_limit() -> None:
    """Keep callers from expanding the hard redirect safety limit."""
    try:
        redirect_inspection.inspect_redirects(
            "https://example.com/",
            max_redirects=6,
        )
    except ValueError as exc:
        assert "between 1 and 5" in str(exc)
    else:
        raise AssertionError("An excessive redirect limit should be rejected.")
