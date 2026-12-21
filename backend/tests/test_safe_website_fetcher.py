"""Deterministic security tests for the safe website fetcher."""

import gzip
import pytest
import ssl

from app.services import safe_website_fetcher as fetcher


def test_public_ip_classification_rejects_private_and_accepts_global():
    """The address classifier distinguishes public from local destinations."""
    assert fetcher._is_public_address("93.184.216.34") is True
    assert fetcher._is_public_address("10.0.0.8") is False
    assert fetcher._is_public_address("127.0.0.1") is False
    assert fetcher._is_public_address("169.254.1.1") is False
    assert fetcher._is_public_address("::ffff:10.0.0.8") is False


def test_dns_resolution_fails_closed_when_any_answer_is_private(monkeypatch):
    """A mixed public/private DNS response must never be used."""
    class FakeResolver:
        def __init__(self, *args, **kwargs):
            # Match dnspython's Resolver constructor used by production code.
            pass

        timeout = 0

        def resolve(self, hostname, record_type, **kwargs):
            if record_type == "A":
                return ["93.184.216.34", "192.168.1.20"]
            raise fetcher.dns.resolver.NoAnswer

    monkeypatch.setattr(fetcher.dns.resolver, "Resolver", FakeResolver)
    with pytest.raises(fetcher.SafeFetchError, match="private or non-public"):
        fetcher._resolve_public_addresses("example.com")


def test_dns_resolution_returns_only_validated_addresses(monkeypatch):
    """Public DNS answers are normalized and deduplicated."""
    class FakeResolver:
        def __init__(self, *args, **kwargs):
            # Match dnspython's Resolver constructor used by production code.
            pass

        timeout = 0

        def resolve(self, hostname, record_type, **kwargs):
            return ["93.184.216.34"] if record_type == "A" else []

    monkeypatch.setattr(fetcher.dns.resolver, "Resolver", FakeResolver)
    assert fetcher._resolve_public_addresses("example.com") == ["93.184.216.34"]


def test_nonstandard_ports_are_rejected():
    """The fetcher cannot be used as a general-purpose port scanner."""
    with pytest.raises(fetcher.SafeFetchError, match="standard"):
        fetcher._validated_target("https://example.com:8443/")


def test_redirect_to_private_address_is_rejected_before_second_request(monkeypatch):
    """A redirect to a private address is rejected before any second request."""
    calls = []

    def fake_request(url):
        calls.append(url)
        if len(calls) == 1:
            return 302, "text/html", "http://127.0.0.1/admin", b""
        pytest.fail("A private redirect must never be requested.")

    monkeypatch.setattr(fetcher, "_request_once", fake_request)
    with pytest.raises(fetcher.SafeFetchError, match="redirect destination"):
        fetcher.fetch_public_html("https://example.com/")
    assert len(calls) == 1


def test_redirect_loop_is_rejected(monkeypatch):
    """Repeated normalized destinations are stopped before another request."""
    calls = []

    def fake_request(url):
        calls.append(url)
        return 302, "text/html", "https://example.com/", b""

    monkeypatch.setattr(fetcher, "_request_once", fake_request)
    with pytest.raises(fetcher.SafeFetchError, match="loop"):
        fetcher.fetch_public_html("https://example.com/")
    assert len(calls) == 1


def test_html_body_is_limited(monkeypatch):
    """The response reader requests at most one byte beyond the configured cap."""
    class FakeResponse:
        status = 200

        def getheader(self, name, default=None):
            return {
                "Content-Type": "text/html; charset=utf-8",
                "Content-Length": None,
                "Content-Encoding": "identity",
            }.get(name, default)

        def read(self, amount):
            assert amount == fetcher._MAX_RESPONSE_BYTES + 1
            return b"x" * amount

    class FakeConnection:
        def __init__(self, *args, **kwargs):
            pass

        def request(self, *args, **kwargs):
            pass

        def getresponse(self):
            return FakeResponse()

        def close(self):
            pass

    monkeypatch.setattr(fetcher, "_resolve_public_addresses", lambda host: ["93.184.216.34"])
    monkeypatch.setattr(fetcher, "_PinnedHTTPSConnection", FakeConnection)
    with pytest.raises(fetcher.SafeFetchError, match="size limit"):
        fetcher._request_once("https://example.com/")


def test_non_html_response_is_rejected(monkeypatch):
    """The fetcher returns only HTML suitable for the next inspection module."""
    class FakeResponse:
        status = 200

        def getheader(self, name, default=None):
            return "application/pdf" if name == "Content-Type" else default

    class FakeConnection:
        def __init__(self, *args, **kwargs):
            pass

        def request(self, *args, **kwargs):
            pass

        def getresponse(self):
            return FakeResponse()

        def close(self):
            pass

    monkeypatch.setattr(fetcher, "_resolve_public_addresses", lambda host: ["93.184.216.34"])
    monkeypatch.setattr(fetcher, "_PinnedHTTPSConnection", FakeConnection)
    with pytest.raises(fetcher.SafeFetchError, match="HTML"):
        fetcher._request_once("https://example.com/")


def test_fetch_result_contains_html_and_redirect_chain(monkeypatch):
    """Successful fetches expose only the bounded final HTML and redirect path."""
    responses = iter([
        (301, "text/html", "/home", b""),
        (200, "text/html", None, b"<title>Example</title>"),
    ])
    monkeypatch.setattr(fetcher, "_request_once", lambda url: next(responses))
    result = fetcher.fetch_public_html("https://example.com/")

    assert result.status_code == 200
    assert result.final_url == "https://example.com/home"
    assert result.redirect_chain == ("https://example.com/home",)
    assert result.html == "<title>Example</title>"


def test_connection_and_read_timeouts_are_finite():
    """Network operations always use explicit finite timeout values."""
    assert fetcher._CONNECT_TIMEOUT_SECONDS > 0
    assert fetcher._READ_TIMEOUT_SECONDS > 0



def test_dns_lookup_failure_has_a_specific_reason(monkeypatch):
    """A failed public DNS lookup is distinguishable from other fetch failures."""
    class FakeResolver:
        def __init__(self, *args, **kwargs):
            pass

        timeout = 0

        def resolve(self, hostname, record_type, **kwargs):
            raise fetcher.dns.resolver.NXDOMAIN

    monkeypatch.setattr(fetcher.dns.resolver, "Resolver", FakeResolver)

    with pytest.raises(fetcher.SafeFetchError) as error:
        fetcher._resolve_public_addresses("missing.example")

    assert error.value.reason == "dns_lookup_failed"


def test_connection_timeout_has_a_specific_reason(monkeypatch):
    """A slow website is reported as a timeout, not as a dangerous website."""
    class FakeConnection:
        def __init__(self, *args, **kwargs):
            pass

        def request(self, *args, **kwargs):
            raise TimeoutError("private timeout detail")

        def close(self):
            pass

    monkeypatch.setattr(
        fetcher, "_resolve_public_addresses", lambda hostname: ["93.184.216.34"]
    )
    monkeypatch.setattr(fetcher, "_PinnedHTTPSConnection", FakeConnection)

    with pytest.raises(fetcher.SafeFetchError) as error:
        fetcher._request_once("https://example.com/")

    assert error.value.reason == "connection_timeout"


def test_tls_failure_has_a_specific_reason(monkeypatch):
    """A secure connection failure is kept separate from an ordinary timeout."""
    class FakeConnection:
        def __init__(self, *args, **kwargs):
            pass

        def request(self, *args, **kwargs):
            raise ssl.SSLError("private certificate detail")

        def close(self):
            pass

    monkeypatch.setattr(
        fetcher, "_resolve_public_addresses", lambda hostname: ["93.184.216.34"]
    )
    monkeypatch.setattr(fetcher, "_PinnedHTTPSConnection", FakeConnection)

    with pytest.raises(fetcher.SafeFetchError) as error:
        fetcher._request_once("https://example.com/")

    assert error.value.reason == "tls_error"



def test_gzip_response_is_decoded_within_the_size_limit():
    """A supported compressed HTML response is decoded before page inspection."""
    original = b"<html><title>Example</title></html>"
    compressed = gzip.compress(original)

    assert fetcher._decode_response_body(compressed, "gzip") == original


def test_gzip_decompression_is_stopped_when_decoded_page_is_too_large():
    """A small compressed body cannot expand beyond the HTML inspection limit."""
    compressed = gzip.compress(b"x" * (fetcher._MAX_DECOMPRESSED_BYTES + 1))

    with pytest.raises(fetcher.SafeFetchError) as error:
        fetcher._decode_response_body(compressed, "gzip")

    assert error.value.reason == "response_too_large"


def test_invalid_gzip_response_has_a_safe_failure_reason():
    """Malformed compressed data is reported as unreadable page content."""
    with pytest.raises(fetcher.SafeFetchError) as error:
        fetcher._decode_response_body(b"not a gzip stream", "gzip")

    assert error.value.reason == "invalid_response"


def test_unsupported_content_encoding_is_rejected():
    """Only the explicitly supported compression format is accepted."""
    with pytest.raises(fetcher.SafeFetchError) as error:
        fetcher._decode_response_body(b"body", "br")

    assert error.value.reason == "unsupported_response"
