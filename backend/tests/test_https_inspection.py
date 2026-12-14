"""Focused tests for the HTTPS inspection service.

All network behavior is mocked so the suite is deterministic and never makes
real DNS queries or outbound TLS connections.
"""

import socket
import ssl

import pytest

from app.services import https_inspection as service


class FakeSocket:
    """Provide the context-manager behavior used by socket.create_connection."""

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return False


class FakeTLSSocket(FakeSocket):
    """Represent a successful TLS session and its public certificate metadata."""

    def getpeername(self):
        return ("93.184.216.34", 443)

    def getpeercert(self):
        return {
            "notBefore": "Jan  1 00:00:00 2025 GMT",
            "notAfter": "Jan  1 00:00:00 2030 GMT",
            "issuer": ((("commonName", "Example CA"),),),
            "subject": ((("commonName", "example.com"),),),
        }

    def version(self):
        return "TLSv1.3"

    def cipher(self):
        return ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)


class FakeTLSContext:
    """Replace certificate verification and wrapping without opening a socket."""

    def __init__(self, tls_socket=None, error=None):
        self.tls_socket = tls_socket
        self.error = error

    def wrap_socket(self, raw_socket, server_hostname):
        assert server_hostname == "example.com"
        if self.error is not None:
            raise self.error
        return self.tls_socket


def test_inspect_https_returns_certificate_details_for_valid_tls(monkeypatch):
    """Return negotiated TLS and certificate metadata for a trusted host."""
    monkeypatch.setattr(
        service, "_resolve_public_addresses", lambda domain: ["93.184.216.34"]
    )
    monkeypatch.setattr(service.socket, "create_connection", lambda *args, **kwargs: FakeSocket())
    monkeypatch.setattr(
        service.ssl, "create_default_context",
        lambda: FakeTLSContext(tls_socket=FakeTLSSocket()),
    )

    result = service.inspect_https("example.com")

    assert result["https_available"] is True
    assert result["connection"]["status"] == "connected"
    assert result["connection"]["protocol_version"] == "TLSv1.3"
    assert result["connection"]["cipher_suite"] == "TLS_AES_256_GCM_SHA384"
    assert result["certificate"]["present"] is True
    assert result["certificate"]["trusted"] is True
    assert result["certificate"]["hostname_matches"] is True
    assert result["certificate"]["issuer"] == {"commonName": "Example CA"}
    assert result["certificate"]["status"] == "valid"


@pytest.mark.parametrize(
    ("error_message", "expected_status", "expected_hostname_match"),
    [
        ("certificate has expired", "expired", None),
        ("certificate verify failed: self-signed certificate", "untrusted", None),
        ("hostname 'example.com' doesn't match", "hostname_mismatch", False),
    ],
)
def test_inspect_https_reports_certificate_verification_failures(
    monkeypatch, error_message, expected_status, expected_hostname_match
):
    """Distinguish expired, untrusted, and hostname-mismatched certificates."""
    monkeypatch.setattr(
        service, "_resolve_public_addresses", lambda domain: ["93.184.216.34"]
    )
    monkeypatch.setattr(service.socket, "create_connection", lambda *args, **kwargs: FakeSocket())
    monkeypatch.setattr(
        service.ssl, "create_default_context",
        lambda: FakeTLSContext(error=ssl.SSLCertVerificationError(error_message)),
    )

    result = service.inspect_https("example.com")

    assert result["https_available"] is True
    assert result["connection"]["status"] == "error"
    assert result["certificate"]["present"] is True
    assert result["certificate"]["trusted"] is False
    assert result["certificate"]["status"] == expected_status
    assert result["certificate"]["hostname_matches"] is expected_hostname_match


def test_inspect_https_blocks_private_dns_answers(monkeypatch):
    """Do not attempt a socket connection when DNS contains a private address."""
    def reject_private_address(domain):
        raise ValueError("The domain resolves to a non-public IP address.")

    def unexpected_connection(*args, **kwargs):
        pytest.fail("A connection must not be attempted for a private DNS answer.")

    monkeypatch.setattr(service, "_resolve_public_addresses", reject_private_address)
    monkeypatch.setattr(service.socket, "create_connection", unexpected_connection)

    result = service.inspect_https("example.com")

    assert result["https_available"] is False
    assert result["connection"]["status"] == "blocked"
    assert result["certificate"] is None


def test_inspect_https_reports_connection_timeout(monkeypatch):
    """Return a timeout result when the pinned public IP does not respond in time."""
    monkeypatch.setattr(
        service, "_resolve_public_addresses", lambda domain: ["93.184.216.34"]
    )

    def timeout_connection(*args, **kwargs):
        raise socket.timeout("connection timed out")

    monkeypatch.setattr(service.socket, "create_connection", timeout_connection)

    result = service.inspect_https("example.com")

    assert result["https_available"] is False
    assert result["connection"]["status"] == "timeout"
    assert result["certificate"] is None
