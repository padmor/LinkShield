"""Safely retrieve public HTML pages without following untrusted network targets.

This module is deliberately independent from the phishing verdict logic. It
returns bounded page evidence for later inspection and never executes scripts,
submits forms, or reuses browser credentials.
"""

from __future__ import annotations

from dataclasses import dataclass
import http.client
import ipaddress
import socket
import ssl
import zlib
from urllib.parse import urljoin, urlsplit, urlunsplit

import dns.exception
import dns.resolver
from fastapi import HTTPException

from app.services.url_submission import normalize_submitted_url


_DNS_TIMEOUT_SECONDS = 1.0
_DNS_LIFETIME_SECONDS = 2.0
_CONNECT_TIMEOUT_SECONDS = 2.0
_READ_TIMEOUT_SECONDS = 2.0
_MAX_DNS_ADDRESSES = 20
_MAX_REDIRECTS = 3
_MAX_RESPONSE_BYTES = 262_144
_ALLOWED_CONTENT_TYPES = {"text/html", "application/xhtml+xml"}
_MAX_DECOMPRESSED_BYTES = _MAX_RESPONSE_BYTES
_REDIRECT_STATUSES = {301, 302, 303, 307, 308}


class SafeFetchError(Exception):
    """Raised when a page cannot be fetched, with a safe internal reason code."""

    def __init__(self, message: str, *, reason: str = "fetch_failed") -> None:
        super().__init__(message)
        self.reason = reason


@dataclass(frozen=True)
class FetchResult:
    """Bounded HTML response and the safe redirect path used to reach it."""

    requested_url: str
    final_url: str
    status_code: int
    content_type: str
    html: str
    redirect_chain: tuple[str, ...]


def _decode_response_body(body: bytes, content_encoding: str) -> bytes:
    """Decode supported page content without allowing decompression to exceed the cap."""
    encoding = (content_encoding or "identity").strip().lower()
    if encoding in {"", "identity"}:
        decoded = body
    elif encoding == "gzip":
        # Limit decompressed output as it is produced, not after allocating it all.
        try:
            decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
            decoded = decompressor.decompress(body, _MAX_DECOMPRESSED_BYTES + 1)
            if len(decoded) > _MAX_DECOMPRESSED_BYTES or decompressor.unconsumed_tail:
                raise SafeFetchError(
                    "The decoded HTML response exceeds the size limit.",
                    reason="response_too_large",
                )
            remaining = _MAX_DECOMPRESSED_BYTES + 1 - len(decoded)
            decoded += decompressor.flush(remaining)
            if len(decoded) > _MAX_DECOMPRESSED_BYTES:
                raise SafeFetchError(
                    "The decoded HTML response exceeds the size limit.",
                    reason="response_too_large",
                )
            if not decompressor.eof or decompressor.unused_data:
                raise SafeFetchError(
                    "The compressed response is incomplete or invalid.",
                    reason="invalid_response",
                )
        except zlib.error as exc:
            raise SafeFetchError(
                "The compressed response could not be read.",
                reason="invalid_response",
            ) from exc
    else:
        raise SafeFetchError(
            "The website uses an unsupported content encoding.",
            reason="unsupported_response",
        )

    if len(decoded) > _MAX_DECOMPRESSED_BYTES:
        raise SafeFetchError(
            "The decoded HTML response exceeds the size limit.",
            reason="response_too_large",
        )
    return decoded


def _is_public_address(value: str) -> bool:
    """Reject every address class that is not globally routable."""
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False

    # IPv4-mapped IPv6 addresses inherit the safety of their embedded IPv4.
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        return address.ipv4_mapped.is_global
    return address.is_global


def _resolve_public_addresses(hostname: str) -> list[str]:
    """Resolve A/AAAA records and fail closed if any answer is non-public."""
    try:
        literal = ipaddress.ip_address(hostname)
    except ValueError:
        literal = None

    if literal is not None:
        if not literal.is_global:
            raise SafeFetchError(
                "The destination IP address is not public.",
                reason="unsafe_destination",
            )
        return [literal.compressed]

    resolver = dns.resolver.Resolver(configure=True)
    resolver.timeout = _DNS_TIMEOUT_SECONDS
    addresses: list[str] = []
    lookup_failed = False

    # Query both address families explicitly; do not let a later socket call
    # perform a second hostname lookup that could return a different address.
    for record_type in ("A", "AAAA"):
        try:
            answer = resolver.resolve(
                hostname,
                record_type,
                lifetime=_DNS_LIFETIME_SECONDS,
                search=False,
            )
        except (
            dns.resolver.NXDOMAIN,
            dns.resolver.NoAnswer,
            dns.resolver.NoNameservers,
            dns.exception.Timeout,
            dns.exception.DNSException,
        ):
            lookup_failed = True
            continue

        for record in list(answer)[:_MAX_DNS_ADDRESSES]:
            address = str(record)
            if not _is_public_address(address):
                raise SafeFetchError(
                    "The destination resolves to a private or non-public IP address.",
                    reason="unsafe_destination",
                )
            addresses.append(ipaddress.ip_address(address).compressed)

    # Do not fetch when DNS gave no usable public destination.
    unique_addresses = list(dict.fromkeys(addresses))
    if not unique_addresses:
        if lookup_failed:
            raise SafeFetchError(
                "The destination could not be found through public DNS.",
                reason="dns_lookup_failed",
            )
        raise SafeFetchError(
            "The destination has no public DNS address.",
            reason="dns_no_public_address",
        )
    return unique_addresses


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTP connection that dials a previously validated IP, not the hostname."""

    def __init__(self, hostname: str, port: int, address: str):
        super().__init__(hostname, port=port, timeout=_CONNECT_TIMEOUT_SECONDS)
        self._validated_address = address

    def connect(self) -> None:
        """Connect only to the pinned IP selected by the DNS validation step."""
        self.sock = socket.create_connection(
            (self._validated_address, self.port),
            timeout=_CONNECT_TIMEOUT_SECONDS,
        )
        self.sock.settimeout(_READ_TIMEOUT_SECONDS)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """TLS connection pinned to an IP while verifying the original hostname."""

    def __init__(self, hostname: str, port: int, address: str):
        super().__init__(
            hostname,
            port=port,
            timeout=_CONNECT_TIMEOUT_SECONDS,
            context=ssl.create_default_context(),
        )
        self._validated_address = address

    def connect(self) -> None:
        """Dial the validated IP and retain hostname-based TLS verification."""
        raw_socket = socket.create_connection(
            (self._validated_address, self.port),
            timeout=_CONNECT_TIMEOUT_SECONDS,
        )
        raw_socket.settimeout(_READ_TIMEOUT_SECONDS)
        try:
            self.sock = self._context.wrap_socket(
                raw_socket,
                server_hostname=self.host,
            )
        except Exception:
            raw_socket.close()
            raise


def _validated_target(url: str) -> tuple[str, str, int, str]:
    """Normalize a URL and enforce the scanner's HTTP/HTTPS port policy."""
    try:
        normalized = normalize_submitted_url(url)
        parsed = urlsplit(str(normalized["normalized_url"]))
    except HTTPException as exc:
        raise SafeFetchError(
            "The URL is invalid or not safe to fetch.",
            reason="invalid_url",
        ) from exc
    except (TypeError, ValueError) as exc:
        raise SafeFetchError("The URL is malformed.", reason="invalid_url") from exc

    scheme = str(normalized["scheme"])
    hostname = str(normalized["hostname"])
    port = int(normalized["port"] or (443 if scheme == "https" else 80))

    # Restrict the fetcher to standard web ports; this is not a port scanner.
    if (scheme, port) not in {("http", 80), ("https", 443)}:
        raise SafeFetchError(
            "Only standard HTTP and HTTPS ports are supported.",
            reason="unsupported_port",
        )

    # Fragments are browser-only and must never be sent in an HTTP request.
    request_target = urlunsplit(("", "", parsed.path or "/", parsed.query, ""))
    return scheme, hostname, port, request_target


def _request_once(url: str) -> tuple[int, str, str | None, bytes]:
    """Fetch one URL from a validated IP and return a bounded raw response."""
    scheme, hostname, port, request_target = _validated_target(url)
    addresses = _resolve_public_addresses(hostname)
    last_error: Exception | None = None
    last_error_reason = "connection_failed"

    # Every address has already passed the public-IP algorithm. The actual
    # connection is pinned to each address in turn; no hostname DNS lookup occurs.
    for address in addresses:
        connection: http.client.HTTPConnection
        if scheme == "https":
            connection = _PinnedHTTPSConnection(hostname, port, address)
        else:
            connection = _PinnedHTTPConnection(hostname, port, address)

        try:
            connection.request(
                "GET",
                request_target,
                headers={
                    "User-Agent": "LinkShield-SafeFetcher/1.0",
                    "Accept": "text/html,application/xhtml+xml",
                    "Accept-Encoding": "gzip, identity",
                    "Connection": "close",
                },
            )
            response = connection.getresponse()
            raw_content_type = response.getheader("Content-Type", "")
            content_type = raw_content_type.split(";", 1)[0].strip().lower()
            location = response.getheader("Location")
            content_encoding = response.getheader("Content-Encoding", "identity").lower()

            if response.status not in _REDIRECT_STATUSES:
                if response.status in {401, 403, 429}:
                    raise SafeFetchError(
                        "The website did not allow the scanner to view the page.",
                        reason="access_blocked",
                    )
                if content_type not in _ALLOWED_CONTENT_TYPES:
                    raise SafeFetchError(
                        "The destination did not return an HTML page.",
                        reason="unsupported_content",
                    )

                declared_length = response.getheader("Content-Length")
                if declared_length:
                    try:
                        if int(declared_length) > _MAX_RESPONSE_BYTES:
                            raise SafeFetchError(
                                "The HTML response exceeds the size limit.",
                                reason="response_too_large",
                            )
                    except ValueError as exc:
                        raise SafeFetchError(
                            "The server returned an invalid content length.",
                            reason="invalid_response",
                        ) from exc

                body = response.read(_MAX_RESPONSE_BYTES + 1)
                if len(body) > _MAX_RESPONSE_BYTES:
                    raise SafeFetchError(
                        "The HTML response exceeds the size limit.",
                        reason="response_too_large",
                    )
                body = _decode_response_body(body, content_encoding)
                return response.status, content_type, location, body

            return response.status, content_type, location, b""
        except SafeFetchError:
            raise
        except (TimeoutError, socket.timeout) as exc:
            last_error = exc
            last_error_reason = "connection_timeout"
        except ssl.SSLError as exc:
            last_error = exc
            last_error_reason = "tls_error"
        except (OSError, http.client.HTTPException) as exc:
            last_error = exc
            last_error_reason = "connection_failed"
        finally:
            connection.close()

    raise SafeFetchError(
        "The website could not be fetched safely.",
        reason=last_error_reason,
    ) from last_error


def fetch_public_html(raw_url: str) -> FetchResult:
    """Fetch one public HTML page, validating and pinning every redirect hop."""
    try:
        requested_url = str(normalize_submitted_url(raw_url)["normalized_url"])
    except HTTPException as exc:
        raise SafeFetchError("The URL is invalid or not safe to fetch.") from exc

    current_url = requested_url
    visited = {current_url}
    redirect_chain: list[str] = []

    for redirect_count in range(_MAX_REDIRECTS + 1):
        status, content_type, location, body = _request_once(current_url)

        if status not in _REDIRECT_STATUSES:
            # The MIME type is normalized; static HTML is decoded as UTF-8.
            # Invalid byte sequences are replaced so later inspection can proceed.
            html = body.decode("utf-8", errors="replace")
            return FetchResult(
                requested_url=requested_url,
                final_url=current_url,
                status_code=status,
                content_type=content_type,
                html=html,
                redirect_chain=tuple(redirect_chain),
            )

        if not location:
            raise SafeFetchError(
                "The website returned a redirect without a destination.",
                reason="redirect_restricted",
            )
        if redirect_count >= _MAX_REDIRECTS:
            raise SafeFetchError(
                "The website exceeded the redirect limit.",
                reason="redirect_restricted",
            )

        # Resolve relative redirects, then run the full URL validation again
        # before the next request can perform DNS resolution or open a socket.
        next_url = urljoin(current_url, location)
        try:
            next_url = str(normalize_submitted_url(next_url)["normalized_url"])
        except HTTPException as exc:
            raise SafeFetchError(
                "The redirect destination is not safe.",
                reason="redirect_restricted",
            ) from exc
        _validated_target(next_url)

        if next_url in visited:
            raise SafeFetchError(
                "The website entered a redirect loop.",
                reason="redirect_restricted",
            )
        visited.add(next_url)
        redirect_chain.append(next_url)
        current_url = next_url

    raise SafeFetchError(
        "The website exceeded the redirect limit.",
        reason="redirect_restricted",
    )
