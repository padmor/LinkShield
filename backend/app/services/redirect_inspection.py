"""Inspect HTTP redirects without automatically following untrusted destinations.

Each hop is requested manually. Before connecting to a redirect destination,
the service validates its URL, resolves and checks public IP addresses, and
connects directly to one of those validated addresses.
"""

import ipaddress
import socket
import ssl
from http.client import HTTPResponse
from urllib.parse import urljoin, urlsplit

import dns.exception
import dns.resolver
from fastapi import HTTPException

from app.schemas.redirect_inspection import RedirectHop, RedirectInspectionResponse
from app.services.url_submission import normalize_submitted_url


# Bound network work so a remote server cannot hold an API worker indefinitely.
_DNS_TIMEOUT_SECONDS = 1.0
_DNS_LIFETIME_SECONDS = 2.0
_CONNECT_TIMEOUT_SECONDS = 3.0
_MAX_DNS_ADDRESSES = 20
_MAX_REDIRECTS = 5
_MAX_LOCATION_LENGTH = 2048
_REDIRECT_STATUS_CODES = {301, 302, 303, 307, 308}
_ALLOWED_PORTS = {80, 443}


def _resolve_public_addresses(hostname: str) -> list[str]:
    """Return validated public IPs, rejecting a hostname with any unsafe answer."""
    try:
        literal_address = ipaddress.ip_address(hostname)
    except ValueError:
        literal_address = None

    # A literal IP is already resolved; never pass it through a DNS resolver.
    if literal_address is not None:
        if not literal_address.is_global:
            raise ValueError("Private or non-public IP addresses are not allowed.")
        return [literal_address.compressed]

    addresses: list[str] = []
    for record_type in ("A", "AAAA"):
        resolver = dns.resolver.Resolver(configure=True)
        resolver.timeout = _DNS_TIMEOUT_SECONDS
        try:
            answer = resolver.resolve(
                hostname,
                record_type,
                lifetime=_DNS_LIFETIME_SECONDS,
                search=False,
            )
            addresses.extend(str(value) for value in list(answer)[:_MAX_DNS_ADDRESSES])
        except (
            dns.resolver.NXDOMAIN,
            dns.resolver.NoAnswer,
            dns.resolver.NoNameservers,
            dns.exception.Timeout,
            dns.exception.DNSException,
        ):
            # One address family may be absent while the other is still usable.
            continue

    # Reject mixed public/private answers instead of choosing only the safe subset.
    validated: list[str] = []
    for value in dict.fromkeys(addresses):
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            continue
        if not address.is_global:
            raise ValueError("DNS returned a private or non-public address.")
        validated.append(address.compressed)

    if not validated:
        raise LookupError("No public IP address could be resolved.")
    return validated


def _host_header(hostname: str, port: int, scheme: str) -> str:
    """Build the HTTP Host header while preserving IPv6 and non-default ports."""
    try:
        address = ipaddress.ip_address(hostname)
    except ValueError:
        host = hostname
    else:
        host = f"[{address.compressed}]" if address.version == 6 else address.compressed

    if (scheme == "http" and port != 80) or (scheme == "https" and port != 443):
        return f"{host}:{port}"
    return host


def _request_redirect_response(url: str, address: str) -> tuple[int, str | None]:
    """Make one bounded HEAD request to a pinned IP and return status and Location."""
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    port = parsed.port or (443 if scheme == "https" else 80)
    hostname = parsed.hostname
    if hostname is None:
        raise ValueError("The URL has no hostname.")

    # Restrict the scanner to standard web ports; this is not a port scanner.
    if port not in _ALLOWED_PORTS:
        raise ValueError("Only ports 80 and 443 are allowed for redirect inspection.")

    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    raw_socket = socket.create_connection(
        (address, port),
        timeout=_CONNECT_TIMEOUT_SECONDS,
    )
    active_socket = raw_socket
    try:
        if scheme == "https":
            # The socket connects to the pinned IP, while TLS verifies the hostname.
            context = ssl.create_default_context()
            active_socket = context.wrap_socket(raw_socket, server_hostname=hostname)

        request = (
            f"HEAD {path} HTTP/1.1\r\n"
            f"Host: {_host_header(hostname, port, scheme)}\r\n"
            "User-Agent: LinkShield-Redirect-Inspector/1.0\r\n"
            "Accept: */*\r\n"
            "Connection: close\r\n\r\n"
        )
        active_socket.sendall(request.encode("ascii"))

        # Parse response headers only; do not download page content.
        response = HTTPResponse(active_socket)
        response.begin()
        location = response.getheader("Location")
        if location is not None:
            location = location.strip()
        return response.status, location
    finally:
        try:
            active_socket.close()
        finally:
            if active_socket is not raw_socket:
                raw_socket.close()


def inspect_redirects(
    submitted_url: str,
    max_redirects: int = _MAX_REDIRECTS,
) -> dict[str, object]:
    """Inspect a bounded redirect chain while validating each destination first."""
    if max_redirects < 1 or max_redirects > _MAX_REDIRECTS:
        raise ValueError(f"max_redirects must be between 1 and {_MAX_REDIRECTS}.")

    # Reuse the shared URL policy before performing any DNS or socket operation.
    initial = normalize_submitted_url(submitted_url)
    current_url = str(initial["normalized_url"])
    original_url = current_url
    visited_urls = {current_url}
    hops: list[RedirectHop] = []

    while True:
        parsed = urlsplit(current_url)
        hostname = parsed.hostname or ""
        scheme = parsed.scheme
        port = parsed.port or (443 if scheme == "https" else 80)

        # Do not allow this inspection endpoint to become an arbitrary port scanner.
        if port not in _ALLOWED_PORTS:
            return RedirectInspectionResponse(
                original_url=original_url,
                redirects=hops,
                redirect_count=len(hops),
                status="blocked",
                message="Inspection stopped because the URL uses a non-standard web port.",
            ).model_dump()

        try:
            addresses = _resolve_public_addresses(hostname)
        except ValueError as exc:
            return RedirectInspectionResponse(
                original_url=original_url,
                redirects=hops,
                redirect_count=len(hops),
                status="blocked",
                message=f"Inspection blocked: {exc}",
            ).model_dump()
        except LookupError:
            return RedirectInspectionResponse(
                original_url=original_url,
                redirects=hops,
                redirect_count=len(hops),
                status="unavailable",
                message="No public IP address could be resolved for the current URL.",
            ).model_dump()

        response_status: int | None = None
        request_error = False
        # Connect only to the already-validated IPs; never resolve again at connect time.
        for address in addresses:
            try:
                response_status, location = _request_redirect_response(
                    current_url, address
                )
                break
            except (OSError, ssl.SSLError, TimeoutError, ValueError):
                request_error = True
                continue
        else:
            return RedirectInspectionResponse(
                original_url=original_url,
                redirects=hops,
                redirect_count=len(hops),
                status="unavailable",
                message=(
                    "The remote server could not be inspected."
                    if request_error
                    else "No usable public destination was available."
                ),
            ).model_dump()

        if response_status not in _REDIRECT_STATUS_CODES:
            return RedirectInspectionResponse(
                original_url=original_url,
                final_url=current_url,
                redirects=hops,
                redirect_count=len(hops),
                status="completed",
            ).model_dump()

        if not location or len(location) > _MAX_LOCATION_LENGTH:
            return RedirectInspectionResponse(
                original_url=original_url,
                redirects=hops,
                redirect_count=len(hops),
                status="invalid_redirect",
                message="The server returned a redirect without a valid Location header.",
            ).model_dump()

        # Resolve relative Location values against the current URL, then revalidate.
        destination_candidate = urljoin(current_url, location)
        try:
            destination = normalize_submitted_url(destination_candidate)
            destination_url = str(destination["normalized_url"])
            destination_port = destination["port"] or (
                443 if destination["scheme"] == "https" else 80
            )
            if destination_port not in _ALLOWED_PORTS:
                raise HTTPException(
                    status_code=422,
                    detail="Only ports 80 and 443 are allowed for redirect inspection.",
                )
        except HTTPException as exc:
            hops.append(
                RedirectHop(
                    source_url=current_url,
                    destination_url=destination_candidate[:_MAX_LOCATION_LENGTH],
                    status_code=response_status,
                    destination_validation="blocked",
                    validation_reason=str(exc.detail),
                )
            )
            return RedirectInspectionResponse(
                original_url=original_url,
                redirects=hops,
                redirect_count=len(hops),
                status="blocked",
                message="A redirect destination was blocked by URL security validation.",
            ).model_dump()

        try:
            # Validate DNS now, before accepting the destination or connecting to it.
            _resolve_public_addresses(str(destination["hostname"]))
        except (ValueError, LookupError) as exc:
            hops.append(
                RedirectHop(
                    source_url=current_url,
                    destination_url=destination_url,
                    status_code=response_status,
                    destination_validation="blocked",
                    validation_reason=str(exc),
                )
            )
            return RedirectInspectionResponse(
                original_url=original_url,
                redirects=hops,
                redirect_count=len(hops),
                status="blocked",
                message="A redirect destination resolved to an unsafe or unavailable address.",
            ).model_dump()

        hops.append(
            RedirectHop(
                source_url=current_url,
                destination_url=destination_url,
                status_code=response_status,
                destination_validation="accepted",
            )
        )

        if destination_url in visited_urls:
            return RedirectInspectionResponse(
                original_url=original_url,
                redirects=hops,
                redirect_count=len(hops),
                status="loop_detected",
                message="Inspection stopped because a redirect loop was detected.",
            ).model_dump()

        if len(hops) > max_redirects:
            return RedirectInspectionResponse(
                original_url=original_url,
                redirects=hops,
                redirect_count=len(hops),
                status="max_redirects_exceeded",
                message="Inspection stopped after exceeding the redirect limit.",
            ).model_dump()

        visited_urls.add(destination_url)
        current_url = destination_url
