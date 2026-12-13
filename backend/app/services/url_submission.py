"""Validate and normalize URLs before any network inspection is attempted."""

import ipaddress
import re
from urllib.parse import urlsplit, urlunsplit

from fastapi import HTTPException


# Domain labels may contain letters, numbers, and interior hyphens only.
_DOMAIN_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def normalize_submitted_url(raw_url: str) -> dict[str, str | int | None]:
    """Validate a public HTTP(S) URL and return its normalized components.

    This function deliberately does not resolve DNS or make network requests.
    DNS rebinding and redirect checks belong in the later safe-fetching stage.
    """
    candidate = raw_url.strip()

    # Reject whitespace/control characters instead of silently changing the URL.
    if not candidate or any(char.isspace() or ord(char) < 32 for char in candidate):
        raise HTTPException(status_code=422, detail="Enter a valid URL without spaces.")

    try:
        parsed = urlsplit(candidate)
        scheme = parsed.scheme.lower()

        # Only web URLs are accepted; other schemes can reference local resources.
        if scheme not in {"http", "https"}:
            raise HTTPException(
                status_code=422, detail="Only HTTP and HTTPS URLs are supported."
            )

        # Credentials in URLs can leak through logs, reports, and copied links.
        if parsed.username is not None or parsed.password is not None:
            raise HTTPException(
                status_code=422, detail="URLs containing username or password are not allowed."
            )

        hostname = parsed.hostname
        if not hostname:
            raise HTTPException(status_code=422, detail="The URL must include a hostname.")

        # Accessing .port also validates malformed and out-of-range port values.
        port = parsed.port
    except ValueError as exc:
        raise HTTPException(status_code=422, detail="The URL is malformed.") from exc

    hostname = hostname.rstrip(".").lower()

    # Block local hostnames and common local-only suffixes before any DNS query.
    if hostname == "localhost" or hostname.endswith(
        (".localhost", ".local", ".internal")
    ):
        raise HTTPException(
            status_code=422, detail="Local network hostnames are not allowed."
        )

    # Literal IP addresses must be globally routable; private, loopback,
    # link-local, multicast, reserved, and unspecified addresses are rejected.
    try:
        ip_address = ipaddress.ip_address(hostname)
    except ValueError:
        ip_address = None

    if ip_address is not None:
        if not ip_address.is_global:
            raise HTTPException(
                status_code=422, detail="Private or non-public IP addresses are not allowed."
            )
        normalized_host = ip_address.compressed
        host_for_url = f"[{normalized_host}]" if ip_address.version == 6 else normalized_host
    else:
        # Convert internationalized domain names to their ASCII form.
        try:
            normalized_host = hostname.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise HTTPException(status_code=422, detail="The domain name is invalid.") from exc

        labels = normalized_host.split(".")
        if len(labels) < 2 or any(not _DOMAIN_LABEL.fullmatch(label) for label in labels):
            raise HTTPException(status_code=422, detail="Enter a valid public domain name.")

        # A hostname ending in a numeric label can be interpreted inconsistently
        # by network libraries; reject it unless it was parsed as a valid IP above.
        if labels[-1].isdigit():
            raise HTTPException(status_code=422, detail="The domain name is invalid.")

        host_for_url = normalized_host

    # Remove default ports while preserving explicitly selected non-default ports.
    normalized_port = port
    if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        normalized_port = None

    netloc = host_for_url
    if normalized_port is not None:
        netloc = f"{netloc}:{normalized_port}"

    # Preserve the submitted path, query, and fragment; add '/' for a bare origin.
    path = parsed.path or "/"
    normalized_url = urlunsplit(
        (scheme, netloc, path, parsed.query, parsed.fragment)
    )

    return {
        "normalized_url": normalized_url,
        "scheme": scheme,
        "hostname": normalized_host,
        "port": normalized_port,
    }
