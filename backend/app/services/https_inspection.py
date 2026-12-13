"""Inspect HTTPS certificates using validated, pinned public IP addresses.

The service performs DNS and one TLS connection only. It does not follow
redirects, request web pages, scan other ports, or connect to private hosts.
"""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import ipaddress
import socket
import ssl

import dns.exception
import dns.resolver


# Keep DNS and socket operations short so a slow host cannot stall an API worker.
_DNS_TIMEOUT_SECONDS = 1.0
_DNS_LIFETIME_SECONDS = 2.0
_CONNECT_TIMEOUT_SECONDS = 3.0
_MAX_DNS_ADDRESSES = 20


def _resolve_record(domain: str, record_type: str) -> list[str]:
    """Resolve one address family and return only syntactically valid IP values."""
    resolver = dns.resolver.Resolver(configure=True)
    resolver.timeout = _DNS_TIMEOUT_SECONDS

    try:
        answer = resolver.resolve(
            domain,
            record_type,
            lifetime=_DNS_LIFETIME_SECONDS,
            search=False,
        )
        return [str(value) for value in list(answer)[:_MAX_DNS_ADDRESSES]]
    except (
        dns.resolver.NXDOMAIN,
        dns.resolver.NoAnswer,
        dns.resolver.NoNameservers,
        dns.exception.Timeout,
        dns.exception.DNSException,
    ):
        # A missing or failed record family does not prevent checking the other.
        return []


def _resolve_public_addresses(domain: str) -> list[str]:
    """Resolve A and AAAA concurrently and reject the host if any answer is non-public."""
    with ThreadPoolExecutor(max_workers=2) as executor:
        ipv4_future = executor.submit(_resolve_record, domain, "A")
        ipv6_future = executor.submit(_resolve_record, domain, "AAAA")
        raw_addresses = ipv4_future.result() + ipv6_future.result()

    # Deduplicate while preserving resolver order for deterministic behavior.
    addresses = list(dict.fromkeys(raw_addresses))
    if not addresses:
        return []

    parsed_addresses: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    for value in addresses:
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            # Never use malformed resolver output as a connection destination.
            continue

        # Reject the entire hostname if DNS includes any private or special address.
        if not address.is_global:
            raise ValueError("The domain resolves to a non-public IP address.")
        parsed_addresses.append(address)

    return [address.compressed for address in parsed_addresses]


def _flatten_certificate_name(name: tuple) -> dict[str, str]:
    """Convert the nested subject or issuer tuple into a simple display mapping."""
    flattened: dict[str, str] = {}
    for relative_distinguished_name in name:
        for key, value in relative_distinguished_name:
            flattened[str(key)] = str(value)
    return flattened


def _certificate_datetime(value: str | None) -> datetime | None:
    """Convert an OpenSSL certificate date into a timezone-aware UTC datetime."""
    if not value:
        return None
    return datetime.fromtimestamp(ssl.cert_time_to_seconds(value), tz=timezone.utc)


def _certificate_status(error_message: str) -> str:
    """Map common certificate verification failures to the response vocabulary."""
    message = error_message.lower()
    if "hostname" in message or "ip address mismatch" in message:
        return "hostname_mismatch"
    if "expired" in message:
        return "expired"
    if "not yet valid" in message or "notBefore" in message:
        return "not_yet_valid"
    return "untrusted"


def inspect_https(domain: str, port: int = 443) -> dict[str, object]:
    """Check TLS on the validated hostname without connecting to untrusted DNS targets.

    DNS results are checked for public routability, then the TCP connection is
    made directly to a validated IP. The original hostname is still supplied
    to TLS for SNI and certificate hostname verification, preventing a second
    DNS lookup from changing the actual connection destination.
    """
    try:
        addresses = _resolve_public_addresses(domain)
    except ValueError:
        return {
            "domain": domain,
            "port": port,
            "https_available": False,
            "connection": {"status": "blocked"},
            "certificate": None,
            "message": "Connection blocked because DNS returned a non-public address.",
        }

    if not addresses:
        return {
            "domain": domain,
            "port": port,
            "https_available": False,
            "connection": {"status": "unavailable"},
            "certificate": None,
            "message": "No public IP address could be resolved for this domain.",
        }

    # Use the operating system's trusted certificate store and enforce hostname checks.
    tls_context = ssl.create_default_context()

    for address in addresses:
        try:
            # The destination is a validated IP literal, not the hostname.
            with socket.create_connection(
                (address, port), timeout=_CONNECT_TIMEOUT_SECONDS
            ) as raw_socket:
                # Preserve the hostname for SNI and certificate hostname validation.
                with tls_context.wrap_socket(
                    raw_socket, server_hostname=domain
                ) as tls_socket:
                    peer_certificate = tls_socket.getpeercert()
                    not_before = _certificate_datetime(
                        peer_certificate.get("notBefore")
                    )
                    expires_at = _certificate_datetime(
                        peer_certificate.get("notAfter")
                    )
                    now = datetime.now(timezone.utc)
                    days_until_expiry = (
                        (expires_at - now).days if expires_at is not None else None
                    )

                    return {
                        "domain": domain,
                        "port": port,
                        "https_available": True,
                        "connection": {
                            "status": "connected",
                            "protocol_version": tls_socket.version(),
                            "cipher_suite": (
                                tls_socket.cipher()[0] if tls_socket.cipher() else None
                            ),
                        },
                        "certificate": {
                            "present": True,
                            "trusted": True,
                            "hostname_matches": True,
                            "valid_from": not_before,
                            "expires_at": expires_at,
                            "days_until_expiry": days_until_expiry,
                            "issuer": _flatten_certificate_name(
                                peer_certificate.get("issuer", ())
                            ),
                            "subject": _flatten_certificate_name(
                                peer_certificate.get("subject", ())
                            ),
                            "status": "valid",
                        },
                    }
        except ssl.SSLCertVerificationError as exc:
            # Verification failure is evidence of a certificate problem, not no HTTPS.
            return {
                "domain": domain,
                "port": port,
                "https_available": True,
                "connection": {"status": "error"},
                "certificate": {
                    "present": True,
                    "trusted": False,
                    "hostname_matches": (
                        False if _certificate_status(str(exc)) == "hostname_mismatch"
                        else None
                    ),
                    "status": _certificate_status(str(exc)),
                },
                "message": "TLS is available, but certificate verification failed.",
            }
        except (socket.timeout, TimeoutError):
            return {
                "domain": domain,
                "port": port,
                "https_available": False,
                "connection": {"status": "timeout"},
                "certificate": None,
                "message": "The HTTPS connection timed out.",
            }
        except (OSError, ssl.SSLError):
            # Try the next already-validated public address, if one exists.
            continue

    return {
        "domain": domain,
        "port": port,
        "https_available": False,
        "connection": {"status": "unavailable"},
        "certificate": None,
        "message": "A secure HTTPS connection could not be established.",
    }
