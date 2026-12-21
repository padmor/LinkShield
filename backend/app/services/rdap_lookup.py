"""Bounded RDAP domain-age lookup using the official IANA bootstrap registry.

Registration age is advisory, never a standalone phishing verdict. Requests
are GET-only, HTTPS-only, non-redirecting, size-bounded, and time-bounded.
"""
from __future__ import annotations

from datetime import datetime, timezone
import http.client
from functools import lru_cache
import ipaddress
import socket
import ssl
import time

import dns.exception
import dns.resolver
from urllib.parse import quote, urlsplit


_IANA_BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
_TIMEOUT_SECONDS = 3.0
_MAX_BOOTSTRAP_BYTES = 1_000_000
_MAX_RDAP_BYTES = 256_000
_BOOTSTRAP_TTL_SECONDS = 86_400


class RDAPLookupError(ValueError):
    """Raised internally when authoritative registration data is unavailable."""


def _resolve_public_addresses(host: str) -> list[str]:
    """Resolve an RDAP host once and reject every non-public DNS answer."""
    resolver = dns.resolver.Resolver(configure=True)
    resolver.timeout = 1.0
    addresses: list[str] = []
    for record_type in ("A", "AAAA"):
        try:
            answer = resolver.resolve(host, record_type, lifetime=2.0, search=False)
        except (
            dns.resolver.NXDOMAIN,
            dns.resolver.NoAnswer,
            dns.resolver.NoNameservers,
            dns.exception.Timeout,
            dns.exception.DNSException,
        ):
            continue
        addresses.extend(str(record) for record in answer)
    addresses = list(dict.fromkeys(addresses))
    if not addresses or any(
        not ipaddress.ip_address(address).is_global for address in addresses
    ):
        raise RDAPLookupError("RDAP endpoint has a non-public DNS answer.")
    return addresses


def _safe_https_url(value: str) -> tuple[str, str, str]:
    """Validate an HTTPS endpoint and return its host, path, and query."""
    parsed = urlsplit(value)
    if (
        parsed.scheme != "https" or not parsed.hostname
        or parsed.username is not None or parsed.password is not None
        or parsed.port not in (None, 443) or parsed.fragment
    ):
        raise RDAPLookupError("RDAP endpoint is not an approved HTTPS URL.")
    host = parsed.hostname.rstrip(".").lower()
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    if address is not None:
        if not address.is_global:
            raise RDAPLookupError("RDAP endpoint is not public.")
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    return host, path, ""


class _PinnedRDAPConnection(http.client.HTTPSConnection):
    """HTTPS connection pinned to an already validated public IP address."""

    def __init__(self, host: str, address: str):
        super().__init__(host, port=443, timeout=_TIMEOUT_SECONDS, context=ssl.create_default_context())
        self.address = address

    def connect(self) -> None:
        raw_socket = socket.create_connection((self.address, 443), timeout=_TIMEOUT_SECONDS)
        raw_socket.settimeout(_TIMEOUT_SECONDS)
        try:
            self.sock = self._context.wrap_socket(raw_socket, server_hostname=self.host)
        except Exception:
            raw_socket.close()
            raise


def _get_bounded_json(url: str, max_bytes: int) -> dict:
    """GET JSON over a pinned TLS socket and stop reading at the byte cap."""
    host, path, _ = _safe_https_url(url)
    addresses = (
        [host] if _is_public_ip_literal(host) else _resolve_public_addresses(host)
    )
    last_error: Exception | None = None
    for address in addresses:
        connection = _PinnedRDAPConnection(host, address)
        try:
            connection.request(
                "GET",
                path,
                headers={
                    "Accept": "application/rdap+json, application/json",
                    "Accept-Encoding": "identity",
                    "Connection": "close",
                    "User-Agent": "LinkShield-RDAP/1.0",
                },
            )
            response = connection.getresponse()
            if response.status != 200:
                raise RDAPLookupError("RDAP provider returned an unavailable status.")
            encoding = response.getheader("Content-Encoding", "identity").lower()
            if encoding not in {"", "identity"}:
                raise RDAPLookupError("Compressed RDAP responses are not supported.")
            body = bytearray()
            deadline = time.monotonic() + _TIMEOUT_SECONDS
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise RDAPLookupError("RDAP response timed out.")
                connection.sock.settimeout(remaining)
                chunk = response.read1(min(8192, max_bytes + 1 - len(body)))
                if not chunk:
                    break
                body.extend(chunk)
                if len(body) > max_bytes:
                    raise RDAPLookupError("RDAP response exceeds the size limit.")
            payload = json.loads(bytes(body).decode("utf-8"))
            if not isinstance(payload, dict):
                raise RDAPLookupError("RDAP response format is invalid.")
            return payload
        except RDAPLookupError:
            raise
        except (OSError, ssl.SSLError, http.client.HTTPException, TimeoutError, ValueError) as exc:
            last_error = exc
        finally:
            connection.close()
    raise RDAPLookupError("RDAP provider response is unavailable.") from last_error


def _is_public_ip_literal(host: str) -> bool:
    """Identify an IP-literal RDAP endpoint that has already passed validation."""
    try:
        return ipaddress.ip_address(host).is_global
    except ValueError:
        return False


@lru_cache(maxsize=1)
def _load_bootstrap_cached(cache_key: int = 0) -> dict:
    """Fetch and cache IANA's authoritative TLD-to-RDAP mapping for one day."""
    del cache_key
    payload = _get_bounded_json(_IANA_BOOTSTRAP_URL, _MAX_BOOTSTRAP_BYTES)
    if not isinstance(payload.get("services"), list):
        raise RDAPLookupError("IANA RDAP bootstrap format is invalid.")
    return payload

def _find_rdap_base(domain: str) -> str:
    """Find the HTTPS server for a domain's TLD using IANA bootstrap data."""
    labels = domain.lower().rstrip(".").split(".")
    if len(labels) < 2:
        raise RDAPLookupError("A registered domain is required.")
    tld = labels[-1]
    bucket = int(datetime.now(timezone.utc).timestamp()) // _BOOTSTRAP_TTL_SECONDS
    registry = _load_bootstrap_cached(bucket)
    for entry in registry["services"]:
        if not isinstance(entry, list) or len(entry) != 2:
            continue
        suffixes, servers = entry
        if tld in suffixes and isinstance(servers, list):
            for server in servers:
                if isinstance(server, str) and server.startswith("https://"):
                    _safe_https_url(server)
                    return server
    raise RDAPLookupError("This top-level domain has no supported RDAP service.")


def _registration_date(payload: dict) -> datetime:
    """Extract the registration event timestamp from an RDAP domain object."""
    events = payload.get("events", [])
    if not isinstance(events, list):
        raise RDAPLookupError("RDAP response has no registration event.")
    for event in events:
        if (
            isinstance(event, dict)
            and str(event.get("eventAction", "")).casefold()
            in {"registration", "registered", "creation"}
        ):
            raw_date = event.get("eventDate")
            if isinstance(raw_date, str):
                try:
                    parsed = datetime.fromisoformat(raw_date.replace("Z", "+00:00"))
                    if parsed.tzinfo is None:
                        parsed = parsed.replace(tzinfo=timezone.utc)
                    return parsed.astimezone(timezone.utc)
                except ValueError:
                    continue
    raise RDAPLookupError("RDAP response has no valid registration date.")


def lookup_domain_age(registered_domain: str) -> dict[str, object]:
    """Return a bounded registration-age assessment for an eTLD+1 domain."""
    domain = registered_domain.strip().lower().rstrip(".")
    if (
        not domain or len(domain) > 253 or "/" in domain or " " in domain
        or len(domain.split(".")) < 2
    ):
        return {"status": "unavailable", "age_days": None, "severity": None}
    try:
        base_url = _find_rdap_base(domain)
        endpoint = base_url.rstrip("/") + "/domain/" + quote(domain, safe=".-")
        payload = _get_bounded_json(endpoint, _MAX_RDAP_BYTES)
        registered_at = _registration_date(payload)
        age_days = (datetime.now(timezone.utc) - registered_at).days
        if age_days < 0:
            raise RDAPLookupError("RDAP registration date is in the future.")
    except (RDAPLookupError, OSError, ssl.SSLError, http.client.HTTPException, TimeoutError, ValueError, TypeError):
        return {"status": "unavailable", "age_days": None, "severity": None}

    severity = "high" if age_days < 14 else "medium" if age_days <= 30 else None
    return {
        "status": "available",
        "registered_domain": domain,
        "age_days": age_days,
        "severity": severity,
        "registered_at": registered_at.isoformat(),
        "source": "RDAP",
    }
