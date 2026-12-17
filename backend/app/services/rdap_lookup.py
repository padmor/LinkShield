"""Bounded RDAP domain-age lookup using the official IANA bootstrap registry.

Registration age is advisory, never a standalone phishing verdict. Requests
are GET-only, HTTPS-only, non-redirecting, size-bounded, and time-bounded.
"""
from __future__ import annotations

from datetime import datetime, timezone
from functools import lru_cache
import ipaddress
import socket
from urllib.parse import quote, urlsplit

import httpx

_IANA_BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
_TIMEOUT_SECONDS = 3.0
_MAX_BOOTSTRAP_BYTES = 1_000_000
_MAX_RDAP_BYTES = 256_000
_BOOTSTRAP_TTL_SECONDS = 86_400


class RDAPLookupError(ValueError):
    """Raised internally when authoritative registration data is unavailable."""


def _safe_https_url(value: str) -> str:
    """Validate an HTTPS RDAP endpoint and reject non-public DNS answers."""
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
    else:
        try:
            answers = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise RDAPLookupError("RDAP endpoint DNS lookup failed.") from exc
        if not answers or any(
            not ipaddress.ip_address(answer[4][0]).is_global for answer in answers
        ):
            raise RDAPLookupError("RDAP endpoint has a non-public DNS answer.")
    return value


def _get_bounded_json(url: str, max_bytes: int) -> dict:
    """Read a JSON response incrementally and stop at the configured byte cap."""
    try:
        with httpx.stream(
            "GET",
            url,
            timeout=_TIMEOUT_SECONDS,
            follow_redirects=False,
            headers={"Accept": "application/rdap+json, application/json"},
        ) as response:
            if response.status_code != 200:
                raise RDAPLookupError("RDAP provider returned an unavailable status.")
            body = bytearray()
            for chunk in response.iter_bytes():
                body.extend(chunk)
                if len(body) > max_bytes:
                    raise RDAPLookupError("RDAP response exceeds the size limit.")
        payload = httpx.Response(200, content=bytes(body)).json()
    except (httpx.HTTPError, ValueError) as exc:
        raise RDAPLookupError("RDAP provider response is unavailable.") from exc
    if not isinstance(payload, dict):
        raise RDAPLookupError("RDAP response format is invalid.")
    return payload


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
                    return _safe_https_url(server)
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
    except (RDAPLookupError, httpx.HTTPError, ValueError, TypeError):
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
