"""Perform bounded DNS lookups for a validated public domain."""

from concurrent.futures import ThreadPoolExecutor, as_completed
import ipaddress

import dns.exception
import dns.resolver

# Keep each query bounded so a slow DNS server cannot hold the request forever.
_QUERY_TIMEOUT_SECONDS = 1.0
_QUERY_LIFETIME_SECONDS = 2.0
_MAX_VALUES_PER_RECORD = 20
_MAX_VALUE_LENGTH = 1024

# These records provide basic domain configuration evidence, not a verdict.
_RECORD_TYPES = ("A", "AAAA", "MX", "NS", "TXT", "CAA", "SOA")


def _lookup_record(domain: str, record_type: str) -> dict[str, object]:
    """Resolve one DNS record type and convert expected DNS outcomes to data."""
    resolver = dns.resolver.Resolver(configure=True)
    resolver.timeout = _QUERY_TIMEOUT_SECONDS

    try:
        answer = resolver.resolve(
            domain,
            record_type,
            lifetime=_QUERY_LIFETIME_SECONDS,
            search=False,
        )
        values = [
            str(value.to_text())[:_MAX_VALUE_LENGTH]
            for value in list(answer)[:_MAX_VALUES_PER_RECORD]
        ]
        ttl = answer.rrset.ttl if answer.rrset is not None else None
        return {"status": "found", "values": values, "ttl_seconds": ttl}
    except dns.resolver.NXDOMAIN:
        return {"status": "domain_not_found", "values": [], "ttl_seconds": None}
    except dns.resolver.NoAnswer:
        return {"status": "no_records", "values": [], "ttl_seconds": None}
    except dns.resolver.NoNameservers:
        return {"status": "nameserver_error", "values": [], "ttl_seconds": None}
    except dns.exception.Timeout:
        return {"status": "timeout", "values": [], "ttl_seconds": None}
    except dns.exception.DNSException:
        return {"status": "lookup_error", "values": [], "ttl_seconds": None}


def _assess_ip_addresses(records: dict[str, dict[str, object]]) -> list[dict[str, object]]:
    """Classify A and AAAA answers without connecting to the returned addresses."""
    assessments: list[dict[str, object]] = []

    for record_type in ("A", "AAAA"):
        for value in records[record_type]["values"]:
            try:
                address = ipaddress.ip_address(value)
            except ValueError:
                # Ignore malformed resolver output rather than trusting it.
                continue

            assessments.append(
                {
                    "address": address.compressed,
                    "version": address.version,
                    "is_global": address.is_global,
                    "classification": (
                        "globally_routable" if address.is_global else "non_public"
                    ),
                }
            )

    return assessments


def inspect_domain(domain: str) -> dict[str, object]:
    """Inspect common DNS records concurrently with bounded per-query timeouts.

    This function performs DNS queries only. It never opens a connection to the
    domain or to any IP address returned by DNS.
    """
    results: dict[str, dict[str, object]] = {}

    # Run independent DNS lookups concurrently to keep total request time bounded.
    with ThreadPoolExecutor(max_workers=len(_RECORD_TYPES)) as executor:
        futures = {
            executor.submit(_lookup_record, domain, record_type): record_type
            for record_type in _RECORD_TYPES
        }
        for future in as_completed(futures):
            record_type = futures[future]
            try:
                results[record_type] = future.result()
            except Exception:
                # A single unexpected lookup failure should not discard other records.
                results[record_type] = {
                    "status": "lookup_error",
                    "values": [],
                    "ttl_seconds": None,
                }

    # Keep output order stable for predictable API responses and tests.
    ordered_results = {record_type: results[record_type] for record_type in _RECORD_TYPES}

    return {
        "domain": domain,
        "records": ordered_results,
        "ip_assessment": _assess_ip_addresses(ordered_results),
    }
