"""Detect explainable phishing indicators in a validated public URL.

The service combines local URL heuristics, trusted threat intelligence, and
the existing bounded DNS and TLS inspectors. It never downloads page content
or follows redirects.
"""

import ipaddress
from urllib.parse import urlsplit

import tldextract

from app.services.domain_inspection import inspect_domain
from app.services.https_inspection import inspect_https
from app.services.brand_impersonation import detect_brand_impersonation
from app.services.rdap_lookup import lookup_domain_age
from app.services.static_page_security import inspect_public_page
from app.services.threat_intelligence.service import check_url as check_threat_intelligence
from app.services.url_submission import normalize_submitted_url


# These terms are weak signals when found in a URL path, not proof of phishing.
_SENSITIVE_PATH_TERMS = (
    "account",
    "login",
    "password",
    "signin",
    "verify",
    "wallet",
)
_MAX_REPORTED_FINDINGS = 20


def _finding(
    category: str,
    severity: str,
    description: str,
    evidence: str,
) -> dict[str, str]:
    """Build one consistent, user-readable finding."""
    return {
        "category": category,
        "severity": severity,
        "description": description,
        "evidence": evidence[:512],
    }


def _prioritize_findings(
    findings: list[dict[str, str]],
) -> list[dict[str, str]]:
    """Remove duplicate evidence and keep the strongest signals in the report."""
    severity_rank = {"high": 3, "medium": 2, "low": 1}
    category_rank = {
        "threat_intelligence": 0,
        "brand_impersonation": 1,
        "credential_form": 2,
        "script_obfuscation": 3,
        "page_identity": 4,
        "dns": 5,
        "https": 6,
        "domain_age": 7,
        "hostname": 8,
        "domain_structure": 9,
        "url_pattern": 10,
    }

    # The same indicator may be reported by more than one inspection stage.
    unique: dict[tuple[str, str, str], dict[str, str]] = {}
    for item in findings:
        key = (
            item.get("category", ""),
            item.get("severity", ""),
            item.get("evidence", "").casefold(),
        )
        unique.setdefault(key, item)

    # Retain the most consequential findings before applying the response limit.
    return sorted(
        unique.values(),
        key=lambda item: (
            -severity_rank.get(item.get("severity", ""), 0),
            category_rank.get(item.get("category", ""), len(category_rank)),
        ),
    )


def _inspect_url_patterns(url: str, parsed) -> list[dict[str, str]]:
    """Identify suspicious URL shapes without requesting the submitted URL."""
    findings: list[dict[str, str]] = []

    # Long URLs can conceal destinations or carry unusually complex tracking data.
    if len(url) > 200:
        findings.append(
            _finding(
                "url_pattern",
                "low",
                "The submitted URL is unusually long.",
                f"URL length: {len(url)} characters",
            )
        )

    # Encoded control characters can make a URL harder to inspect consistently.
    lowered_url = url.lower()
    if any(token in lowered_url for token in ("%0a", "%0d", "%00")):
        findings.append(
            _finding(
                "url_pattern",
                "medium",
                "The URL contains encoded control characters.",
                "Encoded control-character sequence detected in the URL.",
            )
        )

    # Sensitive words in a path are common on legitimate sites, so severity is low.
    path_and_query = f"{parsed.path}?{parsed.query}".lower()
    matched_terms = [term for term in _SENSITIVE_PATH_TERMS if term in path_and_query]
    if matched_terms:
        findings.append(
            _finding(
                "url_pattern",
                "low",
                "The URL path contains terms often used in account or credential prompts.",
                ", ".join(matched_terms),
            )
        )

    return findings


def _inspect_hostname(hostname: str) -> list[dict[str, str]]:
    """Flag hostname characteristics that can be used to disguise destinations."""
    findings: list[dict[str, str]] = []

    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        address_literal = False
    else:
        address_literal = True

    if address_literal:
        findings.append(
            _finding(
                "hostname",
                "medium",
                "The URL uses an IP address instead of a domain name.",
                hostname,
            )
        )
        return findings

    labels = hostname.split(".")
    punycode_labels = [label for label in labels if label.startswith("xn--")]
    if punycode_labels:
        findings.append(
            _finding(
                "hostname",
                "medium",
                "The hostname contains internationalized (punycode) labels.",
                ", ".join(punycode_labels),
            )
        )

    # A deep hostname is not inherently malicious, but can obscure the true domain.
    if len(labels) >= 5:
        findings.append(
            _finding(
                "domain_structure",
                "low",
                "The hostname contains many subdomain levels.",
                hostname,
            )
        )

    return findings


def _has_usable_public_dns(domain_result: dict[str, object]) -> bool:
    """Return whether every resolved address is public and safe to inspect.

    Private or reserved DNS answers can result from split-horizon DNS,
    corporate networks, or local resolver behaviour. They must block network
    fetching, but they are not evidence that the website is a scam.
    """
    assessments = domain_result.get("ip_assessment", [])
    if not isinstance(assessments, list) or not assessments:
        return False

    # A mixed public/private answer is not usable because safe fetching rejects
    # the entire destination set rather than choosing only the public address.
    return all(
        isinstance(item, dict) and item.get("is_global") is True
        for item in assessments
    )


def _inspect_tls(tls_result: dict[str, object]) -> list[dict[str, str]]:
    """Report certificate verification problems without treating HTTP as phishing."""
    findings: list[dict[str, str]] = []
    certificate = tls_result.get("certificate")

    if not isinstance(certificate, dict):
        return findings

    certificate_status = certificate.get("status")
    if certificate_status in {
        "expired",
        "not_yet_valid",
        "hostname_mismatch",
        "untrusted",
    }:
        findings.append(
            _finding(
                "https",
                "medium",
                "The HTTPS certificate did not pass verification.",
                str(certificate_status),
            )
        )

    return findings


def _inspect_threat_intelligence(result: dict[str, object]) -> list[dict[str, str]]:
    """Convert a verified provider match into a high-severity finding."""
    if result.get("status") != "match":
        return []

    detail_url = result.get("detail_url")
    source = str(result.get("source") or "Threat intelligence provider")
    match_scope = str(result.get("match_scope") or "reported URL")
    checked_at = result.get("checked_at")
    evidence = f"Verified phishing report from {source}; match scope: {match_scope}."
    if isinstance(checked_at, str):
        evidence = f"{evidence} Checked at: {checked_at}."
    if isinstance(detail_url, str):
        evidence = f"{evidence} Report: {detail_url}"

    return [
        _finding(
            "threat_intelligence",
            "high",
            "This URL matches a verified phishing report in a trusted threat-intelligence source.",
            evidence,
        )
    ]


# Use the package's bundled Public Suffix List snapshot; no network refresh occurs.
_PUBLIC_SUFFIX_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())


def _registered_domain(hostname: str) -> str | None:
    """Derive the eTLD+1 from the bundled public suffix snapshot."""
    try:
        ipaddress.ip_address(hostname)
        return None
    except ValueError:
        pass
    extracted = _PUBLIC_SUFFIX_EXTRACTOR(hostname.lower().rstrip("."))
    return extracted.top_domain_under_public_suffix or None

def _inspect_domain_age(
    domain: str, *, corroborated: bool = False
) -> tuple[str, list[dict[str, str]]]:
    """Convert RDAP registration age into a cautious phishing indicator."""
    result = lookup_domain_age(domain)
    status = str(result.get("status", "unavailable"))
    if status != "available":
        return "unavailable", []
    severity = result.get("severity")
    if severity not in {"high", "medium"}:
        return "available", []
    # A very new domain alone is not enough to label a site dangerous.
    if severity == "high" and not corroborated:
        severity = "medium"
    age_days = result.get("age_days")
    description = (
        "The domain was registered very recently. New domains can be legitimate, "
        "so this is a supporting signal rather than proof of phishing."
    )
    return "available", [
        _finding(
            "domain_age",
            str(severity),
            description,
            f"Registered domain: {domain}; age: {age_days} days.",
        )
    ]


def detect_phishing(url: str) -> dict[str, object]:
    """Assess URL, threat-intelligence, DNS, and TLS evidence.

    DNS and TLS failures are treated as unavailable evidence. No webpage is
    fetched, and the existing TLS inspector pins connections to public IPs.
    """
    normalized = normalize_submitted_url(url)
    normalized_url = str(normalized["normalized_url"])
    hostname = str(normalized["hostname"])
    parsed = urlsplit(normalized_url)

    findings = _inspect_url_patterns(normalized_url, parsed)
    findings.extend(_inspect_hostname(hostname))

    # Offline brand analysis runs even when DNS, TLS, or threat intelligence is unavailable.
    brand_matches = detect_brand_impersonation(hostname, normalized_url)
    for brand_match in brand_matches:
        findings.append(
            _finding(
                "brand_impersonation",
                str(brand_match["severity"]),
                str(brand_match["description"]),
                str(brand_match["evidence"]),
            )
        )

    # RDAP is optional. A young domain becomes high severity only with another signal.
    registered_domain = _registered_domain(hostname)
    domain_registration_status = "unavailable"
    if registered_domain is not None:
        try:
            has_contextual_signal = bool(brand_matches) or any(
                term in parsed.path.casefold() for term in _SENSITIVE_PATH_TERMS
            )
            domain_registration_status, age_findings = _inspect_domain_age(
                registered_domain,
                corroborated=has_contextual_signal,
            )
            findings.extend(age_findings)
        except Exception:
            domain_registration_status = "unavailable"

    domain_result: dict[str, object] | None = None
    tls_result: dict[str, object] | None = None

    # Keep the two existing network inspectors isolated: either may fail while
    # local URL checks and the other inspection can still provide useful evidence.
    try:
        domain_result = inspect_domain(hostname)
    except Exception:
        domain_result = None

    try:
        tls_result = inspect_https(hostname)
        findings.extend(_inspect_tls(tls_result))
    except Exception:
        tls_result = None

    # Threat intelligence is independent of DNS/TLS and has its own failure state.
    threat_result = check_threat_intelligence(normalized_url)
    threat_status = str(threat_result.get("status", "unavailable"))
    if threat_status not in {"match", "no_match", "unavailable"}:
        threat_status = "unavailable"
    findings.extend(_inspect_threat_intelligence(threat_result))

    # Static HTML inspection reuses the pinned fetcher. It never executes scripts,
    # follows extracted links, or submits forms. Failure is missing evidence only.
    has_page_corroboration = bool(brand_matches) or domain_registration_status == "available" and any(
        item.get("category") == "domain_age" for item in findings
    )
    page_inspection_status = "unavailable"
    page_inspection_message: str | None = None
    page_inspection_reason: str | None = None
    try:
        page_inspection = inspect_public_page(
            normalized_url,
            corroborated_domain=has_page_corroboration,
        )
        page_inspection_status = page_inspection.status
        page_inspection_message = getattr(page_inspection, "unavailable_message", None)
        page_inspection_reason = getattr(page_inspection, "unavailable_reason", None)
        findings.extend(page_inspection.findings)
    except Exception:
        # Static page inspection is optional and must not crash a URL assessment.
        page_inspection_status = "unavailable"
        page_inspection_reason = "scanner_error"
        page_inspection_message = (
            "LinkShield could not complete this page check because of an internal problem."
        )

    # Deduplicate and prioritize evidence so severe findings are not truncated.
    findings = _prioritize_findings(findings)[:_MAX_REPORTED_FINDINGS]

    severity_order = {"low": 1, "medium": 2, "high": 3}
    highest_severity = max(
        (severity_order[item["severity"]] for item in findings),
        default=0,
    )

    if findings:
        status = "suspicious"
        risk_level = {1: "low", 2: "medium", 3: "high"}[highest_severity]
    elif (
        domain_result is None
        or tls_result is None
        or not any(
            isinstance(domain_result.get("records", {}).get(record_type), dict)
            and domain_result["records"][record_type].get("status") == "found"
            for record_type in ("A", "AAAA")
        )
        or not _has_usable_public_dns(domain_result)
        or tls_result.get("connection", {}).get("status") not in {"connected", "error"}
    ):
        # Missing or unsafe-to-fetch DNS/TLS evidence is never a clean verdict.
        status = "inconclusive"
        risk_level = "unknown"
    else:
        # A lack of indicators is not a guarantee that a website is safe.
        status = "no_obvious_threat"
        risk_level = "low"

    return {
        "status": status,
        "risk_level": risk_level,
        "url": normalized_url,
        "findings": findings,
        "threat_intelligence_status": threat_status,
        "threat_intelligence_source": threat_result.get("source"),
        "threat_intelligence_match_scope": threat_result.get("match_scope"),
        "threat_intelligence_checked_at": threat_result.get("checked_at"),
        "threat_intelligence_unavailable_reason": threat_result.get("reason"),
        "domain_registration_status": domain_registration_status,
        "static_page_inspection_status": page_inspection_status,
        "static_page_inspection_reason": page_inspection_reason,
        "static_page_inspection_message": page_inspection_message,
        "message": (
            "Phishing indicator inspection completed. Automated findings are "
            "informational and cannot guarantee that a website is safe."
        ),
    }
