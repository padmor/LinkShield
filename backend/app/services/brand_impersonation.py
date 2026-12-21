"""Detect domains that imitate organisations in the trusted brand registry.

This module performs local hostname and optional URL-path analysis only. It
never fetches pages, resolves DNS, or makes a definitive claim of phishing.
"""

import ipaddress
import re
from urllib.parse import unquote, urlsplit

from app.services.brand_domains import (
    _BRAND_DOMAINS,
    find_trusted_brand,
    normalize_hostname,
)

# Map selected Unicode lookalikes. ASCII 0/1 substitutions are applied only
# during comparison with a known brand, never to the submitted hostname itself.
_CONFUSABLES = str.maketrans({
    "а": "a", "с": "c", "е": "e", "і": "i", "ј": "j",
    "о": "o", "р": "p", "ѕ": "s", "х": "x", "у": "y",
    "Α": "a", "Β": "b", "Ε": "e", "Ι": "i", "Κ": "k",
    "Μ": "m", "Ν": "n", "Ο": "o", "Ρ": "p", "Τ": "t",
    "Χ": "x", "α": "a", "β": "b", "ε": "e", "ι": "i",
    "κ": "k", "μ": "m", "ν": "n", "ο": "o", "ρ": "p",
    "τ": "t", "χ": "x",
})
_TARGETED_ASCII_CONFUSABLES = str.maketrans({"0": "o", "1": "l"})
_MIN_SIMILARITY = 0.80


def _to_comparable_label(label: str, *, targeted_ascii: bool = False) -> str:
    """Decode IDN labels and fold supported Unicode confusables."""
    try:
        unicode_label = label.encode("ascii").decode("idna")
    except (UnicodeError, UnicodeDecodeError):
        unicode_label = label
    comparable = unicode_label.translate(_CONFUSABLES).casefold()
    if targeted_ascii:
        comparable = comparable.translate(_TARGETED_ASCII_CONFUSABLES)
    return comparable


def _levenshtein_distance(left: str, right: str) -> int:
    """Return edit distance using memory bounded by the shorter string."""
    if len(left) < len(right):
        left, right = right, left
    previous = list(range(len(right) + 1))
    for row, left_char in enumerate(left, start=1):
        current = [row]
        for column, right_char in enumerate(right, start=1):
            current.append(min(
                current[-1] + 1,
                previous[column] + 1,
                previous[column - 1] + (left_char != right_char),
            ))
        previous = current
    return previous[-1]


def _similarity(left: str, right: str) -> float:
    """Return normalized similarity for evidence and ranking."""
    return 1.0 - (_levenshtein_distance(left, right) / max(len(left), len(right), 1))


def _finding(
    *, brand_name: str, official_domain: str, suspicious_domain: str,
    match_type: str, severity: str, confidence: str, evidence: str,
    similarity: float | None = None,
) -> dict[str, str | float | None]:
    """Build a consistent, explainable impersonation finding."""
    return {
        "brand_name": brand_name,
        "official_domain": official_domain,
        "suspicious_domain": suspicious_domain,
        "match_type": match_type,
        "severity": severity,
        "confidence": confidence,
        "similarity": round(similarity, 3) if similarity is not None else None,
        "description": (
            f"This domain may be imitating {brand_name}. "
            "The domain does not match the organisation's listed official domain."
        ),
        "evidence": evidence[:512],
    }


def detect_brand_impersonation(
    hostname: str, url: str | None = None
) -> list[dict[str, str | float | None]]:
    """Return strong brand-lookalike indicators for a hostname and optional URL.

    URL-path matches are supporting indicators only. Official domains and
    genuine subdomains are excluded. No finding is proof that a site is safe.
    """
    normalized = normalize_hostname(hostname)
    if normalized is None or find_trusted_brand(normalized) is not None:
        return []

    labels = normalized.split(".")
    comparable_labels = [_to_comparable_label(label) for label in labels]
    targeted_labels = [_to_comparable_label(label, targeted_ascii=True) for label in labels]
    findings: list[dict[str, str | float | None]] = []

    # Inspect the decoded path only when the supplied URL belongs to this host.
    path_text = ""
    if isinstance(url, str):
        try:
            parsed = urlsplit(url)
            url_host = normalize_hostname(parsed.hostname or "")
            if url_host == normalized and parsed.scheme in {"http", "https"}:
                path_text = unquote(parsed.path).casefold()
        except (TypeError, ValueError):
            path_text = ""

    for brand in _BRAND_DOMAINS:
        official_labels = brand.official_domain.split(".")
        brand_label = _to_comparable_label(official_labels[0], targeted_ascii=True)
        matched = False

        # An official domain embedded before an attacker-controlled suffix.
        for index in range(len(labels) - len(official_labels)):
            if labels[index:index + len(official_labels)] == official_labels:
                findings.append(_finding(
                    brand_name=brand.name, official_domain=brand.official_domain,
                    suspicious_domain=normalized, match_type="misplaced_official_domain",
                    severity="high", confidence="high",
                    evidence=f"The official domain {brand.official_domain} appears inside the hostname but is not its ending domain.",
                ))
                matched = True
                break

        if not matched and brand_label in comparable_labels[:-1]:
            matching_index = comparable_labels[:-1].index(brand_label)
            original_label = labels[matching_index]
            findings.append(_finding(
                brand_name=brand.name, official_domain=brand.official_domain,
                suspicious_domain=normalized,
                match_type="lookalike_domain_label" if original_label.startswith("xn--") else "brand_name_in_untrusted_hostname",
                severity="medium", confidence="medium" if original_label.startswith("xn--") else "high",
                evidence=f"The hostname contains the brand label {brand_label!r}, but is not under {brand.official_domain}.",
            ))
            matched = True

        # Compare each DNS label against the brand using edit distance 1–2.
        if not matched and len(brand_label) > 4:
            best: tuple[int, str] | None = None
            for original_label, comparable_label in zip(labels, targeted_labels):
                if comparable_label == brand_label and original_label == brand_label:
                    continue
                if brand_label in comparable_label and comparable_label != brand_label:
                    continue
                # A targeted 0/1 substitution is itself one strong edit signal.
                distance = 1 if comparable_label == brand_label else _levenshtein_distance(comparable_label, brand_label)
                if distance in {1, 2} and (best is None or distance < best[0]):
                    best = (distance, original_label)
            if best is not None:
                distance, original_label = best
                score = _similarity(_to_comparable_label(original_label, targeted_ascii=True), brand_label)
                findings.append(_finding(
                    brand_name=brand.name, official_domain=brand.official_domain,
                    suspicious_domain=normalized, match_type="lookalike_domain_label",
                    severity="medium", confidence="medium",
                    evidence=f"Domain label {original_label!r} is {distance} edit(s) from the {brand.name} label {brand_label!r}.",
                    similarity=score,
                ))
                matched = True

        # A protected brand in the URL path on an unrelated domain is a weak,
        # contextual clue; require a path-segment boundary to avoid substrings.
        if not matched and path_text:
            path_brand = re.search(rf"(?<![a-z0-9]){re.escape(brand_label)}(?![a-z0-9])", path_text)
            if path_brand:
                findings.append(_finding(
                    brand_name=brand.name, official_domain=brand.official_domain,
                    suspicious_domain=normalized, match_type="brand_name_in_url_path",
                    severity="low", confidence="medium",
                    evidence=f"The URL path contains the protected brand name {brand.name!r} on a domain outside {brand.official_domain}.",
                ))

    severity_rank = {"high": 2, "medium": 1, "low": 0}
    findings.sort(
        key=lambda item: (severity_rank[str(item["severity"])], str(item["brand_name"])),
        reverse=True,
    )
    return findings[:5]
