"""Detect domains that imitate organisations in the trusted brand registry.

This module performs local hostname analysis only. It does not fetch pages,
resolve DNS, or make a definitive claim that a domain is malicious.
"""

from difflib import SequenceMatcher

from app.services.brand_domains import (
    _BRAND_DOMAINS,
    find_trusted_brand,
    normalize_hostname,
)


# Map a small set of common Greek/Cyrillic lookalikes to Latin characters.
# This is a conservative signal, not a complete Unicode-confusables database.
_CONFUSABLES = str.maketrans(
    {
        "а": "a", "с": "c", "е": "e", "і": "i", "ј": "j",
        "о": "o", "р": "p", "ѕ": "s", "х": "x", "у": "y",
        "Α": "a", "Β": "b", "Ε": "e", "Ι": "i", "Κ": "k",
        "Μ": "m", "Ν": "n", "Ο": "o", "Ρ": "p", "Τ": "t",
        "Χ": "x", "α": "a", "β": "b", "ε": "e", "ι": "i",
        "κ": "k", "μ": "m", "ν": "n", "ο": "o", "ρ": "p", "τ": "t",
        "χ": "x",
    }
)

# Similarity must be high and there must be a meaningful difference.
_MIN_SIMILARITY = 0.80


def _to_comparable_label(label: str) -> str:
    """Decode IDNA labels and fold known lookalike characters."""
    try:
        unicode_label = label.encode("ascii").decode("idna")
    except (UnicodeError, UnicodeDecodeError):
        unicode_label = label
    return unicode_label.translate(_CONFUSABLES).casefold()


def _similarity(left: str, right: str) -> float:
    """Return a normalized similarity score between two domain labels."""
    return SequenceMatcher(None, left, right).ratio()


def _finding(
    *,
    brand_name: str,
    official_domain: str,
    suspicious_domain: str,
    match_type: str,
    severity: str,
    confidence: str,
    evidence: str,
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


def detect_brand_impersonation(hostname: str) -> list[dict[str, str | float | None]]:
    """Return suspicious brand-lookalike indicators for a hostname.

    Official domains and their genuine subdomains are excluded. A finding is
    returned only when the hostname contains a strong brand-specific signal:
    a misplaced official domain, an exact brand label on another domain, or
    a close spelling/lookalike match. Absence of a finding is not proof of safety.
    """
    normalized = normalize_hostname(hostname)
    if normalized is None or find_trusted_brand(normalized) is not None:
        return []

    labels = normalized.split(".")
    comparable_labels = [_to_comparable_label(label) for label in labels]
    findings: list[dict[str, str | float | None]] = []

    for brand in _BRAND_DOMAINS:
        official_labels = brand.official_domain.split(".")
        brand_label = _to_comparable_label(official_labels[0])

        # A full official domain embedded before another registrable domain
        # is a common deceptive structure, e.g. paypal.com.attacker.test.
        for index in range(len(labels) - len(official_labels)):
            if labels[index : index + len(official_labels)] == official_labels:
                findings.append(
                    _finding(
                        brand_name=brand.name,
                        official_domain=brand.official_domain,
                        suspicious_domain=normalized,
                        match_type="misplaced_official_domain",
                        severity="high",
                        confidence="high",
                        evidence=(
                            f"The official domain {brand.official_domain} appears "
                            "inside the hostname but is not its ending domain."
                        ),
                    )
                )
                break
        else:
            # Exact brand label on an unrelated domain can be used to mislead.
            if brand_label in comparable_labels[:-1]:
                matching_index = comparable_labels[:-1].index(brand_label)
                original_label = labels[matching_index]
                is_unicode_lookalike = original_label.startswith("xn--")
                findings.append(
                    _finding(
                        brand_name=brand.name,
                        official_domain=brand.official_domain,
                        suspicious_domain=normalized,
                        match_type=(
                            "lookalike_domain_label"
                            if is_unicode_lookalike
                            else "brand_name_in_untrusted_hostname"
                        ),
                        severity="medium",
                        confidence="medium" if is_unicode_lookalike else "high",
                        evidence=(
                            f"The hostname contains a Unicode lookalike of "
                            f"{brand.name}'s brand label."
                            if is_unicode_lookalike
                            else (
                                f"The hostname contains the exact brand label "
                                f"{brand_label!r}, but is not under "
                                f"{brand.official_domain}."
                            )
                        ),
                    )
                )
                continue

            # Compare individual labels, avoiding whole-hostname similarity
            # that can be distorted by attacker-controlled subdomain prefixes.
            best_match: tuple[float, str] | None = None
            for original_label, comparable_label in zip(labels, comparable_labels):
                # Do not treat a brand embedded in a longer unrelated word
                # (for example, "notgoogle") as a spelling imitation.
                if (
                    comparable_label == brand_label
                    or brand_label in comparable_label
                    or len(comparable_label) < 4
                ):
                    continue
                score = _similarity(comparable_label, brand_label)
                if best_match is None or score > best_match[0]:
                    best_match = (score, original_label)

            if best_match is not None and best_match[0] >= _MIN_SIMILARITY:
                score, matched_label = best_match
                findings.append(
                    _finding(
                        brand_name=brand.name,
                        official_domain=brand.official_domain,
                        suspicious_domain=normalized,
                        match_type="lookalike_domain_label",
                        severity="medium",
                        confidence="medium",
                        evidence=(
                            f"Domain label {matched_label!r} resembles the "
                            f"{brand.name} label {brand_label!r}."
                        ),
                        similarity=score,
                    )
                )

    # Prefer the strongest evidence and keep the output predictable.
    severity_rank = {"high": 2, "medium": 1}
    findings.sort(
        key=lambda item: (
            severity_rank[str(item["severity"])],
            str(item["brand_name"]),
        ),
        reverse=True,
    )
    return findings[:5]
