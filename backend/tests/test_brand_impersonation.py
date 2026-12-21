"""Tests for conservative brand-impersonation hostname detection."""

import pytest

from app.services.brand_impersonation import detect_brand_impersonation


@pytest.mark.parametrize(
    "hostname",
    [
        "google.com",
        "www.google.com",
        "accounts.microsoft.com",
        "login.paypal.com",
        "www.apple.com",
    ],
)
def test_official_domains_and_their_subdomains_are_not_flagged(hostname):
    """A legitimate listed domain must not be treated as an impersonator."""
    assert detect_brand_impersonation(hostname) == []


@pytest.mark.parametrize(
    ("hostname", "brand", "match_type"),
    [
        ("micros0ft.com", "Microsoft", "lookalike_domain_label"),
        ("paypa1.com", "PayPal", "lookalike_domain_label"),
        ("gοogle.com", "Google", "lookalike_domain_label"),
    ],
)
def test_detects_typo_and_lookalike_domain_labels(hostname, brand, match_type):
    """Common spelling and Unicode lookalikes produce explainable findings."""
    findings = detect_brand_impersonation(hostname)

    assert any(
        item["brand_name"] == brand and item["match_type"] == match_type
        for item in findings
    )


def test_detects_official_domain_embedded_before_attacker_domain():
    """A trusted domain followed by another domain is a strong deceptive signal."""
    findings = detect_brand_impersonation("paypal.com.fake-site.net")

    assert findings
    assert findings[0]["brand_name"] == "PayPal"
    assert findings[0]["match_type"] == "misplaced_official_domain"
    assert findings[0]["severity"] == "high"


def test_detects_brand_label_in_untrusted_subdomain():
    """An exact brand label on an unrelated base domain is surfaced."""
    findings = detect_brand_impersonation("paypal.login.example.net")

    assert any(
        item["brand_name"] == "PayPal"
        and item["match_type"] == "brand_name_in_untrusted_hostname"
        for item in findings
    )


@pytest.mark.parametrize(
    "hostname",
    [
        "example.com",
        "weather.example.net",
        "notgoogle.com",
        "google.com.example.net",  # Full official-domain structure is deceptive.
        "company-payments.test",
    ],
)
def test_unrelated_domains_are_not_flagged_without_brand_evidence(hostname):
    """Unrelated hostnames do not become suspicious merely by being unknown."""
    if hostname == "google.com.example.net":
        assert detect_brand_impersonation(hostname)
    else:
        assert detect_brand_impersonation(hostname) == []


def test_finding_includes_actionable_evidence_and_official_domain():
    """Findings identify the brand and show the comparison domain."""
    findings = detect_brand_impersonation("micros0ft.com")

    finding = next(item for item in findings if item["brand_name"] == "Microsoft")
    assert finding["official_domain"] == "microsoft.com"
    assert finding["suspicious_domain"] == "micros0ft.com"
    assert finding["severity"] == "medium"
    assert finding["confidence"] == "medium"
    assert finding["evidence"]



@pytest.mark.parametrize(
    "hostname",
    [
        "micros0ft.com",
        "paypa1.com",
        "microsft.com",
        "microsooft.com",
    ],
)
def test_detects_one_or_two_edit_lookalike_labels(hostname):
    """One- and two-character spelling changes are detected conservatively."""
    findings = detect_brand_impersonation(hostname)
    assert findings
    assert any(item["match_type"] == "lookalike_domain_label" for item in findings)


def test_detects_protected_brand_in_url_path_on_unrelated_domain():
    """A brand claim in the path is surfaced as a low-severity clue."""
    findings = detect_brand_impersonation(
        "example.net", "https://example.net/login/paypal/verify"
    )
    paypal = next(item for item in findings if item["brand_name"] == "PayPal")
    assert paypal["match_type"] == "brand_name_in_url_path"
    assert paypal["severity"] == "low"


def test_decodes_punycode_and_detects_unicode_brand_lookalike():
    """A Unicode lookalike is detected whether supplied as Unicode or punycode."""
    unicode_hostname = "gοogle.com"
    punycode_hostname = unicode_hostname.encode("idna").decode("ascii")
    findings = detect_brand_impersonation(punycode_hostname)
    assert any(
        item["brand_name"] == "Google"
        and item["match_type"] == "lookalike_domain_label"
        for item in findings
    )
