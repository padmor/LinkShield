"""Tests for trusted organisation-domain reference data."""

import pytest

from app.services.brand_domains import (
    find_trusted_brand,
    normalize_hostname,
)


@pytest.mark.parametrize(
    ("hostname", "expected_name", "expected_domain"),
    [
        ("google.com", "Google", "google.com"),
        ("www.microsoft.com", "Microsoft", "microsoft.com"),
        ("apple.com", "Apple", "apple.com"),
        ("paypal.com", "PayPal", "paypal.com"),
        ("instagram.com", "Instagram", "instagram.com"),
        ("www.gcbbank.com.gh", "GCB Bank", "gcbbank.com.gh"),
        ("online.fidelitybank.com.gh", "Fidelity Bank Ghana", "fidelitybank.com.gh"),
        ("ghana.accessbankplc.com", "Access Bank Ghana", "accessbankplc.com"),
    ],
)
def test_finds_known_official_domains(hostname, expected_name, expected_domain):
    """Known organisation domains resolve to their explicit registry entry."""
    brand = find_trusted_brand(hostname)

    assert brand is not None
    assert brand.name == expected_name
    assert brand.official_domain == expected_domain


@pytest.mark.parametrize(
    "hostname",
    [
        "WWW.GOOGLE.COM",
        "Google.Com.",
        "accounts.google.com",
        "mail.google.com.",
    ],
)
def test_matching_is_case_insensitive_and_accepts_subdomains(hostname):
    """A listed official domain also covers its genuine DNS subdomains."""
    brand = find_trusted_brand(hostname)

    assert brand is not None
    assert brand.name == "Google"
    assert brand.official_domain == "google.com"


@pytest.mark.parametrize(
    "hostname",
    [
        "google.com.example.net",
        "notgoogle.com",
        "google-login.example",
        "example.com",
        "unknown-company.test",
    ],
)
def test_unknown_and_lookalike_suffix_domains_do_not_match(hostname):
    """A brand name appearing elsewhere in a hostname is not an ownership match."""
    assert find_trusted_brand(hostname) is None


@pytest.mark.parametrize(
    "hostname",
    [
        "",
        "   ",
        "https://google.com",
        "google.com:443",
        "google..com",
        "-google.com",
        "google-.com",
        "192.168.1.1",
        "[2001:db8::1]",
    ],
)
def test_invalid_hostname_inputs_are_rejected(hostname):
    """The registry accepts hostnames only, not URLs, ports, or IP literals."""
    assert normalize_hostname(hostname) is None
    assert find_trusted_brand(hostname) is None


def test_normalize_hostname_converts_internationalized_domain():
    """Unicode hostnames are normalized to the same ASCII IDNA representation."""
    assert normalize_hostname("BÜCHER.example.") == "xn--bcher-kva.example"
