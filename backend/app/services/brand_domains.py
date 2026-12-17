"""Small, explicit registry of legitimate organisation domains.

This registry is reference data for later impersonation checks. A match only
means that a hostname belongs to a listed official domain; it is not itself
a phishing verdict.
"""

from dataclasses import dataclass
import ipaddress


@dataclass(frozen=True)
class BrandDomain:
    """Identify an organisation and the official domain it controls."""

    name: str
    official_domain: str


# Keep this starter list intentionally small and easy to review.
# Add entries only after confirming the organisation's official domain.
_BRAND_DOMAINS = (
    BrandDomain("Google", "google.com"),
    BrandDomain("Microsoft", "microsoft.com"),
    BrandDomain("Apple", "apple.com"),
    BrandDomain("Amazon", "amazon.com"),
    BrandDomain("PayPal", "paypal.com"),
    BrandDomain("Facebook", "facebook.com"),
    BrandDomain("Instagram", "instagram.com"),
    BrandDomain("WhatsApp", "whatsapp.com"),
    BrandDomain("Netflix", "netflix.com"),
    BrandDomain("LinkedIn", "linkedin.com"),
    # Ghanaian banks listed by the Bank of Ghana; review these references when
    # the regulator updates its published institution directory.
    BrandDomain("Absa Bank Ghana", "absa.com.gh"),
    BrandDomain("Access Bank Ghana", "accessbankplc.com"),
    BrandDomain("Agricultural Development Bank", "agricbank.com"),
    BrandDomain("Bank of Africa Ghana", "boaghana.com"),
    BrandDomain("CalBank", "calbank.net"),
    BrandDomain("Consolidated Bank Ghana", "cbg.com.gh"),
    BrandDomain("Ecobank", "ecobank.com"),
    BrandDomain("Fidelity Bank Ghana", "fidelitybank.com.gh"),
    BrandDomain("First Atlantic Bank", "firstatlanticbank.com.gh"),
    BrandDomain("FBN Bank Ghana", "fbnbankghana.com"),
    BrandDomain("First National Bank Ghana", "firstnationalbank.com.gh"),
    BrandDomain("GCB Bank", "gcbbank.com.gh"),
    BrandDomain("Guaranty Trust Bank Ghana", "gtbghana.com"),
    BrandDomain("National Investment Bank Ghana", "nib-ghana.com"),
    BrandDomain("OmniBSIC Bank", "omnibsic.com.gh"),
    BrandDomain("Prudential Bank Ghana", "prudentialbank.com.gh"),
    BrandDomain("Republic Bank Ghana", "republicghana.com"),
    BrandDomain("Societe Generale Ghana", "societegenerale.com.gh"),
    BrandDomain("Stanbic Bank Ghana", "stanbicbank.com.gh"),
    BrandDomain("Standard Chartered", "sc.com"),
    BrandDomain("United Bank for Africa", "ubagroup.com"),
    BrandDomain("Universal Merchant Bank", "myumbbank.com"),
    BrandDomain("Zenith Bank Ghana", "zenithbank.com.gh"),
)


def normalize_hostname(hostname: str) -> str | None:
    """Return a canonical DNS hostname, or None when the input is invalid.

    Matching is case-insensitive, ignores a final DNS root dot, and converts
    internationalized labels to their ASCII IDNA form. URLs, ports, IP
    literals, and malformed hostnames are not accepted as registry keys.
    """
    if not isinstance(hostname, str):
        return None

    candidate = hostname.strip().rstrip(".").lower()
    if not candidate or any(character in candidate for character in "/\\:@?#"):
        return None

    # IP addresses are not organisation domain names in this registry.
    try:
        ipaddress.ip_address(candidate.strip("[]"))
    except ValueError:
        pass
    else:
        return None

    try:
        normalized = candidate.encode("idna").decode("ascii")
    except UnicodeError:
        return None

    if len(normalized) > 253:
        return None

    labels = normalized.split(".")
    if len(labels) < 2 or any(
        not label
        or len(label) > 63
        or label.startswith("-")
        or label.endswith("-")
        or not all(character.isalnum() or character == "-" for character in label)
        for label in labels
    ):
        return None

    return normalized


def find_trusted_brand(hostname: str) -> BrandDomain | None:
    """Find the listed organisation that owns this domain or a subdomain.

    The dot-boundary check prevents lookalike suffixes such as
    'google.com.example.net' and 'notgoogle.com' from matching Google.
    """
    normalized = normalize_hostname(hostname)
    if normalized is None:
        return None

    for brand in _BRAND_DOMAINS:
        official_domain = brand.official_domain
        if (
            normalized == official_domain
            or normalized.endswith(f".{official_domain}")
        ):
            return brand

    return None
