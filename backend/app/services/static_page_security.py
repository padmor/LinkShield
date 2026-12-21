"""Inspect fetched static pages for corroborating phishing indicators.

The page is fetched only through the SSRF-resistant pinned fetcher. This module
parses bounded HTML and never executes scripts, follows page links, or submits
forms. Form values are never retained.
"""

from __future__ import annotations

from dataclasses import dataclass
from html.parser import HTMLParser
import re
from urllib.parse import urlsplit

from app.services.brand_domains import _BRAND_DOMAINS, find_trusted_brand
from app.services.form_credential_detection import inspect_form_credentials
from app.services.page_content_inspection import inspect_page_content
from app.services.safe_website_fetcher import SafeFetchError, fetch_public_html

_MAX_INLINE_SCRIPTS = 20
_MAX_SCRIPT_CHARS = 16_384
_SCRIPT_PATTERNS = (
    (re.compile(r"\beval\s*\(\s*atob\s*\(", re.IGNORECASE), "eval(atob(...))"),
    (re.compile(r"\bdocument\s*\.\s*write\s*\(\s*unescape\s*\(", re.IGNORECASE), "document.write(unescape(...))"),
    (re.compile(r"\bFunction\s*\(\s*atob\s*\(", re.IGNORECASE), "Function(atob(...))"),
)


@dataclass(frozen=True)
class StaticPageInspection:
    """Bounded findings and availability for one fetched page."""

    status: str
    findings: tuple[dict[str, str], ...]
    unavailable_reason: str | None = None
    unavailable_message: str | None = None


_UNAVAILABLE_MESSAGES = {
    "dns_lookup_failed": "LinkShield could not find the website.",
    "dns_no_public_address": "LinkShield could not find a public website address.",
    "connection_timeout": "The website did not respond in time.",
    "connection_failed": "LinkShield could not connect to the website.",
    "tls_error": "LinkShield could not verify the website's secure connection.",
    "unsupported_content": "The website did not provide a page format LinkShield can check.",
    "unsupported_response": "The website uses a page format LinkShield cannot check yet.",
    "access_blocked": "The website did not allow LinkShield to view its page.",
    "response_too_large": "The website page was too large for LinkShield to check safely.",
    "invalid_response": "The website returned information LinkShield could not read.",
    "redirect_restricted": "The website redirected in a way LinkShield could not safely follow.",
    "unsafe_destination": "LinkShield stopped because the website led to an address it cannot safely check.",
    "unsupported_port": "The website uses an address LinkShield does not check.",
    "invalid_url": "The website address could not be checked.",
    "fetch_failed": "LinkShield could not check the website page.",
    "scanner_error": "LinkShield could not complete this page check because of an internal problem.",
}


def _unavailable(reason: str) -> StaticPageInspection:
    """Return a safe explanation without exposing network or server details."""
    return StaticPageInspection(
        status="unavailable",
        findings=(),
        unavailable_reason=reason,
        unavailable_message=_UNAVAILABLE_MESSAGES.get(
            reason,
            _UNAVAILABLE_MESSAGES["scanner_error"],
        ),
    )


class _InlineScriptParser(HTMLParser):
    """Collect a small bounded sample of inline script text only."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.scripts: list[str] = []
        self._current: list[str] | None = None
        self._length = 0
        self.truncated = False

    def handle_starttag(self, tag: str, attrs) -> None:
        if tag.lower() != "script":
            return
        attributes = {key.lower(): value or "" for key, value in attrs}
        # External scripts are never fetched or inspected.
        if attributes.get("src"):
            self._current = None
        elif len(self.scripts) < _MAX_INLINE_SCRIPTS:
            self._current = []
        else:
            self.truncated = True
            self._current = None

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "script" and self._current is not None:
            self.scripts.append("".join(self._current))
            self._current = None

    def handle_data(self, data: str) -> None:
        if self._current is None:
            return
        remaining = _MAX_SCRIPT_CHARS - self._length
        if remaining <= 0:
            self.truncated = True
            return
        chunk = data[:remaining]
        self._current.append(chunk)
        self._length += len(chunk)
        if len(data) > remaining:
            self.truncated = True


def _finding(category: str, severity: str, description: str, evidence: str) -> dict[str, str]:
    """Return the stable public finding shape with bounded evidence."""
    return {
        "category": category,
        "severity": severity,
        "description": description,
        "evidence": evidence[:512],
    }


def _brand_claim_findings(title: str, headings: tuple[str, ...], hostname: str) -> list[dict[str, str]]:
    """Flag a protected brand claim in page identity on an unrelated domain."""
    trusted_brand = find_trusted_brand(hostname)
    if trusted_brand is not None:
        return []

    identity_text = " ".join((title, *headings[:3])).casefold()
    findings: list[dict[str, str]] = []

    # A page title and primary heading claiming different protected brands is
    # a stronger identity conflict than a generic title/heading difference.
    if title and headings:
        title_brands = {
            brand.name for brand in _BRAND_DOMAINS
            if re.search(rf"(?<![a-z0-9]){re.escape(brand.name.casefold())}(?![a-z0-9])", title.casefold())
        }
        heading_brands = {
            brand.name for brand in _BRAND_DOMAINS
            if re.search(rf"(?<![a-z0-9]){re.escape(brand.name.casefold())}(?![a-z0-9])", headings[0].casefold())
        }
        if title_brands and heading_brands and title_brands.isdisjoint(heading_brands):
            findings.append(_finding(
                "page_identity",
                "medium",
                "The page title and main heading claim different protected brands.",
                f"Title brands: {', '.join(sorted(title_brands))}; main heading brands: {', '.join(sorted(heading_brands))}.",
            ))

    # Avoid flagging ordinary articles or merchant pages that merely mention
    # a brand. Page identity must also contain a credential or account cue.
    identity_cues = re.compile(
        r"\b(login|log in|sign in|signin|account|verify|verification|support|security|wallet|password|payment)\b",
        re.IGNORECASE,
    )
    if not identity_cues.search(identity_text):
        return findings

    for brand in _BRAND_DOMAINS:
        if re.search(rf"(?<![a-z0-9]){re.escape(brand.name.casefold())}(?![a-z0-9])", identity_text):
            findings.append(_finding(
                "brand_impersonation",
                "medium",
                f"The page identity claims an association with {brand.name}, but the domain is not its listed official domain.",
                f"Page title or heading mentions {brand.name}; inspected hostname: {hostname}; official domain: {brand.official_domain}.",
            ))
            break
    return findings



_URGENCY_PATTERNS = (
    re.compile(r"\b(act now|immediately|urgent|expires today|within 24 hours)\b", re.IGNORECASE),
)
_DECEPTIVE_ACTION_PATTERNS = (
    re.compile(r"\b(account suspended|verify your account|confirm your password|payment required|pay now|account will be closed)\b", re.IGNORECASE),
)
_HIGH_PRESSURE_PAYMENT_PATTERNS = (
    re.compile(r"\b(gift card|wire transfer|bitcoin|cryptocurrency|crypto wallet)\b", re.IGNORECASE),
)


def _scam_copy_findings(title: str, headings: tuple[str, ...], visible_text: str) -> list[dict[str, str]]:
    """Flag only combinations of pressure language and a deceptive action request."""
    page_copy = " ".join((title, *headings, visible_text))[:20_000]
    urgency = next((match.group(0) for pattern in _URGENCY_PATTERNS for match in pattern.finditer(page_copy)), None)
    action = next((match.group(0) for pattern in _DECEPTIVE_ACTION_PATTERNS for match in pattern.finditer(page_copy)), None)
    payment = next((match.group(0) for pattern in _HIGH_PRESSURE_PAYMENT_PATTERNS for match in pattern.finditer(page_copy)), None)

    if not urgency or not (action or payment):
        return []

    evidence_parts = [f"Urgency wording: {urgency}"]
    if action:
        evidence_parts.append(f"Action request: {action}")
    if payment:
        evidence_parts.append(f"Payment wording: {payment}")
    return [_finding(
        "scam_behavior",
        "medium",
        "The page combines pressure language with a request that could lead visitors to share information or make a payment.",
        "; ".join(evidence_parts),
    )]


def inspect_public_page(
    url: str,
    *,
    corroborated_domain: bool = False,
) -> StaticPageInspection:
    """Fetch and inspect a public HTML page using bounded static-only checks.

    Fetch errors are represented as unavailable evidence. They do not erase
    successful DNS/TLS checks or become a phishing finding by themselves.
    """
    try:
        fetched = fetch_public_html(url)
        page = inspect_page_content(fetched.html, fetched.final_url)
        forms = inspect_form_credentials(fetched.html, fetched.final_url)
    except SafeFetchError as exc:
        return _unavailable(exc.reason)
    except (ValueError, OSError, TimeoutError):
        return _unavailable("fetch_failed")
    except Exception:
        # A provider or parser failure is missing evidence, never proof of safety.
        return _unavailable("scanner_error")

    hostname = (urlsplit(fetched.final_url).hostname or "").lower()
    findings: list[dict[str, str]] = []

    # A brand in the title or primary headings is meaningful only on an
    # unrelated registered domain; the curated registry limits false matches.
    page_identity_findings = _brand_claim_findings(page.title, page.headings, hostname)
    findings.extend(page_identity_findings)
    findings.extend(_scam_copy_findings(page.title, page.headings, page.visible_text))
    page_claims_protected_brand = any(
        item["category"] == "brand_impersonation"
        for item in page_identity_findings
    )

    for form in forms.forms:
        categories = {field.category for field in form.fields}
        sensitive = categories.intersection({
            "password", "email", "username", "one_time_code", "payment_card", "banking", "identity", "personal_information"
        })
        if not sensitive:
            continue

        if form.is_external_action and sensitive.difference({"email", "username"}):
            # Third-party processors are common on legitimate sites. An
            # external destination alone is a warning, not proof of phishing.
            findings.append(_finding(
                "credential_form",
                "medium",
                "A form requests sensitive information and sends it to a different domain.",
                f"Sensitive field types: {', '.join(sorted(sensitive))}; form action host: {urlsplit(form.action_url).hostname or 'unknown'}.",
            ))
        if form.is_insecure_action:
            findings.append(_finding(
                "credential_form",
                "high",
                "A form on an HTTPS page sends sensitive information to an HTTP destination.",
                "The form action uses unencrypted HTTP.",
            ))
        if form.method == "get":
            findings.append(_finding(
                "credential_form",
                "medium",
                "A form requests sensitive information using GET, which can expose submitted values in URLs.",
                f"Sensitive field types: {', '.join(sorted(sensitive))}.",
            ))
        if (
            categories.intersection({"password", "payment_card", "banking", "identity"})
            and (corroborated_domain or page_claims_protected_brand)
        ):
            findings.append(_finding(
                "credential_form",
                "high",
                "A sensitive information form appears alongside evidence of a possible brand impersonation or suspicious domain.",
                "Sensitive information fields were detected together with a protected brand claim or another suspicious domain signal.",
            ))

    # Inspect inline scripts only. No code is evaluated and external scripts
    # are neither downloaded nor followed.
    script_parser = _InlineScriptParser()
    try:
        script_parser.feed(fetched.html)
        script_parser.close()
    except Exception:
        script_parser.scripts = []

    for script in script_parser.scripts:
        for pattern, label in _SCRIPT_PATTERNS:
            if pattern.search(script):
                findings.append(_finding(
                    "script_obfuscation",
                    "medium",
                    "The page contains an inline script pattern commonly used to conceal dynamically decoded code.",
                    f"Matched static pattern: {label}. The script was not executed.",
                ))
                break
        if any(item["category"] == "script_obfuscation" for item in findings):
            break

    # Deduplicate identical indicators and keep the response bounded.
    unique: list[dict[str, str]] = []
    seen: set[tuple[str, str, str]] = set()
    for item in findings:
        key = (item["category"], item["severity"], item["evidence"])
        if key not in seen:
            seen.add(key)
            unique.append(item)
    return StaticPageInspection(status="available", findings=tuple(unique[:10]))
