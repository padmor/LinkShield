"""Inspect static HTML forms for phishing-related credential collection signals.

This module only describes form structure and field intent. It never reads field
values, submits forms, follows form actions, or executes page scripts.
"""

from __future__ import annotations

from dataclasses import dataclass
from html.parser import HTMLParser
import re
from urllib.parse import urljoin, urlsplit, urlunsplit


_MAX_HTML_CHARS = 1_048_576
_MAX_FORMS = 20
_MAX_FIELDS_PER_FORM = 30
_MAX_TEXT_CHARS = 256
_MAX_ACTION_URL_CHARS = 2_048

_USERNAME_TERMS = ("username", "user name", "user id", "login id")
_PAYMENT_TERMS = (
    "card number", "credit card", "debit card", "cardholder",
    "cvv", "cvc", "expiry date", "expiration date",
)
_BANKING_TERMS = (
    "account number", "bank account", "routing number", "sort code",
    "iban", "swift code",
)
_IDENTITY_TERMS = (
    "passport number", "passport", "national id", "national identification",
    "ghana card", "social security number", "ssn", "identity number",
)
_PERSONAL_INFORMATION_TERMS = (
    "date of birth", "birth date", "phone number", "mobile number",
    "home address", "residential address", "postal address",
)
_OTP_TERMS = (
    "one-time code", "one time code", "verification code", "security code",
    "authentication code", "otp", "2fa code",
)


class FormCredentialInspectionError(ValueError):
    """Raised when page HTML or its URL cannot be inspected safely."""


@dataclass(frozen=True)
class FormField:
    """A form control's non-value metadata and inferred purpose."""

    field_type: str
    name: str
    label: str
    placeholder: str
    autocomplete: str
    category: str


@dataclass(frozen=True)
class FormInspection:
    """Bounded structural evidence for one HTML form."""

    action_url: str
    method: str
    is_external_action: bool
    is_insecure_action: bool
    fields: tuple[FormField, ...]
    submit_text: str
    fields_truncated: bool
    indicators: tuple[str, ...]


@dataclass(frozen=True)
class FormCredentialInspection:
    """All bounded form findings extracted from one static page."""

    page_url: str
    forms: tuple[FormInspection, ...]
    forms_truncated: bool


def _clean(value: str, limit: int = _MAX_TEXT_CHARS) -> str:
    """Collapse untrusted markup text and cap the retained length."""
    return re.sub(r"\s+", " ", value).strip()[:limit]


def _normalized_host(url: str) -> str:
    """Return a lower-case IDNA hostname for same-site comparisons."""
    hostname = (urlsplit(url).hostname or "").rstrip(".")
    return hostname.encode("idna").decode("ascii").lower()


def _safe_action_url(page_url: str, action: str) -> str:
    """Resolve a form action while dropping query values and fragments."""
    candidate = action.strip() or page_url
    if any(ord(char) < 32 for char in candidate):
        raise ValueError("Invalid form action.")
    resolved = urljoin(page_url, candidate)
    parsed = urlsplit(resolved)
    if (
        parsed.scheme.lower() not in {"http", "https"}
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
    ):
        raise ValueError("Form action must be a normal web URL.")
    port = parsed.port
    host = _normalized_host(resolved)
    netloc = f"[{host}]" if ":" in host else host
    if port is not None:
        netloc = f"{netloc}:{port}"
    safe_url = urlunsplit((parsed.scheme.lower(), netloc, parsed.path or "/", "", ""))
    if len(safe_url) > _MAX_ACTION_URL_CHARS:
        raise ValueError("Form action exceeds the inspection limit.")
    return safe_url


def _classify_field(
    field_type: str,
    name: str,
    label: str,
    placeholder: str,
    autocomplete: str,
) -> str:
    """Infer the kind of information a control requests without reading values."""
    clues = " ".join((field_type, name, label, placeholder, autocomplete)).casefold()
    compact = re.sub(r"[_-]+", " ", clues)

    if field_type == "password" or "current-password" in autocomplete or "new-password" in autocomplete:
        return "password"
    if field_type == "email" or "email" in compact:
        return "email"
    if any(term in compact for term in _PAYMENT_TERMS):
        return "payment_card"
    if any(term in compact for term in _BANKING_TERMS):
        return "banking"
    if any(term in compact for term in _IDENTITY_TERMS):
        return "identity"
    if any(term in compact for term in _PERSONAL_INFORMATION_TERMS):
        return "personal_information"
    if any(term in compact for term in _OTP_TERMS):
        return "one_time_code"
    if any(term in compact for term in _USERNAME_TERMS) or autocomplete == "username":
        return "username"
    return "other"


class _FormParser(HTMLParser):
    """Extract form controls and label text from untrusted static HTML."""

    def __init__(self, page_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.page_url = page_url
        self.forms: list[dict] = []
        self.forms_truncated = False
        self.current_form: dict | None = None
        self.labels_by_id: dict[str, str] = {}
        self.current_label: dict | None = None
        self.current_button: list[str] | None = None
        self.suppressed_depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = {key.lower(): value or "" for key, value in attrs}
        if tag in {"script", "style", "template", "svg", "noscript"}:
            self.suppressed_depth += 1
            return
        if self.suppressed_depth:
            return

        if tag == "label":
            self.current_label = {
                "for": attributes.get("for", ""),
                "text": "",
                "field_index": (
                    len(self.current_form["fields"])
                    if self.current_form is not None else None
                ),
            }
        elif tag == "form":
            if len(self.forms) >= _MAX_FORMS:
                self.forms_truncated = True
                self.current_form = None
                return
            raw_action = attributes.get("action", "")
            try:
                action_url = _safe_action_url(self.page_url, raw_action)
            except ValueError:
                action_url = ""
            self.current_form = {
                "action_url": action_url,
                "method": (attributes.get("method", "get") or "get").lower(),
                "fields": [],
                "submit_text": [],
                "fields_truncated": False,
            }
            self.forms.append(self.current_form)
        elif (
            tag in {"input", "select", "textarea"}
            and self.current_form is not None
            and not (
                tag == "input"
                and attributes.get("type", "text").lower() in {"submit", "image", "button"}
            )
        ):
            if len(self.current_form["fields"]) >= _MAX_FIELDS_PER_FORM:
                self.current_form["fields_truncated"] = True
                return
            field_type = (
                attributes.get("type", "text").lower()
                if tag == "input" else tag
            )
            # Intentionally never read or retain the HTML value attribute.
            self.current_form["fields"].append({
                "field_type": field_type[:32],
                "name": _clean(attributes.get("name", "")),
                "id": _clean(attributes.get("id", "")),
                "label": "",
                "placeholder": _clean(attributes.get("placeholder", "")),
                "autocomplete": _clean(attributes.get("autocomplete", ""), 64).lower(),
            })
        elif tag == "button" and self.current_form is not None:
            if attributes.get("type", "submit").lower() == "submit":
                self.current_button = []
        elif tag == "input" and self.current_form is not None:
            if attributes.get("type", "").lower() == "submit":
                # Do not inspect the input value; use a neutral button label.
                self.current_form["submit_text"].append("Submit")

    def handle_endtag(self, tag: str) -> None:
        if self.suppressed_depth:
            if tag in {"script", "style", "template", "svg", "noscript"}:
                self.suppressed_depth -= 1
            return
        if tag == "label" and self.current_label is not None:
            label_text = _clean(self.current_label["text"])
            label_for = self.current_label["for"]
            if label_for:
                self.labels_by_id[label_for] = label_text
            elif (
                self.current_form is not None
                and self.current_label["field_index"] is not None
            ):
                index = self.current_label["field_index"]
                if index < len(self.current_form["fields"]):
                    self.current_form["fields"][index]["label"] = label_text
            self.current_label = None
        elif tag == "button" and self.current_button is not None:
            if self.current_form is not None:
                self.current_form["submit_text"].append(
                    _clean(" ".join(self.current_button))
                )
            self.current_button = None
        elif tag == "form":
            self.current_form = None

    def handle_data(self, data: str) -> None:
        if self.suppressed_depth:
            return
        if self.current_label is not None:
            self.current_label["text"] += data
        if self.current_button is not None:
            self.current_button.append(data)
        if self.current_form is not None and self.current_label is None:
            # Retain only visible submit-button copy, not arbitrary form text.
            return


def inspect_form_credentials(html: str, page_url: str) -> FormCredentialInspection:
    """Inspect static form structure and classify requested information.

    Form actions are recorded but never contacted. Field values are never read
    or returned, and this function does not execute scripts or submit forms.
    """
    if not isinstance(html, str):
        raise FormCredentialInspectionError("HTML content must be text.")
    if len(html) > _MAX_HTML_CHARS:
        raise FormCredentialInspectionError("HTML content exceeds the inspection limit.")
    try:
        parsed = urlsplit(page_url)
        if (
            parsed.scheme.lower() not in {"http", "https"}
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
        ):
            raise ValueError("Invalid page URL.")
        parsed.port
        normalized_page_url = urlunsplit((
            parsed.scheme.lower(), parsed.netloc, parsed.path or "/", "", ""
        ))
        page_host = _normalized_host(normalized_page_url)
    except (AttributeError, TypeError, UnicodeError, ValueError) as exc:
        raise FormCredentialInspectionError(
            "A valid HTTP or HTTPS page URL is required."
        ) from exc

    parser = _FormParser(normalized_page_url)
    try:
        parser.feed(html)
        parser.close()
    except Exception as exc:
        raise FormCredentialInspectionError("The HTML forms could not be parsed.") from exc

    inspected_forms: list[FormInspection] = []
    for raw_form in parser.forms:
        action_url = raw_form["action_url"]
        if not action_url:
            # Invalid actions are not followed; report the form without a target.
            is_external = False
            is_insecure = False
        else:
            is_external = _normalized_host(action_url) != page_host
            is_insecure = (
                urlsplit(normalized_page_url).scheme.lower() == "https"
                and urlsplit(action_url).scheme.lower() == "http"
            )

        fields: list[FormField] = []
        for raw_field in raw_form["fields"]:
            label = raw_field["label"] or parser.labels_by_id.get(raw_field["id"], "")
            category = _classify_field(
                raw_field["field_type"],
                raw_field["name"],
                label,
                raw_field["placeholder"],
                raw_field["autocomplete"],
            )
            fields.append(FormField(
                field_type=raw_field["field_type"],
                name=raw_field["name"],
                label=label,
                placeholder=raw_field["placeholder"],
                autocomplete=raw_field["autocomplete"],
                category=category,
            ))

        categories = {item.category for item in fields}
        indicators: list[str] = []
        if categories.intersection({"password", "email", "username", "one_time_code", "payment_card", "banking", "identity", "personal_information"}):
            if is_external:
                indicators.append("sensitive_fields_sent_to_external_domain")
            if is_insecure:
                indicators.append("sensitive_form_submits_over_http")
            if raw_form["method"] == "get":
                indicators.append("sensitive_fields_submitted_via_get")
        if "payment_card" in categories or "banking" in categories:
            indicators.append("form_requests_financial_information")
        if "password" in categories:
            indicators.append("form_requests_password")
        if "one_time_code" in categories:
            indicators.append("form_requests_one_time_code")

        inspected_forms.append(FormInspection(
            action_url=action_url,
            method=raw_form["method"] if raw_form["method"] in {"get", "post"} else "other",
            is_external_action=is_external,
            is_insecure_action=is_insecure,
            fields=tuple(fields),
            submit_text=_clean(" ".join(raw_form["submit_text"])),
            fields_truncated=raw_form["fields_truncated"],
            indicators=tuple(indicators),
        ))

    return FormCredentialInspection(
        page_url=normalized_page_url,
        forms=tuple(inspected_forms),
        forms_truncated=parser.forms_truncated,
    )
