"""Focused tests for static website form and credential inspection."""

import pytest

from app.services.form_credential_detection import (
    FormCredentialInspectionError,
    inspect_form_credentials,
)


def test_extracts_login_form_structure_and_classifies_credentials():
    """A standard login form exposes field intent without field values."""
    html = """
    <form action="/session" method="post">
      <label for="account">Email address</label>
      <input id="account" name="account" type="email" value="private@example.com">
      <label for="secret">Password</label>
      <input id="secret" name="secret" type="password" value="do-not-retain">
      <button type="submit">Sign in</button>
    </form>
    """

    result = inspect_form_credentials(html, "https://example.com/login")

    assert len(result.forms) == 1
    form = result.forms[0]
    assert form.action_url == "https://example.com/session"
    assert form.method == "post"
    assert [item.category for item in form.fields] == ["email", "password"]
    assert [item.label for item in form.fields] == ["Email address", "Password"]
    assert form.submit_text == "Sign in"
    assert "form_requests_password" in form.indicators
    assert "private@example.com" not in repr(result)
    assert "do-not-retain" not in repr(result)


def test_detects_sensitive_fields_by_name_placeholder_and_autocomplete():
    """Field metadata can identify usernames, payment cards, banking, and OTPs."""
    html = """
    <form>
      <input name="login_id" autocomplete="username">
      <input name="card_number" placeholder="Card number">
      <input name="routing_number">
      <input name="verification_code">
    </form>
    """

    form = inspect_form_credentials(html, "https://example.com/").forms[0]

    assert [item.category for item in form.fields] == [
        "username", "payment_card", "banking", "one_time_code"
    ]
    assert "form_requests_financial_information" in form.indicators
    assert "form_requests_one_time_code" in form.indicators


def test_flags_sensitive_fields_submitted_to_an_external_domain():
    """A sensitive form posting to another domain is a useful phishing signal."""
    html = """
    <form action="https://collector.attacker.test/receive" method="post">
      <input type="password" name="password">
    </form>
    """

    form = inspect_form_credentials(html, "https://example.com/").forms[0]

    assert form.is_external_action is True
    assert "sensitive_fields_sent_to_external_domain" in form.indicators


def test_flags_sensitive_form_submitted_over_plain_http():
    """HTTPS pages sending credentials to HTTP endpoints expose a risk indicator."""
    html = """
    <form action="http://example.com/login" method="post">
      <input type="password" name="password">
    </form>
    """

    form = inspect_form_credentials(html, "https://example.com/").forms[0]

    assert form.is_insecure_action is True
    assert "sensitive_form_submits_over_http" in form.indicators


def test_does_not_flag_external_form_without_sensitive_fields():
    """An ordinary contact form alone is not treated as credential harvesting."""
    html = """
    <form action="https://forms.example.net/contact">
      <input name="topic" type="text">
      <textarea name="message"></textarea>
    </form>
    """

    form = inspect_form_credentials(html, "https://example.com/").forms[0]

    assert form.is_external_action is True
    assert form.indicators == ()


def test_same_site_sensitive_form_is_not_malicious_by_itself():
    """A normal same-site login form only reports the requested field types."""
    html = '<form action="/login"><input type="password" name="password"></form>'

    form = inspect_form_credentials(html, "https://example.com/").forms[0]

    assert form.is_external_action is False
    assert form.indicators == (
        "sensitive_fields_submitted_via_get",
        "form_requests_password",
    )


def test_resolves_relative_actions_and_redacts_query_values():
    """Form targets are resolved while tokens and fragments are discarded."""
    html = '<form action="../submit?token=secret#finish"><input name="email" type="email"></form>'

    form = inspect_form_credentials(
        html,
        "https://example.com/account/login",
    ).forms[0]

    assert form.action_url == "https://example.com/submit"
    assert "secret" not in form.action_url


def test_empty_action_defaults_to_the_current_page():
    """An omitted action means the current document, not an unknown destination."""
    form = inspect_form_credentials(
        '<form><input type="password" name="password"></form>',
        "https://example.com/login",
    ).forms[0]

    assert form.action_url == "https://example.com/login"
    assert form.is_external_action is False


def test_invalid_form_action_is_not_retained_or_followed():
    """Non-web and credential-bearing actions are excluded from output."""
    html = """
    <form action="javascript:alert(1)"><input type="password"></form>
    <form action="https://user:secret@attacker.test/collect"><input type="email"></form>
    """

    result = inspect_form_credentials(html, "https://example.com/")

    assert len(result.forms) == 2
    assert all(form.action_url == "" for form in result.forms)
    assert all(not form.is_external_action for form in result.forms)


def test_ignores_controls_inside_scripts_and_templates():
    """Hidden code fragments do not create false form or field detections."""
    html = """
    <script><form><input type="password"></form></script>
    <template><form><input type="password"></form></template>
    <form><input type="text" name="search"></form>
    """

    result = inspect_form_credentials(html, "https://example.com/")

    assert len(result.forms) == 1
    assert result.forms[0].fields[0].category == "other"


def test_caps_number_of_forms_and_reports_truncation(monkeypatch):
    """Only the configured number of forms are retained."""
    from app.services import form_credential_detection as detector

    monkeypatch.setattr(detector, "_MAX_FORMS", 1)
    html = '<form><input name="one"></form><form><input name="two"></form>'

    result = inspect_form_credentials(html, "https://example.com/")

    assert len(result.forms) == 1
    assert result.forms_truncated is True


def test_caps_fields_per_form_and_reports_truncation(monkeypatch):
    """A large form cannot create an unbounded field list."""
    from app.services import form_credential_detection as detector

    monkeypatch.setattr(detector, "_MAX_FIELDS_PER_FORM", 1)
    html = '<form><input name="one"><input name="two"></form>'

    form = inspect_form_credentials(html, "https://example.com/").forms[0]

    assert len(form.fields) == 1
    assert form.fields_truncated is True


def test_rejects_non_text_html():
    """Binary or arbitrary objects are not coerced into HTML strings."""
    with pytest.raises(FormCredentialInspectionError, match="must be text"):
        inspect_form_credentials(b"<form></form>", "https://example.com/")


def test_rejects_html_over_inspection_limit(monkeypatch):
    """The parser independently enforces its HTML size limit."""
    from app.services import form_credential_detection as detector

    monkeypatch.setattr(detector, "_MAX_HTML_CHARS", 4)
    with pytest.raises(FormCredentialInspectionError, match="inspection limit"):
        inspect_form_credentials("<form></form>", "https://example.com/")


@pytest.mark.parametrize(
    "page_url",
    [
        "file:///etc/passwd",
        "javascript:alert(1)",
        "https:///missing-host",
        "https://user:pass@example.com/",
        "https://example.com:invalid/",
    ],
)
def test_rejects_invalid_page_urls(page_url):
    """Only valid HTTP and HTTPS page URLs are accepted."""
    with pytest.raises(FormCredentialInspectionError, match="valid HTTP or HTTPS"):
        inspect_form_credentials("<form></form>", page_url)


def test_normalizes_unknown_methods_to_other():
    """Unexpected form methods are retained as a safe neutral classification."""
    form = inspect_form_credentials(
        '<form method="trace"><input name="q"></form>',
        "https://example.com/",
    ).forms[0]

    assert form.method == "other"


def test_supports_wrapping_labels():
    """A label surrounding a control is associated with that field."""
    form = inspect_form_credentials(
        '<form><label>Account email <input type="email" name="email"></label></form>',
        "https://example.com/",
    ).forms[0]

    assert form.fields[0].label == "Account email"


def test_handles_empty_and_malformed_pages():
    """Empty or incomplete HTML returns bounded, predictable results."""
    empty = inspect_form_credentials("", "https://example.com/")
    malformed = inspect_form_credentials(
        '<form action="/login"><input type="password" name="password">',
        "https://example.com/",
    )

    assert empty.forms == ()
    assert malformed.forms[0].fields[0].category == "password"


def test_does_not_treat_arbitrary_text_inputs_as_passwords():
    """Generic text fields stay neutral unless their metadata indicates intent."""
    form = inspect_form_credentials(
        '<form><input type="text" name="comment" placeholder="Your message"></form>',
        "https://example.com/",
    ).forms[0]

    assert form.fields[0].category == "other"
    assert form.indicators == ()



def test_redacts_query_values_from_the_returned_page_url():
    """The source page URL is also stored without potentially sensitive query data."""
    result = inspect_form_credentials(
        '<form><input type="password" name="password"></form>',
        "https://example.com/login?session=private-token",
    )

    assert result.page_url == "https://example.com/login"
    assert "private-token" not in repr(result)


def test_flags_sensitive_fields_in_get_forms():
    """Sensitive fields in GET forms can be exposed through request URLs."""
    form = inspect_form_credentials(
        '<form method="get"><input type="password" name="password"></form>',
        "https://example.com/",
    ).forms[0]

    assert "sensitive_fields_submitted_via_get" in form.indicators


def test_submit_input_label_is_generic_and_its_value_is_not_retained():
    """Submit input values are not read or returned as field data."""
    result = inspect_form_credentials(
        '<form><input type="submit" value="Sensitive marker text"></form>',
        "https://example.com/",
    )

    assert result.forms[0].submit_text == "Submit"
    assert result.forms[0].fields == ()
    assert "Sensitive marker text" not in repr(result)


def test_classifies_identity_document_and_personal_information_fields():
    """Identity and contact details are recognized without reading field values."""
    html = """
    <form action="/verify" method="post">
      <label for="id-number">National ID number</label>
      <input id="id-number" name="national_id">
      <label for="birth">Date of birth</label>
      <input id="birth" name="birth_date">
      <label for="phone">Phone number</label>
      <input id="phone" name="phone">
    </form>
    """

    result = inspect_form_credentials(html, "https://example.com/")

    categories = {field.category for field in result.forms[0].fields}
    assert "identity" in categories
    assert "personal_information" in categories
    assert all(not hasattr(field, "value") for field in result.forms[0].fields)
