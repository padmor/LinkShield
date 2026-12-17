"""Focused tests for bounded static page content extraction."""

import pytest

from app.services.page_content_inspection import (
    PageContentInspectionError,
    inspect_page_content,
)


def test_extracts_page_identity_headings_and_visible_text():
    """Page title, description, language, headings, and visible copy are returned."""
    html = """
    <html lang="en">
      <head>
        <title>Example Account Portal</title>
        <meta name="description" content="A sample account portal">
      </head>
      <body>
        <h1>Welcome</h1>
        <h2>Manage your account</h2>
        <p>Review your recent activity.</p>
      </body>
    </html>
    """

    result = inspect_page_content(html, "https://example.com/")

    assert result.title == "Example Account Portal"
    assert result.description == "A sample account portal"
    assert result.language == "en"
    assert result.headings == ("Welcome", "Manage your account")
    assert "Review your recent activity." in result.visible_text


def test_uses_open_graph_description_when_standard_description_is_missing():
    """Open Graph description is a fallback for missing standard metadata."""
    html = '<html><head><meta property="og:description" content="Company profile"></head></html>'

    result = inspect_page_content(html, "https://example.com/")

    assert result.description == "Company profile"


def test_standard_description_takes_precedence_over_open_graph():
    """The first standard description is preferred when both forms exist."""
    html = """
    <meta property="og:description" content="Social description">
    <meta name="description" content="Page description">
    """

    result = inspect_page_content(html, "https://example.com/")

    assert result.description == "Page description"


def test_ignores_script_style_template_svg_and_noscript_content():
    """Non-visible code and fallback containers are excluded from page text."""
    html = """
    <html><head><title>Public Page</title></head>
    <body>
      <p>Visible content.</p>
      <script>steal credentials</script>
      <style>.hidden { color: red; }</style>
      <template>template-only text</template>
      <svg><text>svg label</text></svg>
      <noscript>noscript fallback</noscript>
    </body></html>
    """

    result = inspect_page_content(html, "https://example.com/")

    assert result.visible_text == "Visible content."
    assert "steal credentials" not in result.visible_text
    assert "template-only text" not in result.visible_text


def test_resolves_relative_and_root_relative_links():
    """Relative links are resolved against the final fetched page URL."""
    html = """
    <a href="../login">Sign in</a>
    <a href="/help">Help</a>
    """

    result = inspect_page_content(html, "https://example.com/account/profile")

    assert [link.url for link in result.links] == [
        "https://example.com/login",
        "https://example.com/help",
    ]
    assert all(not link.is_external for link in result.links)


def test_marks_external_links():
    """Links on a different hostname are marked as external."""
    result = inspect_page_content(
        '<a href="https://other.example/path">Partner</a>',
        "https://example.com/",
    )

    assert len(result.links) == 1
    assert result.links[0].is_external is True


def test_redacts_link_query_values_and_fragments():
    """Potentially sensitive query values and fragments are not retained."""
    result = inspect_page_content(
        '<a href="/reset?token=secret-value#confirm">Reset password</a>',
        "https://example.com/",
    )

    link = result.links[0]
    assert link.url == "https://example.com/reset"
    assert link.has_query is True
    assert "secret-value" not in link.url
    assert "#" not in link.url


def test_ignores_non_web_and_credential_bearing_links():
    """Script, email, data, and user-info links are not returned."""
    html = """
    <a href="javascript:alert(1)">Script</a>
    <a href="mailto:help@example.com">Email</a>
    <a href="data:text/html,bad">Data</a>
    <a href="https://user:pass@example.net/private">Credential URL</a>
    <a href="/safe">Safe</a>
    """

    result = inspect_page_content(html, "https://example.com/")

    assert [link.url for link in result.links] == ["https://example.com/safe"]


def test_nested_anchor_markup_is_combined_into_link_text():
    """Nested formatting elements do not break anchor text extraction."""
    result = inspect_page_content(
        '<a href="/login">Sign <strong>in</strong> now</a>',
        "https://example.com/",
    )

    assert result.links[0].text == "Sign in now"


def test_caps_visible_text_and_reports_truncation(monkeypatch):
    """Long page copy is bounded and explicitly marked as truncated."""
    from app.services import page_content_inspection as inspector

    monkeypatch.setattr(inspector, "_MAX_VISIBLE_TEXT_CHARS", 12)
    result = inspect_page_content("<p>abcdefghijklmnop</p>", "https://example.com/")

    assert len(result.visible_text) <= 12
    assert result.visible_text_truncated is True


def test_caps_number_of_links_and_reports_truncation(monkeypatch):
    """Only the configured number of links are retained."""
    from app.services import page_content_inspection as inspector

    monkeypatch.setattr(inspector, "_MAX_LINK_COUNT", 2)
    html = "".join(f'<a href="/{index}">Link {index}</a>' for index in range(3))

    result = inspect_page_content(html, "https://example.com/")

    assert len(result.links) == 2
    assert result.links_truncated is True


def test_caps_heading_count(monkeypatch):
    """The extracted heading list has a predictable upper bound."""
    from app.services import page_content_inspection as inspector

    monkeypatch.setattr(inspector, "_MAX_HEADING_COUNT", 2)
    html = "<h1>One</h1><h2>Two</h2><h3>Three</h3>"

    result = inspect_page_content(html, "https://example.com/")

    assert result.headings == ("One", "Two")


def test_rejects_non_text_html():
    """The parser accepts text only and never coerces arbitrary objects."""
    with pytest.raises(PageContentInspectionError, match="must be text"):
        inspect_page_content(b"<html></html>", "https://example.com/")


def test_rejects_html_over_inspection_limit(monkeypatch):
    """The parser enforces its own size limit even outside the safe fetcher."""
    from app.services import page_content_inspection as inspector

    monkeypatch.setattr(inspector, "_MAX_HTML_CHARS", 5)
    with pytest.raises(PageContentInspectionError, match="inspection limit"):
        inspect_page_content("<html></html>", "https://example.com/")


@pytest.mark.parametrize(
    "page_url",
    [
        "file:///etc/passwd",
        "javascript:alert(1)",
        "https:///missing-host",
        "https://user:password@example.com/",
        "https://example.com:invalid/",
    ],
)
def test_rejects_invalid_or_non_web_base_urls(page_url):
    """The base URL must be a valid HTTP or HTTPS page without credentials."""
    with pytest.raises(PageContentInspectionError, match="valid public web page URL"):
        inspect_page_content("<p>Text</p>", page_url)


def test_handles_malformed_but_recoverable_html():
    """The standard HTML parser recovers useful content from incomplete markup."""
    result = inspect_page_content(
        "<html><body><h1>Open page</h1><p>Visible text",
        "https://example.com/",
    )

    assert result.headings == ("Open page",)
    assert "Visible text" in result.visible_text


def test_empty_page_returns_empty_bounded_fields():
    """An empty page still produces a stable, well-typed result."""
    result = inspect_page_content("", "https://example.com/")

    assert result.title == ""
    assert result.description == ""
    assert result.headings == ()
    assert result.visible_text == ""
    assert result.links == ()
    assert result.visible_text_truncated is False
    assert result.links_truncated is False



def test_idn_page_host_and_link_are_compared_consistently():
    """A Unicode base hostname and its IDNA link form are same-site."""
    result = inspect_page_content(
        '<a href="https://xn--bcher-kva.example/help">Help</a>',
        "https://bücher.example/",
    )

    assert result.links[0].is_external is False
