"""Extract bounded, visible page evidence from fetched static HTML.

This service parses HTML only. It never requests extracted links, executes
JavaScript, submits forms, or treats page text as proof of malicious activity.
"""

from __future__ import annotations

from dataclasses import dataclass
from html.parser import HTMLParser
import re
from urllib.parse import urljoin, urlsplit, urlunsplit


_MAX_HTML_CHARS = 1_048_576
_MAX_TITLE_CHARS = 256
_MAX_DESCRIPTION_CHARS = 512
_MAX_HEADING_COUNT = 20
_MAX_HEADING_CHARS = 256
_MAX_VISIBLE_TEXT_CHARS = 20_000
_MAX_LINK_COUNT = 100
_MAX_LINK_TEXT_CHARS = 256
_MAX_LINK_URL_CHARS = 2_048

# These elements do not contribute user-visible page copy for this static scan.
_SUPPRESSED_ELEMENTS = {"script", "style", "template", "svg", "noscript"}
_HEADING_ELEMENTS = {f"h{level}" for level in range(1, 7)}


class PageContentInspectionError(ValueError):
    """Raised when HTML or its base URL cannot be inspected safely."""


@dataclass(frozen=True)
class PageLink:
    """A bounded web link extracted from an anchor element.

    Query values and fragments are deliberately omitted to avoid retaining
    potentially sensitive tokens embedded in page URLs.
    """

    text: str
    url: str
    is_external: bool
    has_query: bool


@dataclass(frozen=True)
class PageContent:
    """Structured, bounded evidence extracted from one static HTML page."""

    page_url: str
    title: str
    description: str
    language: str | None
    headings: tuple[str, ...]
    visible_text: str
    links: tuple[PageLink, ...]
    visible_text_truncated: bool
    links_truncated: bool


def _clean_text(value: str, limit: int) -> str:
    """Collapse whitespace and cap untrusted text before returning it."""
    return re.sub(r"\s+", " ", value).strip()[:limit]


def _safe_web_link(base_url: str, href: str) -> tuple[str, bool] | None:
    """Resolve a web link and redact query values and fragments."""
    candidate = href.strip()
    if not candidate or any(ord(char) < 32 for char in candidate):
        return None

    try:
        absolute_url = urljoin(base_url, candidate)
        parsed = urlsplit(absolute_url)
        # Only retain normal web links; never expose script or local-file URLs.
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            return None
        if parsed.username is not None or parsed.password is not None:
            return None
        # Accessing .port validates malformed port values.
        port = parsed.port
        hostname = parsed.hostname.encode("idna").decode("ascii").lower()
    except (UnicodeError, ValueError):
        return None

    # Keep a non-default port visible for later policy checks, but drop secrets.
    netloc = hostname
    if ":" in hostname and not hostname.startswith("["):
        netloc = f"[{hostname}]"
    if port is not None:
        netloc = f"{netloc}:{port}"

    safe_url = urlunsplit((parsed.scheme.lower(), netloc, parsed.path or "/", "", ""))
    if len(safe_url) > _MAX_LINK_URL_CHARS:
        return None

    base_host = (urlsplit(base_url).hostname or "").lower()
    try:
        base_host = base_host.encode("idna").decode("ascii")
    except UnicodeError:
        return None
    return safe_url, hostname != base_host


class _StaticPageParser(HTMLParser):
    """Collect only selected page metadata and visible static content."""

    def __init__(self, page_url: str) -> None:
        super().__init__(convert_charrefs=True)
        self.page_url = page_url
        self.title_parts: list[str] = []
        self.description = ""
        self.description_is_standard = False
        self.language: str | None = None
        self.headings: list[str] = []
        self.visible_parts: list[str] = []
        self.visible_length = 0
        self.visible_text_truncated = False
        self.links: list[PageLink] = []
        self.links_truncated = False

        self.in_head = False
        self.in_title = False
        self.current_heading: list[str] | None = None
        self.current_link: dict[str, str] | None = None
        self.suppressed_stack: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        """Capture metadata and enter the relevant text-extraction contexts."""
        attributes = {key.lower(): value or "" for key, value in attrs}

        if self.suppressed_stack:
            if tag in _SUPPRESSED_ELEMENTS:
                self.suppressed_stack.append(tag)
            return
        if tag in _SUPPRESSED_ELEMENTS:
            self.suppressed_stack.append(tag)
            return

        if tag == "html":
            language = _clean_text(attributes.get("lang", ""), 32)
            self.language = language or None
        elif tag == "head":
            self.in_head = True
        elif tag == "title":
            self.in_title = True
        elif tag == "meta":
            name = attributes.get("name", "").lower()
            property_name = attributes.get("property", "").lower()
            if name == "description":
                # Prefer the standard description even if Open Graph appeared first.
                self.description = _clean_text(
                    attributes.get("content", ""),
                    _MAX_DESCRIPTION_CHARS,
                )
                self.description_is_standard = bool(self.description)
            elif property_name == "og:description" and not self.description_is_standard:
                # Use Open Graph only as a fallback when no standard description exists.
                if not self.description:
                    self.description = _clean_text(
                        attributes.get("content", ""),
                        _MAX_DESCRIPTION_CHARS,
                    )
        elif tag in _HEADING_ELEMENTS and not self.in_head:
            self.current_heading = []
        elif tag == "a" and not self.in_head:
            if len(self.links) < _MAX_LINK_COUNT:
                self.current_link = {"href": attributes.get("href", ""), "text": ""}
            else:
                self.links_truncated = True

    def handle_endtag(self, tag: str) -> None:
        """Close extraction contexts and finalize bounded headings and links."""
        if self.suppressed_stack:
            # Match the most recent corresponding suppressed element.
            for index in range(len(self.suppressed_stack) - 1, -1, -1):
                if self.suppressed_stack[index] == tag:
                    del self.suppressed_stack[index:]
                    break
            return

        if tag == "head":
            self.in_head = False
        elif tag == "title":
            self.in_title = False
        elif tag in _HEADING_ELEMENTS and self.current_heading is not None:
            heading = _clean_text(" ".join(self.current_heading), _MAX_HEADING_CHARS)
            if heading and len(self.headings) < _MAX_HEADING_COUNT:
                self.headings.append(heading)
            self.current_heading = None
        elif tag == "a" and self.current_link is not None:
            link_target = _safe_web_link(self.page_url, self.current_link["href"])
            link_text = _clean_text(
                self.current_link["text"],
                _MAX_LINK_TEXT_CHARS,
            )
            if link_target is not None:
                safe_url, is_external = link_target
                self.links.append(
                    PageLink(
                        text=link_text,
                        url=safe_url,
                        is_external=is_external,
                        has_query=bool(urlsplit(urljoin(
                            self.page_url,
                            self.current_link["href"],
                        )).query),
                    )
                )
            self.current_link = None

    def handle_data(self, data: str) -> None:
        """Collect title, heading, anchor, and visible body text separately."""
        if self.suppressed_stack:
            return

        if self.in_title:
            self.title_parts.append(data)
            return
        if self.in_head:
            return

        if self.current_heading is not None:
            self.current_heading.append(data)
        if self.current_link is not None:
            self.current_link["text"] += data

        # Avoid retaining unbounded page text even when the HTML is malformed.
        remaining = _MAX_VISIBLE_TEXT_CHARS - self.visible_length
        if remaining > 0:
            chunk = data[:remaining]
            self.visible_parts.append(chunk)
            self.visible_length += len(chunk)
            if len(data) > remaining:
                self.visible_text_truncated = True
        elif data.strip():
            self.visible_text_truncated = True


def inspect_page_content(html: str, page_url: str) -> PageContent:
    """Extract bounded page metadata, visible text, headings, and web links.

    The input is expected to come from the Safe Website Fetcher. The base URL
    is validated again because this parser may also be called independently.
    """
    if not isinstance(html, str):
        raise PageContentInspectionError("HTML content must be text.")
    if len(html) > _MAX_HTML_CHARS:
        raise PageContentInspectionError("HTML content exceeds the inspection limit.")

    try:
        parsed_url = urlsplit(page_url)
        if (
            parsed_url.scheme.lower() not in {"http", "https"}
            or not parsed_url.hostname
            or parsed_url.username is not None
            or parsed_url.password is not None
        ):
            raise ValueError("Invalid base URL.")
        parsed_url.port  # Validate a malformed port before parsing any links.
    except (AttributeError, TypeError, ValueError) as exc:
        raise PageContentInspectionError("A valid public web page URL is required.") from exc

    normalized_base = urlunsplit(
        (
            parsed_url.scheme.lower(),
            parsed_url.netloc,
            parsed_url.path or "/",
            parsed_url.query,
            "",
        )
    )
    parser = _StaticPageParser(normalized_base)

    try:
        parser.feed(html)
        parser.close()
    except Exception as exc:
        raise PageContentInspectionError("The HTML page could not be parsed.") from exc

    # Record whether the HTML exceeded the link cap without storing extra links.
    title = _clean_text(" ".join(parser.title_parts), _MAX_TITLE_CHARS)
    visible_text = _clean_text(
        " ".join(parser.visible_parts),
        _MAX_VISIBLE_TEXT_CHARS,
    )

    return PageContent(
        page_url=normalized_base,
        title=title,
        description=parser.description,
        language=parser.language,
        headings=tuple(parser.headings),
        visible_text=visible_text,
        links=tuple(parser.links),
        visible_text_truncated=parser.visible_text_truncated,
        links_truncated=parser.links_truncated,
    )
