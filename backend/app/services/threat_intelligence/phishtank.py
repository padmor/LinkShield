"""PhishTank URL lookups used as one source of phishing evidence.

PhishTank's API is a community reporting source, not a complete threat feed.
A positive result is accepted only when the report is verified and online.
"""

from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

import httpx

from app.config import get_settings

# Keep provider latency bounded so an external service cannot stall a scan.
_PHISHTANK_CHECK_URL = "https://checkurl.phishtank.com/checkurl/"
_REQUEST_TIMEOUT_SECONDS = 4.0
_USER_AGENT = "LinkShield URL Security Scanner/0.1 (+https://github.com/padmor/LinkShield)"


def _is_affirmative(value: object) -> bool:
    """Accept the boolean and string forms documented by PhishTank's API."""
    return value is True or str(value).strip().lower() in {"true", "yes", "y", "1"}


def _safe_detail_url(value: object) -> str | None:
    """Allow only PhishTank report links in returned evidence."""
    if not isinstance(value, str):
        return None

    try:
        parsed = urlsplit(value)
    except ValueError:
        return None

    # The provider's documented JSON example uses an HTTP detail-page URL.
    if parsed.scheme not in {"http", "https"} or parsed.hostname not in {
        "phishtank.com",
        "www.phishtank.com",
    }:
        return None

    return value


def _checked_at() -> str:
    """Return an explicit UTC timestamp for this provider response."""
    return datetime.now(timezone.utc).isoformat()


def check_url(url: str) -> dict[str, Any]:
    """Check one normalized URL and return a safe, provider-neutral result.

    A missing result is not proof that a URL is safe. Network errors, rate
    limits, and malformed provider responses are reported as unavailable.
    """
    payload = {
        "url": url,
        "format": "json",
    }

    # An application key improves the API's rate allowance but is optional.
    app_key = get_settings().phishtank_app_key
    if app_key is not None and app_key.get_secret_value().strip():
        payload["app_key"] = app_key.get_secret_value().strip()

    checked_at = _checked_at()
    try:
        # Send only the submitted URL to the threat-intelligence provider.
        response = httpx.post(
            _PHISHTANK_CHECK_URL,
            data=payload,
            headers={"User-Agent": _USER_AGENT},
            timeout=_REQUEST_TIMEOUT_SECONDS,
            follow_redirects=False,
        )
        response.raise_for_status()
        body = response.json()
    except httpx.HTTPStatusError as exc:
        # Preserve rate limiting as a distinct unavailable reason for diagnostics.
        reason = "rate_limited" if exc.response.status_code in {429, 509} else "provider_error"
        return {
            "status": "unavailable", "source": "PhishTank",
            "reason": reason, "checked_at": checked_at,
        }
    except (httpx.HTTPError, ValueError):
        # Provider outages and invalid responses must never crash the URL scan.
        return {
            "status": "unavailable", "source": "PhishTank",
            "reason": "provider_unavailable", "checked_at": checked_at,
        }

    if not isinstance(body, dict):
        return {"status": "unavailable", "source": "PhishTank", "reason": "invalid_response", "checked_at": checked_at}

    results = body.get("results")
    if not isinstance(results, dict):
        return {"status": "unavailable", "source": "PhishTank", "reason": "invalid_response", "checked_at": checked_at}

    # Only verified, currently valid reports count as a confirmed match.
    is_confirmed = (
        _is_affirmative(results.get("in_database"))
        and _is_affirmative(results.get("verified"))
        and _is_affirmative(results.get("valid"))
    )

    if not is_confirmed:
        return {"status": "no_match", "source": "PhishTank", "match_scope": None, "confidence": "high", "checked_at": checked_at}

    # PhishTank's JSON response names this field phish_detail_page.
    detail_url = _safe_detail_url(
        results.get("phish_detail_page") or results.get("phish_detail_url")
    )

    return {
        "status": "match",
        "source": "PhishTank",
        "match_scope": "exact_url",
        "confidence": "high",
        "checked_at": checked_at,
        "detail_url": detail_url,
        "verified": True,
        "valid": True,
    }
