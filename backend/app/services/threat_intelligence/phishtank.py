"""PhishTank URL lookups used as one source of phishing evidence.

PhishTank's API is a community reporting source, not a complete threat feed.
A positive result is accepted only when the report is verified and online.
"""

from typing import Any

import httpx

from app.config import get_settings

# Keep provider latency bounded so an external service cannot stall a scan.
_PHISHTANK_CHECK_URL = "https://checkurl.phishtank.com/checkurl/"
_REQUEST_TIMEOUT_SECONDS = 4.0
_USER_AGENT = "LinkShield URL Security Scanner/0.1 (+https://github.com/padmor/LinkShield)"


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
    except (httpx.HTTPError, ValueError):
        # Provider outages and invalid responses must never crash the URL scan.
        return {"status": "unavailable", "source": "PhishTank"}

    if not isinstance(body, dict):
        return {"status": "unavailable", "source": "PhishTank"}

    results = body.get("results")
    if not isinstance(results, dict):
        return {"status": "unavailable", "source": "PhishTank"}

    # Only verified, currently valid reports count as a confirmed match.
    is_confirmed = (
        results.get("in_database") is True
        and str(results.get("verified", "")).lower() == "yes"
        and str(results.get("valid", "")).lower() == "yes"
    )

    if not is_confirmed:
        return {"status": "no_match", "source": "PhishTank"}

    detail_url = results.get("phish_detail_url")
    if not isinstance(detail_url, str) or not detail_url.startswith("https://www.phishtank.com/"):
        detail_url = None

    return {
        "status": "match",
        "source": "PhishTank",
        "detail_url": detail_url,
        "verified": True,
        "valid": True,
    }
