"""Coordinate trusted threat-intelligence checks for submitted URLs."""

from typing import Any

from app.services.threat_intelligence import phishtank


def check_url(url: str) -> dict[str, Any]:
    """Run the configured providers without allowing one outage to abort a scan.

    The result keeps provider availability separate from a confirmed match so
    an unavailable source is never interpreted as a clean bill of health.
    """
    try:
        return phishtank.check_url(url)
    except Exception:
        # Defend the main scan even against an unexpected adapter implementation error.
        return {"status": "unavailable", "source": "PhishTank"}
