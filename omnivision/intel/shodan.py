"""Shodan host lookup over the REST API."""
from __future__ import annotations

import logging
from typing import Any, Dict

from ..http import get_json

logger = logging.getLogger(__name__)

API_URL = "https://api.shodan.io/shodan/host/{ip}"


def _error_message(data: Any, status: int) -> str:
    if isinstance(data, dict) and data.get("error"):
        return str(data["error"])
    return f"HTTP {status}"


async def shodan_lookup(
    session: Any,
    ip: str,
    api_key: str,
    *,
    timeout: float = 15.0,
    attempts: int = 2,
    delay: float = 3.0,
) -> Dict:
    """Look up an IP address in Shodan."""
    if not api_key:
        return {"error": "Shodan API key not configured", "skipped": True}

    status, data = await get_json(
        session,
        API_URL.format(ip=ip),
        params={"key": api_key},
        timeout=timeout,
        attempts=attempts,
        delay=delay,
    )
    if status is None:
        return {"error": f"Shodan request failed: {data}"}
    if status == 404:
        # Shodan has simply never indexed this address.
        return {"ip": ip, "found": False, "ports": [], "vulns": [], "hostnames": [], "domains": []}
    if status != 200 or not isinstance(data, dict):
        logger.warning("Shodan API error for %s: %s", ip, _error_message(data, status))
        return {"error": f"Shodan API error: {_error_message(data, status)}"}

    vulns = data.get("vulns") or []
    if isinstance(vulns, dict):
        vulns = list(vulns)
    return {
        "ip": ip,
        "found": True,
        "os": data.get("os") or "Unknown",
        "organization": data.get("org") or "Unknown",
        "country": data.get("country_name") or "Unknown",
        "city": data.get("city") or "Unknown",
        "ports": sorted(set(data.get("ports") or [])),
        "hostnames": data.get("hostnames") or [],
        "domains": data.get("domains") or [],
        "vulns": sorted(vulns),
        "last_update": data.get("last_update") or "N/A",
        "asn": data.get("asn") or "N/A",
        "isp": data.get("isp") or "N/A",
    }
