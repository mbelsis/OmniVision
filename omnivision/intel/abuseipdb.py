"""AbuseIPDB reputation lookup."""
from __future__ import annotations

import logging
from typing import Any, Dict

from ..http import get_json

logger = logging.getLogger(__name__)

API_URL = "https://api.abuseipdb.com/api/v2/check"


async def abuseipdb_lookup(
    session: Any,
    ip: str,
    api_key: str,
    *,
    max_age_days: int = 90,
    timeout: float = 15.0,
    attempts: int = 2,
    delay: float = 3.0,
) -> Dict:
    """Look up an IP address in AbuseIPDB."""
    if not api_key:
        return {"error": "AbuseIPDB API key not configured", "skipped": True}

    status, data = await get_json(
        session,
        API_URL,
        headers={"Key": api_key, "Accept": "application/json"},
        params={"ipAddress": ip, "maxAgeInDays": str(max_age_days)},
        timeout=timeout,
        attempts=attempts,
        delay=delay,
    )
    if status is None:
        return {"error": f"AbuseIPDB request failed: {data}"}
    if status != 200 or not isinstance(data, dict):
        detail = f"HTTP {status}"
        if isinstance(data, dict) and data.get("errors"):
            first = data["errors"][0]
            detail = str(first.get("detail", detail)) if isinstance(first, dict) else str(first)
        logger.warning("AbuseIPDB API error for %s: %s", ip, detail)
        return {"error": f"AbuseIPDB API error: {detail}"}

    payload = data.get("data")
    return payload if isinstance(payload, dict) else {}
