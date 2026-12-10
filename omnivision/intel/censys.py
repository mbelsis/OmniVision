"""Censys host lookup over the Search v2 REST API (API ID and secret)."""
from __future__ import annotations

import base64
import logging
from typing import Any, Dict

from ..http import get_json

logger = logging.getLogger(__name__)

API_URL = "https://search.censys.io/api/v2/hosts/{ip}"


async def censys_lookup(
    session: Any,
    ip: str,
    api_id: str,
    api_secret: str,
    *,
    timeout: float = 15.0,
    attempts: int = 2,
    delay: float = 3.0,
) -> Dict:
    """Look up an IP address in Censys."""
    if not api_id or not api_secret:
        return {"error": "Censys API credentials not configured", "skipped": True}

    token = base64.b64encode(f"{api_id}:{api_secret}".encode()).decode()
    status, data = await get_json(
        session,
        API_URL.format(ip=ip),
        headers={"Authorization": f"Basic {token}", "Accept": "application/json"},
        timeout=timeout,
        attempts=attempts,
        delay=delay,
    )
    if status is None:
        return {"error": f"Censys request failed: {data}"}
    if status == 404:
        return {"ip": ip, "found": False, "services": []}
    if status != 200 or not isinstance(data, dict):
        logger.warning("Censys API error for %s: HTTP %s", ip, status)
        return {"error": f"Censys API error: HTTP {status}"}

    host = data.get("result") if isinstance(data.get("result"), dict) else data
    services = []
    for service in host.get("services") or []:
        if not isinstance(service, dict):
            continue
        services.append(
            {
                "port": service.get("port"),
                "service_name": service.get("service_name"),
                "transport_protocol": service.get("transport_protocol"),
            }
        )
    return {
        "ip": ip,
        "found": True,
        "last_updated": host.get("last_updated_at") or host.get("last_updated") or "Unknown",
        "services": services,
        "location": host.get("location") or {},
        "autonomous_system": host.get("autonomous_system") or {},
    }
