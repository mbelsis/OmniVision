"""Censys host lookup over the Censys Platform API (personal access token).

The older Search API, which used an API ID and secret, was shut down on
30 September 2026. Tokens are created in the Censys Platform account
settings and start with ``censys_``.
"""
from __future__ import annotations

import asyncio
import logging
from typing import Any, Dict, List, Optional

from ..http import get_json

logger = logging.getLogger(__name__)

API_URL = "https://api.platform.censys.io/v3/global/asset/host/{ip}"
ACCEPT = "application/vnd.censys.api.v3.host.v1+json"

# Labels Censys attaches to a service that are worth showing a reader.
NOTABLE_LABELS = ("LOGIN_PAGE", "DATABASE", "REMOTE_ACCESS", "HOSTING_WEB_UI", "WEAK_KEY_EXCHANGE",
                  "DEFAULT_LANDING_PAGE", "OPEN_DIRECTORY", "FILE_SHARING", "NETWORK_ADMIN", "IOT", "VPN")


def _software(service: Dict) -> Optional[str]:
    for item in service.get("software") or []:
        if isinstance(item, dict) and item.get("product"):
            version = f" {item['version']}" if item.get("version") else ""
            return f"{item['product']}{version}"
    return None


def _labels(service: Dict) -> List[str]:
    labels = []
    for label in service.get("labels") or []:
        value = label.get("value") if isinstance(label, dict) else label
        if isinstance(value, str):
            labels.append(value)
    return labels


async def censys_lookup(
    session: Any,
    ip: str,
    api_token: str,
    *,
    timeout: float = 15.0,
    attempts: int = 2,
    delay: float = 3.0,
    lock: Optional[asyncio.Lock] = None,
) -> Dict:
    """Look up an IP address in Censys.

    Censys allows one request at a time per account; pass the same ``lock``
    to every call so concurrent scans take turns.
    """
    if not api_token:
        return {"error": "Censys API token not configured", "skipped": True}

    async def request():
        return await get_json(
            session,
            API_URL.format(ip=ip),
            headers={"Authorization": f"Bearer {api_token}", "Accept": ACCEPT},
            timeout=timeout,
            attempts=attempts,
            delay=delay,
        )

    if lock is not None:
        async with lock:
            status, data = await request()
    else:
        status, data = await request()

    if status is None:
        return {"error": f"Censys request failed: {data}"}
    if status == 404:
        return {"ip": ip, "found": False, "services": []}
    if status == 401:
        return {"error": "Censys API error: the token was rejected. Censys now uses personal access "
                         "tokens (starting with censys_); the old API ID and secret no longer work"}
    if status == 429:
        return {"error": "Censys API error: rate limit or monthly quota reached"}
    if status != 200 or not isinstance(data, dict):
        logger.warning("Censys API error for %s: HTTP %s", ip, status)
        return {"error": f"Censys API error: HTTP {status}"}

    result = data.get("result") if isinstance(data.get("result"), dict) else {}
    host = result.get("resource") if isinstance(result.get("resource"), dict) else {}
    services = []
    for service in host.get("services") or []:
        if not isinstance(service, dict):
            continue
        services.append(
            {
                "port": service.get("port"),
                "service_name": service.get("protocol"),
                "transport_protocol": service.get("transport_protocol"),
                "software": _software(service),
                "labels": _labels(service),
            }
        )
    dns = host.get("dns") or {}
    names = dns.get("names") or []
    return {
        "ip": ip,
        # Censys answers for any address; one with no services or names is effectively unknown.
        "found": bool(services or names),
        "services": services,
        "location": host.get("location") or {},
        "autonomous_system": host.get("autonomous_system") or {},
        "hostnames": names[:10],
        "hostname_count": len(names),
    }


_LABEL_NAMES = {"VPN": "VPN", "IOT": "IoT", "HOSTING_WEB_UI": "Hosting control panel"}


def _label_name(label: str) -> str:
    return _LABEL_NAMES.get(label, label.replace("_", " ").capitalize())


def censys_lines(censys: Dict) -> List[str]:
    """Report lines describing what Censys sees on a host."""
    services = [s for s in censys.get("services") or [] if s.get("port")]
    if not services:
        return []
    ports = sorted({s["port"] for s in services})          # TCP and UDP on one port count once
    lines = [f"Open Ports (Censys): {', '.join(map(str, ports))}"]

    by_product: Dict[str, List[int]] = {}
    for service in services:
        if service.get("software") and service["port"] not in by_product.setdefault(service["software"], []):
            by_product[service["software"]].append(service["port"])
    if by_product:
        parts = [f"{name} ({', '.join(map(str, sorted(found)))})" for name, found in sorted(by_product.items())]
        shown = "; ".join(parts[:8]) + (f" and {len(parts) - 8} more" if len(parts) > 8 else "")
        lines.append(f"Software (Censys): {shown}")

    notable: Dict[str, List[int]] = {}
    for service in services:
        for label in service.get("labels") or []:
            if label in NOTABLE_LABELS and service["port"] not in notable.setdefault(label, []):
                notable[label].append(service["port"])
    for label in sorted(notable, key=_label_name):
        lines.append(f"  {_label_name(label)}: port {', '.join(map(str, sorted(notable[label])))}")

    count = censys.get("hostname_count") or 0
    if count > 10:
        lines.append(f"Other names on this address (Censys): {count}{'+' if count >= 100 else ''}; "
                     f"it is shared with other sites")
    return lines
