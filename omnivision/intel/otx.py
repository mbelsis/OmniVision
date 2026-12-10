"""AlienVault OTX domain lookup over the REST API."""
from __future__ import annotations

import logging
from typing import Any, Dict

from ..findings import make_finding
from ..http import get_json

logger = logging.getLogger(__name__)

API_URL = "https://otx.alienvault.com/api/v1/indicators/domain/{domain}/{section}"


async def otx_lookup(
    session: Any,
    domain: str,
    api_key: str,
    *,
    timeout: float = 15.0,
    attempts: int = 2,
    delay: float = 3.0,
) -> Dict:
    """Look up a domain in AlienVault OTX."""
    if not api_key:
        return {"error": "OTX API key not configured", "skipped": True}

    sections: Dict[str, Any] = {}
    for section in ("general", "malware"):
        status, data = await get_json(
            session,
            API_URL.format(domain=domain, section=section),
            headers={"X-OTX-API-KEY": api_key},
            timeout=timeout,
            attempts=attempts,
            delay=delay,
        )
        if status is None:
            return {"error": f"OTX request failed: {data}"}
        if status != 200 or not isinstance(data, dict):
            logger.warning("OTX API error for %s (%s): HTTP %s", domain, section, status)
            return {"error": f"OTX API error: HTTP {status}"}
        sections[section] = data

    pulse_count = (sections["general"].get("pulse_info") or {}).get("count", 0) or 0
    malware_count = sections["malware"].get("count", 0) or 0

    findings = []
    if pulse_count > 0:
        findings.append(
            make_finding(
                "MEDIUM",
                "Threat Intelligence",
                f"Domain found in {pulse_count} threat intelligence reports",
                "threat_intel.otx_pulses",
            )
        )
    if malware_count > 0:
        findings.append(
            make_finding(
                "HIGH",
                "Malware",
                f"Domain associated with {malware_count} malware samples",
                "threat_intel.malware",
            )
        )

    return {"pulse_count": pulse_count, "malware_count": malware_count, "findings": findings}
