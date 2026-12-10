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

    general = sections["general"]
    pulse_info = general.get("pulse_info") or {}
    pulse_count = pulse_info.get("count", 0) or 0
    malware_count = sections["malware"].get("count", 0) or 0
    pulses = [
        {"name": str(pulse.get("name") or "Untitled"), "created": str(pulse.get("created") or "")[:10],
         "author": (pulse.get("author") or {}).get("username") if isinstance(pulse.get("author"), dict) else None,
         "tags": list(pulse.get("tags") or [])[:5], "id": pulse.get("id")}
        for pulse in (pulse_info.get("pulses") or []) if isinstance(pulse, dict)
    ]
    pulses.sort(key=lambda pulse: pulse["created"], reverse=True)
    # OTX marks well-known, legitimate domains; reports that mention them are almost always noise.
    whitelisted = any(
        isinstance(v, dict) and v.get("source") in ("whitelist", "false_positive", "majestic", "akamai", "alexa")
        for v in general.get("validation") or [])

    findings = []
    lines = []
    if pulse_count > 0:
        names = "; ".join(f'"{pulse["name"]}"' for pulse in pulses[:3])
        more = f" and {pulse_count - 3} more" if pulse_count > 3 and names else ""
        detail = f": {names}{more}" if names else ""
        # Anyone can publish an OTX report, so a mention is a lead to review, not proof of a threat.
        findings.append(
            make_finding(
                "INFO" if whitelisted else "LOW",
                "Threat Intelligence",
                f"{domain} is named in {pulse_count} community threat report{'s' if pulse_count != 1 else ''} "
                f"on AlienVault OTX{detail}. Review what they say",
                None if whitelisted else "threat_intel.otx_pulses",
            )
        )
        lines.append(f"Community reports naming the domain: {pulse_count}")
        for pulse in pulses[:5]:
            author = f" by {pulse['author']}" if pulse.get("author") else ""
            lines.append(f"  {pulse['created'] or 'undated'} - {pulse['name']}{author}")
            if pulse.get("id"):
                lines.append(f"    https://otx.alienvault.com/pulse/{pulse['id']}")
        if pulse_count > 5:
            lines.append(f"  ... and {pulse_count - 5} more")
    else:
        lines.append("Community reports naming the domain: none")
    if malware_count > 0:
        # These are samples that contacted the domain, which is normal for popular sites.
        findings.append(
            make_finding(
                "INFO",
                "Threat Intelligence",
                f"{malware_count} malware samples analysed by OTX contacted {domain}. This is common for "
                f"well-known sites and does not by itself mean the domain is malicious",
            )
        )
    lines.append(f"Malware samples that contacted the domain: {malware_count}")
    if whitelisted:
        lines.append("OTX lists this domain as well-known and legitimate")

    return {"pulse_count": pulse_count, "malware_count": malware_count, "pulses": pulses[:20],
            "whitelisted": whitelisted, "findings": findings,
            "report": {"title": "COMMUNITY THREAT REPORTS (ALIENVAULT OTX)", "lines": lines}}
