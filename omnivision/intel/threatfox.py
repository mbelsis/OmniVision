"""ThreatFox (abuse.ch): is a domain or address recorded as malware infrastructure?

ThreatFox collects indicators of compromise such as botnet command servers
and payload delivery hosts. Requires the free abuse.ch Auth-Key.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

from ..findings import make_finding
from ..http import post_json

THREATFOX_URL = "https://threatfox-api.abuse.ch/api/v1/"
_HOST_TYPES = ("domain", "url", "ip:port")


def ioc_host(ioc: str, ioc_type: str) -> Optional[str]:
    """The host name or address an indicator refers to, or None for file hashes."""
    ioc = (ioc or "").strip().lower()
    if ioc_type == "domain":
        return ioc.rstrip(".") or None
    if ioc_type == "ip:port":
        return ioc.rsplit(":", 1)[0] or None
    if ioc_type == "url":
        return urlsplit(ioc if "://" in ioc else f"//{ioc}").hostname
    return None


def matches_target(host: Optional[str], target: str) -> bool:
    """True for the target itself or one of its subdomains, never for look-alike names."""
    target = target.lower().rstrip(".")
    return bool(host) and (host == target or host.endswith("." + target))


async def threatfox_lookup(session: Any, target: str, auth_key: str, timeout: float = 15.0) -> Dict:
    """Search ThreatFox for indicators hosted on a domain (and its subdomains) or an IP address."""
    if not auth_key:
        return {"skipped": True}
    status, data = await post_json(
        session, THREATFOX_URL, headers={"Auth-Key": auth_key},
        json_body={"query": "search_ioc", "search_term": target, "exact_match": False}, timeout=timeout,
    )
    if status != 200 or not isinstance(data, dict):
        return {"error": f"ThreatFox lookup failed: {data if status is None else f'HTTP {status}'}"}
    if data.get("query_status") == "no_result":
        return {"listed": False, "iocs": [], "malware": [], "threat_types": []}
    if data.get("query_status") != "ok" or not isinstance(data.get("data"), list):
        return {"error": f"ThreatFox lookup failed: {data.get('query_status') or 'unexpected response'}"}

    # The search is a substring match, so keep only indicators that are really on the target.
    iocs: List[Dict] = []
    for entry in data["data"]:
        if not isinstance(entry, dict) or entry.get("ioc_type") not in _HOST_TYPES:
            continue
        if matches_target(ioc_host(str(entry.get("ioc")), entry["ioc_type"]), target):
            iocs.append({
                "ioc": entry.get("ioc"), "threat_type": entry.get("threat_type"),
                "malware": entry.get("malware_printable"), "confidence": entry.get("confidence_level"),
                "first_seen": entry.get("first_seen"), "last_seen": entry.get("last_seen"),
            })
    return {
        "listed": bool(iocs),
        "iocs": iocs[:20],
        "count": len(iocs),
        "malware": sorted({str(i["malware"]) for i in iocs if i.get("malware")}),
        "threat_types": sorted({str(i["threat_type"]) for i in iocs if i.get("threat_type")}),
    }


def describe(result: Dict) -> str:
    """Short text such as '3 indicators (botnet_cc: Vidar)'."""
    count = result.get("count") or len(result.get("iocs") or [])
    kinds = ", ".join(result.get("threat_types") or []) or "malware activity"
    families = ", ".join((result.get("malware") or [])[:3])
    return f"{count} indicator{'s' if count != 1 else ''} ({kinds}{': ' + families if families else ''})"


def threatfox_findings(target: str, result: Dict) -> List[Dict]:
    if not result.get("listed"):
        return []
    return [make_finding(
        "CRITICAL", "Malware",
        f"ThreatFox records {target} as malware infrastructure: {describe(result)}. "
        f"This usually means the system is compromised", "threat_intel.malware_listed")]
