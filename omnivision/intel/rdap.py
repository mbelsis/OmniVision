"""Domain registration data over RDAP: expiry date and registry locks."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from ..checks.ct_logs import parse_timestamp
from ..findings import make_finding
from ..http import USER_AGENT, get_json
from ..targets import registrable_domain

RDAP_URL = "https://rdap.org/domain/{domain}"
EXPIRY_CRITICAL_DAYS = 30
EXPIRY_WARNING_DAYS = 90


def parse_rdap(data: Dict) -> Dict:
    events = {str(e.get("eventAction", "")).lower(): e.get("eventDate")
              for e in data.get("events") or [] if isinstance(e, dict)}
    registrar = None
    for entity in data.get("entities") or []:
        if isinstance(entity, dict) and "registrar" in (entity.get("roles") or []):
            for item in (entity.get("vcardArray") or [None, []])[1]:
                if isinstance(item, list) and item and item[0] == "fn":
                    registrar = item[-1]
    return {
        "registered": parse_timestamp(events.get("registration")),
        "expires": parse_timestamp(events.get("expiration")),
        "statuses": [str(s).lower() for s in data.get("status") or []],
        "registrar": registrar,
    }


def registration_findings(domain: str, info: Dict, now: Optional[datetime] = None) -> List[Dict]:
    now = now or datetime.now(timezone.utc)
    findings: List[Dict] = []
    expires = info.get("expires")
    if isinstance(expires, datetime):
        days = (expires - now).days
        if days < 0:
            findings.append(make_finding("CRITICAL", "Domain Registration",
                                         f"Registration of {domain} expired {abs(days)} days ago",
                                         "domain_registration.expiring_soon"))
        elif days < EXPIRY_CRITICAL_DAYS:
            findings.append(make_finding("HIGH", "Domain Registration",
                                         f"Registration of {domain} expires in {days} days",
                                         "domain_registration.expiring_soon"))
        elif days < EXPIRY_WARNING_DAYS:
            findings.append(make_finding("MEDIUM", "Domain Registration",
                                         f"Registration of {domain} expires in {days} days",
                                         "domain_registration.expiring"))
    statuses = info.get("statuses") or []
    if statuses and not any("transfer prohibited" in s for s in statuses):
        findings.append(make_finding("LOW", "Domain Registration",
                                     f"{domain} has no transfer lock, which makes domain hijacking easier",
                                     "domain_registration.no_transfer_lock"))
    return findings


async def check_domain_registration(session: Any, domain: str, timeout: float = 15.0,
                                    now: Optional[datetime] = None) -> Dict:
    """Look up the registrable domain in RDAP."""
    name = registrable_domain(domain)
    status, data = await get_json(session, RDAP_URL.format(domain=name), timeout=timeout,
                                  headers={"User-Agent": USER_AGENT, "Accept": "application/rdap+json"},
                                  attempts=2, delay=1.0)
    if status == 404:
        return {"error": f"No RDAP data for {name} (the registry may not offer RDAP)", "findings": []}
    if status != 200 or not isinstance(data, dict):
        return {"error": f"RDAP lookup failed: {data if status is None else f'HTTP {status}'}",
                "findings": []}
    info = parse_rdap(data)
    expires = info["expires"]
    lines = [
        f"Domain: {name}",
        f"Registrar: {info['registrar'] or 'Unknown'}",
        f"Registered: {info['registered'].strftime('%Y-%m-%d') if info['registered'] else 'Unknown'}",
        f"Expires: {expires.strftime('%Y-%m-%d') if expires else 'Unknown'}",
        f"Status: {', '.join(info['statuses']) or 'Unknown'}",
    ]
    return {**info, "domain": name, "findings": registration_findings(name, info, now),
            "report": {"title": "DOMAIN REGISTRATION", "lines": lines}}
