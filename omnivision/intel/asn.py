"""Network ownership and routing security: ASN, prefix and RPKI status."""
from __future__ import annotations

import ipaddress
import logging
from typing import Any, Dict, List, Optional

from ..checks.dns import Lookup, dns_lookup, try_lookup
from ..findings import make_finding
from ..http import get_json

logger = logging.getLogger(__name__)

RPKI_URL = "https://stat.ripe.net/data/rpki-validation/data.json"


def parse_cymru_origin(record: str) -> Optional[Dict]:
    """Parse a Team Cymru origin record: 'ASN | prefix | country | registry | date'."""
    parts = [part.strip() for part in record.strip('"').split("|")]
    if len(parts) < 3 or not parts[0]:
        return None
    return {
        "asn": parts[0].split()[0],          # multi-origin prefixes list several ASNs
        "prefix": parts[1],
        "country": parts[2],
        "registry": parts[3] if len(parts) > 3 else "",
    }


async def lookup_asn(ip: str, lookup: Optional[Lookup] = None) -> Optional[Dict]:
    """Find the origin ASN and announced prefix of an IPv4 address (Team Cymru DNS)."""
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if address.version != 4:
        return None
    lookup = lookup or dns_lookup
    reversed_ip = ".".join(reversed(ip.split(".")))
    records = await try_lookup(lookup, f"{reversed_ip}.origin.asn.cymru.com", "TXT")
    if not records:
        return None
    info = parse_cymru_origin(records[0])
    if info is None:
        return None
    names = await try_lookup(lookup, f"AS{info['asn']}.asn.cymru.com", "TXT")
    if names:
        info["name"] = names[0].strip('"').split("|")[-1].strip()
    pointers = await try_lookup(lookup, f"{reversed_ip}.in-addr.arpa", "PTR")
    info["reverse_dns"] = pointers[0] if pointers else None
    return info


async def rpki_status(session: Any, asn: str, prefix: str, timeout: float = 15.0) -> Optional[str]:
    """Return 'valid', 'invalid' or 'unknown' for an origin/prefix pair, or None on failure."""
    status, data = await get_json(
        session, RPKI_URL, params={"resource": f"AS{asn}", "prefix": prefix},
        timeout=timeout, attempts=2, delay=1.0,
    )
    if status != 200 or not isinstance(data, dict):
        return None
    state = str((data.get("data") or {}).get("status", "")).lower()
    if state.startswith("invalid"):
        return "invalid"
    return state if state in ("valid", "unknown") else None


def routing_findings(networks: Dict[str, Dict]) -> List[Dict]:
    """One finding per announced prefix, not per IP."""
    findings: List[Dict] = []
    for prefix, info in sorted(networks.items()):
        state = info.get("rpki")
        owner = f"AS{info.get('asn')}" + (f" ({info['name']})" if info.get("name") else "")
        if state == "invalid":
            findings.append(
                make_finding("HIGH", "Routing Security",
                             f"Prefix {prefix} announced by {owner} is RPKI-invalid; networks that "
                             f"validate routes will drop it", "routing.rpki_invalid")
            )
        elif state == "unknown":
            findings.append(
                make_finding("LOW", "Routing Security",
                             f"Prefix {prefix} announced by {owner} has no RPKI ROA, so it is not "
                             f"protected against route hijacking", "routing.no_rpki")
            )
    return findings


class NetworkInfo:
    """Resolves ASN and RPKI data, querying each prefix only once."""

    def __init__(self, session: Any, lookup: Optional[Lookup] = None, timeout: float = 15.0):
        self.session = session
        self.lookup = lookup
        self.timeout = timeout
        self.networks: Dict[str, Dict] = {}

    async def for_ip(self, ip: str) -> Dict:
        info = await lookup_asn(ip, self.lookup)
        if info is None:
            return {"error": "No routing information found"}
        prefix = info["prefix"]
        if prefix not in self.networks:
            entry = {"asn": info["asn"], "name": info.get("name"), "rpki": None}
            self.networks[prefix] = entry       # reserve before awaiting
            entry["rpki"] = await rpki_status(self.session, info["asn"], prefix, self.timeout)
        info["rpki"] = self.networks[prefix]["rpki"]
        return info
