"""Blacklist checks: DNS blocklists and downloadable threat feeds."""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import re
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from ..checks.dns import Lookup, dns_lookup, try_lookup
from ..feeds import FeedCache
from ..findings import make_finding

logger = logging.getLogger(__name__)

# zone -> display name
IP_DNSBLS = {
    "zen.spamhaus.org": "Spamhaus ZEN",
    "bl.spamcop.net": "SpamCop",
    "b.barracudacentral.org": "Barracuda",
    "psbl.surriel.com": "PSBL",
    "bl.blocklist.de": "blocklist.de",
    "dnsbl-1.uceprotect.net": "UCEPROTECT Level 1",
    "dnsbl.dronebl.org": "DroneBL",
    "all.s5h.net": "s5h.net",
}
DOMAIN_DNSBLS = {
    "dbl.spamhaus.org": "Spamhaus DBL",
    "multi.surbl.org": "SURBL",
    "multi.uribl.com": "URIBL",
}

DROP_URL = "https://www.spamhaus.org/drop/drop.txt"
FEODO_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist.txt"
ET_COMPROMISED_URL = "https://rules.emergingthreats.net/blockrules/compromised-ips.txt"
TOR_EXIT_URL = "https://check.torproject.org/torbulkexitlist"

_IP_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}(?:/\d{1,2})?")


def is_listing(zone: str, answer: str) -> bool:
    """Decide whether a DNSBL answer is a real listing.

    Blocklists answer inside 127.0.0.0/8. Several use reserved codes to say
    "query refused" (typically when asked through a large public resolver),
    which must not be read as a listing.
    """
    try:
        address = ipaddress.ip_address(answer)
    except ValueError:
        return False
    if address.version != 4 or address not in ipaddress.ip_network("127.0.0.0/8"):
        return False
    octets = answer.split(".")
    if octets[1] == "255":                      # Spamhaus error range 127.255.255.x
        return False
    if zone == "multi.uribl.com" and answer == "127.0.0.1":     # query blocked
        return False
    if zone == "multi.surbl.org" and answer == "127.0.0.1":     # query blocked
        return False
    if zone == "dnsbl-1.uceprotect.net" and answer == "127.0.0.1":  # test/blocked answer
        return False
    return True


def reverse_ipv4(ip: str) -> Optional[str]:
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if address.version != 4:
        return None
    return ".".join(reversed(ip.split(".")))


async def _query(zone: str, name: str, lookup: Lookup) -> Tuple[str, Optional[bool]]:
    answers = await try_lookup(lookup, f"{name}.{zone}", "A")
    if answers is None:
        return zone, None
    return zone, any(is_listing(zone, answer) for answer in answers)


async def check_ip_dnsbl(ip: str, lookup: Optional[Lookup] = None, zones: Optional[Dict[str, str]] = None) -> Dict:
    """Check an IPv4 address against DNS blocklists."""
    zones = IP_DNSBLS if zones is None else zones
    reversed_ip = reverse_ipv4(ip)
    if reversed_ip is None:
        return {"listed_on": [], "checked": 0, "failed": []}
    lookup = lookup or dns_lookup
    outcomes = await asyncio.gather(*(_query(zone, reversed_ip, lookup) for zone in zones))
    return {
        "listed_on": [zones[zone] for zone, listed in outcomes if listed],
        "checked": sum(1 for _, listed in outcomes if listed is not None),
        "failed": [zones[zone] for zone, listed in outcomes if listed is None],
    }


async def check_domain_dnsbl(domain: str, lookup: Optional[Lookup] = None,
                             zones: Optional[Dict[str, str]] = None) -> Dict:
    """Check a domain against domain blocklists."""
    zones = DOMAIN_DNSBLS if zones is None else zones
    lookup = lookup or dns_lookup
    outcomes = await asyncio.gather(*(_query(zone, domain, lookup) for zone in zones))
    listed = [zones[zone] for zone, hit in outcomes if hit]
    findings = []
    if listed:
        findings.append(
            make_finding("HIGH", "Blacklists",
                         f"Domain {domain} is listed on {len(listed)} domain blocklists: {', '.join(listed)}",
                         "blacklists.domain_dnsbl")
        )
    checked = sum(1 for _, hit in outcomes if hit is not None)
    return {
        "listed_on": listed,
        "checked": checked,
        "findings": findings,
        "report": {
            "title": "DOMAIN BLACKLISTS",
            "lines": [f"Checked {checked} of {len(zones)} domain blocklists",
                      f"Listed on: {', '.join(listed) if listed else 'none'}"],
        },
    }


def parse_ip_feed(text: Optional[str]) -> Tuple[Set[str], List[ipaddress.IPv4Network]]:
    """Parse a feed of IPv4 addresses and CIDR ranges, ignoring comments."""
    addresses: Set[str] = set()
    networks: List[ipaddress.IPv4Network] = []
    for line in (text or "").splitlines():
        match = _IP_RE.match(line.strip())
        if not match:
            continue
        token = match.group(0)
        try:
            if "/" in token:
                networks.append(ipaddress.ip_network(token, strict=False))
            else:
                addresses.add(str(ipaddress.ip_address(token)))
        except ValueError:
            continue
    return addresses, networks


def ip_in_feed(ip: str, feed: Tuple[Set[str], List[ipaddress.IPv4Network]]) -> bool:
    addresses, networks = feed
    if ip in addresses:
        return True
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(address in network for network in networks)


class IpFeeds:
    """The downloadable IP feeds, parsed once per scan."""

    SOURCES = (
        ("spamhaus_drop", DROP_URL),
        ("feodo_c2", FEODO_URL),
        ("et_compromised", ET_COMPROMISED_URL),
        ("tor_exits", TOR_EXIT_URL),
    )

    def __init__(self, feeds: FeedCache):
        self._feeds = feeds
        self._parsed: Optional[Dict[str, Any]] = None
        self._lock: Optional[asyncio.Lock] = None

    async def load(self) -> Dict[str, Any]:
        # Created here, not in __init__: before Python 3.10 a lock binds to the
        # event loop that is current when it is constructed.
        if self._lock is None:
            self._lock = asyncio.Lock()
        async with self._lock:
            if self._parsed is None:
                texts = await asyncio.gather(*(self._feeds.get(name, url) for name, url in self.SOURCES))
                self._parsed = {
                    name: (parse_ip_feed(text) if text is not None else None)
                    for (name, _), text in zip(self.SOURCES, texts)
                }
        return self._parsed

    async def lookup(self, ip: str) -> Dict[str, Optional[bool]]:
        parsed = await self.load()
        return {name: (ip_in_feed(ip, feed) if feed is not None else None) for name, feed in parsed.items()}


def blacklist_findings(ip: str, dnsbl: Dict, feeds: Dict[str, Optional[bool]]) -> List[Dict]:
    """Findings for one IP from DNSBL and feed results."""
    findings: List[Dict] = []
    listed = dnsbl.get("listed_on") or []
    if listed:
        severity = "HIGH" if len(listed) > 1 else "MEDIUM"
        findings.append(
            make_finding(severity, "Blacklists",
                         f"{ip} is listed on {len(listed)} DNS blocklists: {', '.join(listed)}",
                         "blacklists.ip_dnsbl")
        )
    if feeds.get("spamhaus_drop"):
        findings.append(
            make_finding("CRITICAL", "Blacklists",
                         f"{ip} is inside a network on the Spamhaus DROP list (hijacked or criminal-run netblock)",
                         "blacklists.ip_drop")
        )
    if feeds.get("feodo_c2"):
        findings.append(
            make_finding("CRITICAL", "Compromise Indicators",
                         f"{ip} is listed as a botnet command-and-control server (abuse.ch Feodo Tracker)",
                         "blacklists.botnet_c2")
        )
    if feeds.get("et_compromised"):
        findings.append(
            make_finding("HIGH", "Compromise Indicators",
                         f"{ip} is on the Emerging Threats compromised hosts list",
                         "blacklists.compromised_host")
        )
    if feeds.get("tor_exits"):
        findings.append(make_finding("INFO", "Blacklists", f"{ip} is a Tor exit node"))
    return findings


async def check_ip_blacklists(ip: str, ip_feeds: Optional[IpFeeds], lookup: Optional[Lookup] = None) -> Dict:
    """Run every blacklist check for one IP address."""
    dnsbl = await check_ip_dnsbl(ip, lookup)
    feeds = await ip_feeds.lookup(ip) if ip_feeds is not None else {}
    return {
        "dnsbl": dnsbl,
        "feeds": feeds,
        "findings": blacklist_findings(ip, dnsbl, feeds),
    }
