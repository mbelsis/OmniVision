"""DNS hardening: DNSSEC, CAA, zone transfers, open recursion and nameserver spread."""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import secrets
from typing import Any, Awaitable, Callable, Dict, List, Optional

from ..findings import make_finding
from ..targets import registrable_domain
from .dns import Lookup, dns_lookup, try_lookup

logger = logging.getLogger(__name__)

AxfrProbe = Callable[[str, str], Awaitable[Optional[int]]]
RecursionProbe = Callable[[str], Awaitable[Optional[bool]]]


async def try_zone_transfer(server_ip: str, zone: str, timeout: float = 8.0, port: int = 53) -> Optional[int]:
    """Attempt an AXFR. Returns the number of names received, or None when refused."""
    import dns.query
    import dns.zone

    def transfer() -> Optional[int]:
        try:
            received = dns.zone.from_xfr(dns.query.xfr(server_ip, zone, port=port, timeout=timeout, lifetime=timeout))
            return len(received.nodes)
        except Exception:
            return None

    try:
        return await asyncio.wait_for(asyncio.get_running_loop().run_in_executor(None, transfer),
                                      timeout + 2)
    except asyncio.TimeoutError:
        return None


async def is_open_resolver(server_ip: str, timeout: float = 5.0, port: int = 53) -> Optional[bool]:
    """True when the server recursively resolves a name it is not authoritative for."""
    import dns.asyncquery
    import dns.flags
    import dns.message
    import dns.rcode

    query = dns.message.make_query("www.iana.org.", "A")
    try:
        response = await dns.asyncquery.udp(query, server_ip, port=port, timeout=timeout)
    except Exception:
        return None
    recursion_available = bool(response.flags & dns.flags.RA)
    return recursion_available and response.rcode() == dns.rcode.NOERROR and bool(response.answer)


async def check_dns_hardening(
    domain: str,
    lookup: Optional[Lookup] = None,
    *,
    axfr_probe: Optional[AxfrProbe] = try_zone_transfer,
    recursion_probe: Optional[RecursionProbe] = is_open_resolver,
) -> Dict:
    """Run the DNS hardening checks. Pass None for a probe to skip it (passive mode)."""
    lookup = lookup or dns_lookup
    zone = registrable_domain(domain)
    findings: List[Dict] = []
    lines: List[str] = []
    result: Dict[str, Any] = {"zone": zone}

    # DNSSEC
    ds = await try_lookup(lookup, zone, "DS")
    dnskey = await try_lookup(lookup, zone, "DNSKEY")
    if ds is None and dnskey is None:
        lines.append("DNSSEC: could not be determined")
    else:
        signed = bool(ds)
        result["dnssec"] = signed
        if signed:
            lines.append("DNSSEC: enabled")
        elif dnskey:
            lines.append("DNSSEC: keys published but no DS record at the parent (chain of trust broken)")
            findings.append(make_finding(
                "MEDIUM", "DNS Hardening",
                f"{zone} publishes DNSSEC keys but the parent zone has no DS record, so signatures are "
                f"not validated", "dns_hardening.no_dnssec"))
        else:
            lines.append("DNSSEC: not enabled")
            findings.append(make_finding(
                "LOW", "DNS Hardening",
                f"DNSSEC is not enabled for {zone}; DNS answers can be forged",
                "dns_hardening.no_dnssec"))

    # CAA
    caa = await try_lookup(lookup, zone, "CAA")
    if caa is not None:
        result["caa"] = caa
        if caa:
            lines.append("CAA: " + "; ".join(caa))
        else:
            lines.append("CAA: no records")
            findings.append(make_finding(
                "LOW", "DNS Hardening",
                f"No CAA record for {zone}; any certificate authority may issue certificates for it",
                "dns_hardening.no_caa"))

    # Nameservers
    nameservers = await try_lookup(lookup, zone, "NS") or []
    addresses: Dict[str, List[str]] = {}
    for nameserver in nameservers:
        addresses[nameserver] = await try_lookup(lookup, nameserver, "A") or []
    result["nameservers"] = addresses

    all_ips = [ip for ips in addresses.values() for ip in ips]
    networks = set()
    for ip in all_ips:
        try:
            networks.add(ipaddress.ip_network(f"{ip}/24", strict=False))
        except ValueError:
            continue
    if len(all_ips) > 1 and len(networks) == 1:
        lines.append(f"Nameserver spread: all {len(all_ips)} addresses are in {next(iter(networks))}")
        findings.append(make_finding(
            "LOW", "DNS Hardening",
            f"All nameservers for {zone} are in one /24 network ({next(iter(networks))}), a single "
            f"point of failure", "dns_hardening.ns_same_network"))
    elif all_ips:
        lines.append(f"Nameserver spread: {len(all_ips)} addresses in {len(networks)} networks")

    targets = [(ns, ips[0]) for ns, ips in addresses.items() if ips]

    if axfr_probe is not None and targets:
        counts = await asyncio.gather(*(axfr_probe(ip, zone) for _, ip in targets))
        open_servers = [(ns, count) for (ns, _), count in zip(targets, counts) if count]
        result["zone_transfer"] = {ns: count for ns, count in open_servers}
        if open_servers:
            findings.append(make_finding(
                "HIGH", "DNS Hardening",
                "Zone transfer (AXFR) is allowed to anyone by "
                + ", ".join(f"{ns} ({count} names)" for ns, count in open_servers)
                + "; the whole zone can be downloaded", "dns_hardening.zone_transfer"))
            lines.append("Zone transfer: ALLOWED by " + ", ".join(ns for ns, _ in open_servers))
        else:
            lines.append("Zone transfer: refused by all nameservers")

    if recursion_probe is not None and targets:
        answers = await asyncio.gather(*(recursion_probe(ip) for _, ip in targets))
        open_resolvers = [ns for (ns, _), is_open in zip(targets, answers) if is_open]
        result["open_resolvers"] = open_resolvers
        if open_resolvers:
            findings.append(make_finding(
                "MEDIUM", "DNS Hardening",
                f"Nameservers answer recursive queries from the internet: {', '.join(open_resolvers)}; "
                f"they can be abused for amplification attacks", "dns_hardening.open_resolver"))
            lines.append("Open recursion: " + ", ".join(open_resolvers))
        else:
            lines.append("Open recursion: none")

    # Wildcard
    random_name = f"omnivision-{secrets.token_hex(6)}.{zone}"
    wildcard = await try_lookup(lookup, random_name, "A")
    result["wildcard"] = bool(wildcard)
    if wildcard:
        lines.append("Wildcard DNS: yes (every subdomain resolves)")
        findings.append(make_finding("INFO", "DNS Hardening",
                                     f"{zone} uses wildcard DNS; every subdomain name resolves"))

    result["findings"] = findings
    result["report"] = {"title": "DNS HARDENING", "lines": lines}
    return result
