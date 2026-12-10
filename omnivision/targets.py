"""Target parsing: domains, IP addresses and subnets."""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import re
import socket
from dataclasses import dataclass, field
from typing import List, Tuple
from urllib.parse import urlsplit

logger = logging.getLogger(__name__)

_LABEL = r"(?!-)[a-z0-9-]{1,63}(?<!-)"
_HOSTNAME_RE = re.compile(rf"^(?:{_LABEL}\.)+{_LABEL}$")

# Public suffixes with more than one label that people commonly register under.
_MULTI_LABEL_SUFFIXES = frozenset(
    {
        "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "ltd.uk", "plc.uk",
        "com.au", "net.au", "org.au", "edu.au", "gov.au",
        "co.nz", "org.nz", "net.nz",
        "co.jp", "ne.jp", "or.jp",
        "co.in", "net.in", "org.in",
        "co.za", "org.za",
        "com.br", "net.br", "org.br",
        "com.cn", "net.cn", "org.cn",
        "com.mx", "com.ar", "com.tr", "com.sg", "com.hk", "com.tw",
        "com.gr", "com.cy", "co.il", "co.kr",
    }
)


class InvalidTarget(ValueError):
    """The target is not a domain, IP address or subnet."""


@dataclass
class Target:
    raw: str
    value: str
    type: str  # "domain", "ip" or "subnet"
    ips: List[str] = field(default_factory=list)
    truncated: bool = False


def is_valid_hostname(name: str) -> bool:
    name = name.lower().rstrip(".")
    return len(name) <= 253 and bool(_HOSTNAME_RE.match(name))


def is_valid_ip_or_cidr(value: str) -> bool:
    try:
        ipaddress.ip_network(value, strict=False)
        return True
    except ValueError:
        return False


def normalize_domain(value: str) -> str:
    """Reduce a URL or hostname to a bare lower-case hostname."""
    value = value.strip()
    if "://" in value:
        value = urlsplit(value).hostname or ""
    else:
        value = value.split("/", 1)[0].split(":", 1)[0]
    return value.lower().rstrip(".")


def split_domain(domain: str) -> Tuple[str, str]:
    """Split a hostname into (registrable name, public suffix).

    ``www.example.co.uk`` gives ``("example", "co.uk")``.
    """
    labels = domain.lower().rstrip(".").split(".")
    if len(labels) < 2:
        raise InvalidTarget(f"Not a registrable domain: {domain}")
    suffix_len = 2 if len(labels) >= 3 and ".".join(labels[-2:]) in _MULTI_LABEL_SUFFIXES else 1
    return labels[-suffix_len - 1], ".".join(labels[-suffix_len:])


def registrable_domain(domain: str) -> str:
    name, suffix = split_domain(domain)
    return f"{name}.{suffix}"


def get_ips_from_subnet(subnet: str, max_hosts: int = 256) -> Tuple[List[str], bool]:
    """Return up to ``max_hosts`` addresses from a subnet and whether it was cut short."""
    network = ipaddress.ip_network(subnet, strict=False)
    ips: List[str] = []
    truncated = False
    for host in network.hosts():
        if len(ips) >= max_hosts:
            truncated = True
            break
        ips.append(str(host))
    return ips, truncated


def is_public_ip(ip: str) -> bool:
    """True when an address is globally routable, so third-party lookups make sense."""
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def parse_target(raw: str, max_hosts: int = 256) -> Target:
    """Classify a target string. Domains are returned without resolved IPs."""
    value = raw.strip()
    if not value:
        raise InvalidTarget("Target is empty")

    if is_valid_ip_or_cidr(value):
        if "/" in value:
            ips, truncated = get_ips_from_subnet(value, max_hosts)
            return Target(raw=raw, value=value, type="subnet", ips=ips, truncated=truncated)
        address = str(ipaddress.ip_address(value))
        return Target(raw=raw, value=address, type="ip", ips=[address])

    domain = normalize_domain(value)
    if not is_valid_hostname(domain):
        raise InvalidTarget(f"Not a valid domain, IP address or subnet: {raw}")
    return Target(raw=raw, value=domain, type="domain")


async def resolve_domain(domain: str, timeout: float = 5.0, limit: int = 8) -> List[str]:
    """Resolve a domain to its unique IPv4 addresses. Returns [] on failure."""
    loop = asyncio.get_running_loop()
    try:
        infos = await asyncio.wait_for(
            loop.getaddrinfo(domain, None, family=socket.AF_INET, type=socket.SOCK_STREAM),
            timeout=timeout,
        )
    except asyncio.TimeoutError:
        logger.error("DNS resolution timed out for %s", domain)
        return []
    except OSError as exc:
        logger.error("DNS resolution failed for %s: %s", domain, exc)
        return []

    ips: List[str] = []
    for info in infos:
        address = info[4][0]
        if address not in ips:
            ips.append(address)
    return ips[:limit]
