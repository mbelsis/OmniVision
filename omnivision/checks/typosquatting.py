"""Typosquatting detection: look-alike domains that were registered recently."""
from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Awaitable, Callable, Dict, List, Optional

from ..targets import is_valid_hostname, split_domain

logger = logging.getLogger(__name__)

# Look-alike substitutions that are valid in a hostname.
SUBSTITUTIONS = {
    "a": ["4"],
    "b": ["8", "6"],
    "e": ["3"],
    "g": ["9", "q"],
    "i": ["1", "l"],
    "l": ["1", "i"],
    "m": ["rn", "nn"],
    "o": ["0"],
    "q": ["g"],
    "s": ["5"],
    "t": ["7"],
    "u": ["v"],
    "v": ["u", "w"],
    "w": ["vv"],
    "z": ["2", "s"],
}

KEYBOARD_NEIGHBOURS = {
    "a": "qwsz", "b": "vghn", "c": "xdfv", "d": "serfcx", "e": "wsdr",
    "f": "drtgvc", "g": "ftyhbv", "h": "gyujnb", "i": "ujko", "j": "huikmn",
    "k": "jiolm", "l": "kop", "m": "njk", "n": "bhjm", "o": "iklp",
    "p": "ol", "q": "wa", "r": "edft", "s": "awedxz", "t": "rfgy",
    "u": "yhji", "v": "cfgb", "w": "qase", "x": "zsdc", "y": "tghu",
    "z": "asx",
}

COMMON_TLDS = ["com", "net", "org", "info", "co", "io", "biz"]
PREFIXES = ["my", "get", "login", "secure"]
SUFFIXES = ["app", "site", "online", "login", "support"]

DEFAULT_MAX_VARIATIONS = 150


def generate_variations(domain: str, max_variations: int = DEFAULT_MAX_VARIATIONS) -> List[str]:
    """Generate look-alike domains, most typical typos first.

    The result is deterministic, contains only valid hostnames and never
    includes the original domain.
    """
    try:
        name, tld = split_domain(domain)
    except ValueError:
        logger.error("Invalid domain format: %s", domain)
        return []

    name = name.lower()
    original = f"{name}.{tld}"
    names: List[str] = []

    # Omission
    names += [name[:i] + name[i + 1:] for i in range(len(name))]
    # Adjacent transposition
    names += [name[:i] + name[i + 1] + name[i] + name[i + 2:] for i in range(len(name) - 1)]
    # Repetition
    names += [name[:i] + name[i] + name[i:] for i in range(len(name))]
    # Look-alike substitution
    for i, char in enumerate(name):
        names += [name[:i] + sub + name[i + 1:] for sub in SUBSTITUTIONS.get(char, [])]
    # Hyphenation
    names += [name[:i] + "-" + name[i:] for i in range(1, len(name))]
    # Keyboard neighbours
    for i, char in enumerate(name):
        names += [name[:i] + near + name[i + 1:] for near in KEYBOARD_NEIGHBOURS.get(char, "")]
    # Affixes
    names += [f"{prefix}{name}" for prefix in PREFIXES]
    names += [f"{prefix}-{name}" for prefix in PREFIXES]
    names += [f"{name}{suffix}" for suffix in SUFFIXES]
    names += [f"{name}-{suffix}" for suffix in SUFFIXES]

    candidates = [f"{name}.{other}" for other in COMMON_TLDS if other != tld]
    candidates += [f"{variant}.{tld}" for variant in names]

    variations: List[str] = []
    seen = {original}
    for candidate in candidates:
        if candidate in seen or not is_valid_hostname(candidate):
            continue
        seen.add(candidate)
        variations.append(candidate)
        if len(variations) >= max_variations:
            break
    return variations


def normalize_date(value: Any) -> Optional[datetime]:
    """Reduce a WHOIS creation date (datetime, list or None) to an aware UTC datetime."""
    if isinstance(value, (list, tuple)):
        dates = [d for d in (normalize_date(item) for item in value) if d]
        return min(dates) if dates else None
    if not isinstance(value, datetime):
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


async def domain_resolves(domain: str, timeout: float = 3.0) -> bool:
    """True when a domain has an A record."""
    import dns.asyncresolver
    import dns.exception

    resolver = dns.asyncresolver.Resolver()
    resolver.timeout = timeout
    resolver.lifetime = timeout
    try:
        await resolver.resolve(domain, "A")
        return True
    except dns.exception.DNSException:
        return False


async def whois_lookup(domain: str, timeout: float = 10.0) -> Optional[Dict]:
    """Return creation date, registrar and name servers for a domain, or None."""
    import whois

    loop = asyncio.get_running_loop()
    try:
        record = await asyncio.wait_for(loop.run_in_executor(None, whois.whois, domain), timeout)
    except asyncio.TimeoutError:
        logger.debug("WHOIS timed out for %s", domain)
        return None
    except Exception as exc:  # python-whois raises many library-specific errors
        logger.debug("WHOIS failed for %s: %s", domain, exc)
        return None

    name_servers = record.get("name_servers") or []
    if isinstance(name_servers, str):
        name_servers = [name_servers]
    return {
        "creation_date": record.get("creation_date"),
        "registrar": record.get("registrar"),
        "name_servers": sorted({str(ns).lower() for ns in name_servers}),
    }


async def check_domain_age(
    domain: str,
    resolves: Callable[[str], Awaitable[bool]] = domain_resolves,
    whois_fn: Callable[[str], Awaitable[Optional[Dict]]] = whois_lookup,
) -> Optional[Dict]:
    """Return registration details for a domain that resolves, or None."""
    if not await resolves(domain):
        return None
    record = await whois_fn(domain)
    if not record:
        return None
    creation_date = normalize_date(record.get("creation_date"))
    if creation_date is None:
        return None
    return {
        "domain": domain,
        "creation_date": creation_date,
        "registrar": record.get("registrar"),
        "name_servers": list(record.get("name_servers") or []),
    }


async def find_similar_domains(
    domain: str,
    max_age_days: int = 30,
    *,
    max_variations: int = DEFAULT_MAX_VARIATIONS,
    concurrency: int = 10,
    resolves: Callable[[str], Awaitable[bool]] = domain_resolves,
    whois_fn: Callable[[str], Awaitable[Optional[Dict]]] = whois_lookup,
    now: Optional[datetime] = None,
) -> List[Dict]:
    """Find look-alike domains registered within the last ``max_age_days`` days."""
    variations = generate_variations(domain, max_variations)
    semaphore = asyncio.Semaphore(max(1, concurrency))

    async def check(variation: str) -> Optional[Dict]:
        async with semaphore:
            try:
                return await check_domain_age(variation, resolves, whois_fn)
            except Exception as exc:
                logger.debug("Error checking %s: %s", variation, exc)
                return None

    results = await asyncio.gather(*(check(variation) for variation in variations))

    cutoff = (now or datetime.now(timezone.utc)) - timedelta(days=max_age_days)
    recent = [r for r in results if r and r["creation_date"] >= cutoff]
    recent.sort(key=lambda r: r["creation_date"], reverse=True)
    return recent


def format_typosquatting_report(findings: List[Dict]) -> str:
    """Format typosquatting findings into a readable report."""
    if not findings:
        return "No suspicious similar domains found in the specified timeframe."

    output = ["", "TYPOSQUATTING DETECTION RESULTS", "=" * 30]
    for finding in findings:
        output.append(f"\nDomain: {finding['domain']}")
        output.append(f"Registration Date: {finding['creation_date'].strftime('%Y-%m-%d')}")
        output.append(f"Registrar: {finding.get('registrar') or 'Unknown'}")
        if finding.get("name_servers"):
            output.append(f"Name Servers: {', '.join(finding['name_servers'])}")
        output.append("-" * 30)
    return "\n".join(output)
