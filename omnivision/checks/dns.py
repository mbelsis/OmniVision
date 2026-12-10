"""DNS and email security checks: SPF, DMARC, MX and NS records."""
from __future__ import annotations

import logging
import re
from typing import Awaitable, Callable, Dict, List, Optional

import dns.asyncresolver
import dns.exception
import dns.resolver

from ..findings import make_finding
from ..targets import registrable_domain

logger = logging.getLogger(__name__)

DNS_ATTEMPTS = 2

# A lookup returns the record values, or [] when the name or record type does
# not exist. It raises LookupFailed when the answer could not be obtained.
Lookup = Callable[[str, str], Awaitable[List[str]]]

_SPF_ALL_RE = re.compile(r"(?:^|\s)([+\-~?]?)all(?:\s|$)", re.IGNORECASE)
_DMARC_POLICY_RE = re.compile(r"(?:^|;)\s*p\s*=\s*([a-z]+)", re.IGNORECASE)


class LookupFailed(Exception):
    """A DNS query failed for a reason other than the record being absent."""


def _record_to_text(rdata, rdtype: str) -> str:
    if rdtype == "TXT":
        return b"".join(rdata.strings).decode("utf-8", "replace")
    if rdtype == "MX":
        return rdata.exchange.to_text().rstrip(".")
    if rdtype == "NS":
        return rdata.target.to_text().rstrip(".")
    if rdtype in ("CNAME", "PTR"):
        return rdata.target.to_text().rstrip(".").lower()
    return rdata.to_text()


async def dns_lookup(name: str, rdtype: str, timeout: float = 5.0) -> List[str]:
    """Resolve records with dnspython."""
    resolver = dns.asyncresolver.Resolver()
    resolver.timeout = timeout
    resolver.lifetime = timeout
    last_error: Exception = LookupFailed(f"{rdtype} lookup for {name} failed")
    for _attempt in range(DNS_ATTEMPTS):      # resolvers drop queries under load
        try:
            answer = await resolver.resolve(name, rdtype)
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            return []
        except dns.exception.DNSException as exc:
            last_error = exc
            continue
        return [_record_to_text(rdata, rdtype) for rdata in answer]
    raise LookupFailed(f"{rdtype} lookup for {name} failed: {type(last_error).__name__}") from last_error


async def try_lookup(lookup: Lookup, name: str, rdtype: str) -> Optional[List[str]]:
    """Like a lookup, but returns None instead of raising when the query fails."""
    try:
        return await lookup(name, rdtype)
    except LookupFailed as exc:
        logger.debug("%s", exc)
        return None


def analyze_spf(txt_records: List[str]) -> Dict:
    """Evaluate the SPF policy found in a domain's TXT records."""
    result: Dict = {"exists": False, "record": None, "findings": []}
    spf_records = [r for r in txt_records if r.lower().startswith("v=spf1")]

    if not spf_records:
        result["findings"].append(
            make_finding("HIGH", "Email Security", "No SPF record found", "dns_security.no_spf")
        )
        return result

    result["exists"] = True
    result["record"] = spf_records[0]

    if len(spf_records) > 1:
        result["findings"].append(
            make_finding(
                "MEDIUM",
                "Email Security",
                f"Found {len(spf_records)} SPF records; receivers treat multiple records as a permanent error",
                "dns_security.weak_spf",
            )
        )
        return result

    record = spf_records[0]
    match = _SPF_ALL_RE.search(record)
    qualifier = (match.group(1) or "+") if match else None

    if qualifier == "+":
        result["findings"].append(
            make_finding(
                "HIGH",
                "Email Security",
                "SPF record ends in '+all', which authorizes any sender",
                "dns_security.weak_spf",
            )
        )
    elif qualifier == "?":
        result["findings"].append(
            make_finding(
                "MEDIUM",
                "Email Security",
                "SPF record ends in '?all' (neutral), which does not reject unauthorized senders",
                "dns_security.weak_spf",
            )
        )
    elif qualifier is None and "redirect=" not in record.lower():
        result["findings"].append(
            make_finding(
                "MEDIUM",
                "Email Security",
                "SPF record exists but does not end with a strict or soft fail directive",
                "dns_security.weak_spf",
            )
        )
    return result


_DMARC_SUBPOLICY_RE = re.compile(r"(?:^|;)\s*sp\s*=\s*([a-z]+)", re.IGNORECASE)


def analyze_dmarc(txt_records: List[str], inherited: bool = False) -> Dict:
    """Evaluate the DMARC policy found at _dmarc.<domain>.

    With ``inherited`` the record belongs to the parent domain, where the
    subdomain policy (sp=) takes precedence over p=.
    """
    result: Dict = {"exists": False, "record": None, "policy": None, "findings": []}
    dmarc_records = [r for r in txt_records if r.lower().startswith("v=dmarc1")]

    if not dmarc_records:
        result["findings"].append(
            make_finding("HIGH", "Email Security", "No DMARC record found", "dns_security.no_dmarc")
        )
        return result

    record = dmarc_records[0]
    result["exists"] = True
    result["record"] = record
    match = _DMARC_POLICY_RE.search(record)
    policy = match.group(1).lower() if match else None
    if inherited:
        sub_match = _DMARC_SUBPOLICY_RE.search(record)
        if sub_match:
            policy = sub_match.group(1).lower()
    result["policy"] = policy

    if policy == "none":
        result["findings"].append(
            make_finding(
                "MEDIUM",
                "Email Security",
                "DMARC policy set to none - no enforcement",
                "dns_security.weak_dmarc",
            )
        )
    elif policy not in ("quarantine", "reject"):
        result["findings"].append(
            make_finding(
                "MEDIUM",
                "Email Security",
                "DMARC record has no valid policy (p=) tag",
                "dns_security.weak_dmarc",
            )
        )
    return result


async def check_dns_security(domain: str, lookup: Optional[Lookup] = None) -> Dict:
    """Check SPF, DMARC, MX and NS configuration for a domain."""
    lookup = lookup or dns_lookup
    results: Dict = {
        "spf": {"exists": False, "record": None},
        "dmarc": {"exists": False, "record": None, "policy": None},
        "mx": {"exists": False, "records": []},
        "txt": [],
        "ns": [],
        "findings": [],
        "errors": [],
    }

    async def query(name: str, rdtype: str) -> Optional[List[str]]:
        try:
            return await lookup(name, rdtype)
        except LookupFailed as exc:
            logger.warning("%s", exc)
            results["errors"].append(str(exc))
            return None

    txt = await query(domain, "TXT")
    if txt is not None:
        results["txt"] = txt
        spf = analyze_spf(txt)
        results["findings"].extend(spf.pop("findings"))
        results["spf"] = spf

    parent = registrable_domain(domain)
    is_subdomain = parent != domain

    dmarc_txt = await query(f"_dmarc.{domain}", "TXT")
    if dmarc_txt is not None:
        dmarc = analyze_dmarc(dmarc_txt)
        if not dmarc["exists"] and is_subdomain:
            # RFC 7489: a host without its own record uses the organizational domain's.
            parent_txt = await query(f"_dmarc.{parent}", "TXT")
            if parent_txt:
                inherited = analyze_dmarc(parent_txt, inherited=True)
                if inherited["exists"]:
                    dmarc = inherited
                    dmarc["inherited_from"] = parent
        results["findings"].extend(dmarc.pop("findings"))
        results["dmarc"] = dmarc

    mx = await query(domain, "MX")
    if mx is not None:
        # A single "." exchange is a null MX (RFC 7505): the domain accepts no mail.
        mx = [record for record in mx if record]
        results["mx"] = {"exists": bool(mx), "records": mx}
        if not mx:
            results["findings"].append(
                make_finding(
                    "INFO",
                    "Email Configuration",
                    "No MX records found - domain might not handle email",
                )
            )

    ns = await query(domain, "NS")
    if ns == [] and is_subdomain:
        ns = await query(parent, "NS")       # the zone that serves this host
    if ns is not None:
        results["ns"] = ns
        # Subdomains normally have no NS records of their own, so only a
        # single nameserver is reported, not an empty answer.
        if len(ns) == 1:
            results["findings"].append(
                make_finding(
                    "MEDIUM",
                    "DNS Configuration",
                    "Only one nameserver found - potential single point of failure",
                    "dns_security.single_nameserver",
                )
            )

    return results
