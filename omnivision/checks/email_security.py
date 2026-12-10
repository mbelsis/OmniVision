"""Email hardening beyond basic SPF/DMARC presence.

Covers the SPF DNS-lookup limit, DKIM keys, DMARC coverage, MTA-STS,
TLS reporting, BIMI and STARTTLS support on the mail servers.
"""
from __future__ import annotations

import asyncio
import base64
import logging
import re
from typing import Any, Awaitable, Callable, Dict, List, Optional, Set, Tuple

from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import load_der_public_key

from ..findings import make_finding
from ..http import get_text
from .dns import Lookup, dns_lookup, try_lookup

logger = logging.getLogger(__name__)

SPF_LOOKUP_LIMIT = 10
DKIM_SELECTORS = [
    "default", "google", "selector1", "selector2", "k1", "k2", "k3", "s1", "s2", "dkim", "mail",
    "smtp", "email", "key1", "key2", "mandrill", "mxvault", "zoho", "zmail", "protonmail",
    "protonmail2", "protonmail3", "fm1", "fm2", "fm3", "amazonses", "sendgrid", "smtpapi",
    "mailjet", "pm", "postmark", "mte1", "mte2", "krs", "sig1", "cm", "hs1", "hs2", "everlytickey1",
    "20230601", "20221208", "20210112", "20161025",
]
_TAG_RE = re.compile(r"(?:^|;)\s*([a-z]+)\s*=\s*([^;]*)", re.IGNORECASE)

SmtpProbe = Callable[[str], Awaitable[Optional[bool]]]


def parse_tags(record: str) -> Dict[str, str]:
    """Parse 'k=v; k2=v2' records (DMARC, DKIM, MTA-STS, TLS-RPT)."""
    return {key.lower(): value.strip() for key, value in _TAG_RE.findall(record)}


async def count_spf_lookups(domain: str, lookup: Lookup, _seen: Optional[Set[str]] = None) -> int:
    """Count the DNS lookups an SPF evaluation of ``domain`` causes (RFC 7208 limit: 10)."""
    seen = _seen if _seen is not None else set()
    if domain in seen or len(seen) > 40:
        return 0
    seen.add(domain)
    records = await try_lookup(lookup, domain, "TXT") or []
    spf = next((r for r in records if r.lower().startswith("v=spf1")), None)
    if not spf:
        return 0
    count = 0
    for term in spf.split()[1:]:
        term = term.lstrip("+-~?").lower()
        if term.startswith("include:"):
            count += 1 + await count_spf_lookups(term[8:], lookup, seen)
        elif term.startswith("redirect="):
            count += 1 + await count_spf_lookups(term[9:], lookup, seen)
        elif term == "a" or term.startswith(("a:", "a/")) or term == "mx" or term.startswith(("mx:", "mx/")):
            count += 1
        elif term.startswith("exists:") or term == "ptr" or term.startswith("ptr:"):
            count += 1
    return count


def dkim_key_bits(record: str) -> Optional[int]:
    """RSA key size of a DKIM record; 0 for a revoked key; None when not RSA or unreadable."""
    tags = parse_tags(record)
    key = re.sub(r"\s+", "", tags.get("p", ""))
    if "p" in tags and not key:
        return 0
    try:
        public_key = load_der_public_key(base64.b64decode(key + "=" * (-len(key) % 4)))
    except Exception:
        return None
    return public_key.key_size if isinstance(public_key, rsa.RSAPublicKey) else None


async def find_dkim_keys(domain: str, lookup: Lookup, selectors: Optional[List[str]] = None) -> List[Dict]:
    selectors = DKIM_SELECTORS if selectors is None else selectors

    async def probe(selector: str) -> Optional[Dict]:
        records = await try_lookup(lookup, f"{selector}._domainkey.{domain}", "TXT") or []
        record = next((r for r in records if "p=" in r.replace(" ", "")), None)
        if record is None:
            return None
        return {"selector": selector, "bits": dkim_key_bits(record)}

    # A wildcard under _domainkey answers for every selector and proves nothing.
    if await probe("omnivision-no-such-selector") is not None:
        return [{"selector": "*", "bits": 0, "wildcard": True}]
    found = await asyncio.gather(*(probe(selector) for selector in selectors))
    return [entry for entry in found if entry]


def parse_mta_sts_policy(text: str) -> Dict:
    policy: Dict[str, Any] = {"mx": []}
    for line in text.splitlines():
        key, _, value = line.partition(":")
        key, value = key.strip().lower(), value.strip()
        if key == "mx":
            policy["mx"].append(value)
        elif key in ("version", "mode", "max_age"):
            policy[key] = value
    return policy


async def smtp_starttls(host: str, port: int = 25, timeout: float = 10.0) -> Optional[bool]:
    """True/False when the server does/does not offer STARTTLS; None when unreachable."""
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout)
    except (OSError, asyncio.TimeoutError):
        return None
    try:
        async def read_reply() -> str:
            lines = []
            while True:
                line = (await asyncio.wait_for(reader.readline(), timeout)).decode("ascii", "replace")
                if not line:
                    break
                lines.append(line)
                if len(line) < 4 or line[3] != "-":
                    break
            return "".join(lines)

        if not (await read_reply()).startswith("220"):
            return None
        writer.write(b"EHLO omnivision.invalid\r\n")
        await writer.drain()
        reply = await read_reply()
        if not reply.startswith("250"):
            return None
        return "STARTTLS" in reply.upper()
    except (OSError, asyncio.TimeoutError):
        return None
    finally:
        try:
            writer.write(b"QUIT\r\n")
            writer.close()
        except OSError:
            pass


async def check_email_security(
    domain: str,
    session: Any,
    lookup: Optional[Lookup] = None,
    *,
    smtp_probe: Optional[SmtpProbe] = smtp_starttls,
    selectors: Optional[List[str]] = None,
    timeout: float = 10.0,
) -> Dict:
    """Run the email hardening checks. ``smtp_probe=None`` skips connecting to mail servers."""
    lookup = lookup or dns_lookup
    findings: List[Dict] = []
    lines: List[str] = []
    result: Dict[str, Any] = {}

    mx = [m for m in (await try_lookup(lookup, domain, "MX") or []) if m]
    result["mx"] = mx

    # SPF lookup limit
    lookups = await count_spf_lookups(domain, lookup)
    result["spf_lookups"] = lookups
    lines.append(f"SPF DNS lookups: {lookups} (limit {SPF_LOOKUP_LIMIT})")
    if lookups > SPF_LOOKUP_LIMIT:
        findings.append(make_finding(
            "MEDIUM", "Email Security",
            f"SPF record needs {lookups} DNS lookups; receivers stop at {SPF_LOOKUP_LIMIT} and treat "
            f"the record as broken", "email_security.spf_too_many_lookups"))

    # DMARC coverage
    dmarc_records = await try_lookup(lookup, f"_dmarc.{domain}", "TXT") or []
    dmarc = next((r for r in dmarc_records if r.lower().startswith("v=dmarc1")), None)
    if dmarc:
        tags = parse_tags(dmarc)
        policy = tags.get("p", "").lower()
        gaps = []
        if policy in ("quarantine", "reject"):
            if tags.get("pct", "100") != "100":
                gaps.append(f"policy applies to only {tags['pct']}% of mail (pct)")
            if tags.get("sp", "").lower() == "none":
                gaps.append("subdomains are exempt (sp=none)")
        if "rua" not in tags and mx:
            gaps.append("no aggregate report address (rua)")
        result["dmarc_gaps"] = gaps
        if gaps:
            findings.append(make_finding("LOW", "Email Security",
                                         f"DMARC record is incomplete: {'; '.join(gaps)}",
                                         "email_security.dmarc_partial"))
        lines.append(f"DMARC policy: {policy or 'missing'}" + (f" ({'; '.join(gaps)})" if gaps else ""))

    # DKIM
    keys = await find_dkim_keys(domain, lookup, selectors)
    result["dkim"] = keys
    if keys and keys[0].get("wildcard"):
        lines.append("DKIM: wildcard record with an empty key (the domain declares it signs no mail)")
    elif keys:
        lines.append("DKIM selectors found: " + ", ".join(
            f"{k['selector']} ({k['bits']} bit)" if k["bits"]
            else f"{k['selector']} (revoked)" if k["bits"] == 0 else k["selector"] for k in keys))
        weak = [k for k in keys if k["bits"] and k["bits"] < 1024]
        short = [k for k in keys if k["bits"] and 1024 <= k["bits"] < 2048]
        if weak:
            findings.append(make_finding(
                "HIGH", "Email Security",
                "DKIM keys shorter than 1024 bits can be factored: "
                + ", ".join(f"{k['selector']} ({k['bits']} bit)" for k in weak),
                "email_security.weak_dkim_key"))
        if short:
            findings.append(make_finding(
                "LOW", "Email Security",
                "DKIM keys below the recommended 2048 bits: "
                + ", ".join(f"{k['selector']} ({k['bits']} bit)" for k in short)))
    else:
        lines.append("DKIM selectors found: none among common selector names")
        if mx:
            findings.append(make_finding(
                "INFO", "Email Security",
                "No DKIM key found under common selector names (a custom selector may still exist)"))

    if mx:
        # MTA-STS
        sts_records = await try_lookup(lookup, f"_mta-sts.{domain}", "TXT") or []
        has_sts = any(r.lower().startswith("v=stsv1") for r in sts_records)
        mode = None
        if has_sts:
            status, body, _ = await get_text(
                session, f"https://mta-sts.{domain}/.well-known/mta-sts.txt", timeout=timeout,
                max_bytes=65536)
            if status == 200:
                mode = parse_mta_sts_policy(body).get("mode")
        result["mta_sts"] = {"record": has_sts, "mode": mode}
        if not has_sts:
            lines.append("MTA-STS: not configured")
            findings.append(make_finding(
                "LOW", "Email Security",
                "MTA-STS is not configured, so inbound mail can be downgraded to unencrypted delivery",
                "email_security.no_mta_sts"))
        elif mode != "enforce":
            lines.append(f"MTA-STS: record present, policy mode '{mode or 'unreadable'}'")
            findings.append(make_finding(
                "LOW", "Email Security",
                f"MTA-STS policy is not enforced (mode: {mode or 'policy file unreadable'})",
                "email_security.no_mta_sts"))
        else:
            lines.append("MTA-STS: enforced")

        # TLS reporting
        rpt = await try_lookup(lookup, f"_smtp._tls.{domain}", "TXT") or []
        result["tls_rpt"] = any(r.lower().startswith("v=tlsrptv1") for r in rpt)
        lines.append(f"TLS reporting (TLS-RPT): {'configured' if result['tls_rpt'] else 'not configured'}")

        # STARTTLS on the mail servers
        if smtp_probe is not None:
            servers = mx[:3]
            outcomes = await asyncio.gather(*(smtp_probe(server) for server in servers))
            result["starttls"] = dict(zip(servers, outcomes))
            without = [server for server, offered in zip(servers, outcomes) if offered is False]
            unreachable = [server for server, offered in zip(servers, outcomes) if offered is None]
            if without:
                findings.append(make_finding(
                    "MEDIUM", "Email Security",
                    f"Mail servers do not offer STARTTLS: {', '.join(without)}",
                    "email_security.no_starttls"))
            if unreachable:
                lines.append("STARTTLS: could not reach " + ", ".join(unreachable)
                             + " on port 25 (outbound port 25 is often blocked)")
            offered = [s for s, o in zip(servers, outcomes) if o]
            if offered:
                lines.append("STARTTLS offered by: " + ", ".join(offered))

    bimi = await try_lookup(lookup, f"default._bimi.{domain}", "TXT") or []
    result["bimi"] = any(r.lower().startswith("v=bimi1") for r in bimi)
    lines.append(f"BIMI: {'configured' if result['bimi'] else 'not configured'}")

    result["findings"] = findings
    result["report"] = {"title": "EMAIL HARDENING", "lines": lines}
    return result
