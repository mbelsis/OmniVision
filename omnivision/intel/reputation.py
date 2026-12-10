"""Domain reputation: phishing and malware listings.

OpenPhish needs no key. URLhaus (abuse.ch), VirusTotal and Google Safe
Browsing are used when their free API keys are configured.
"""
from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

from ..feeds import FeedCache
from ..findings import make_finding
from ..http import get_json, post_json

logger = logging.getLogger(__name__)

OPENPHISH_URL = "https://openphish.com/feed.txt"
URLHAUS_HOST_URL = "https://urlhaus-api.abuse.ch/v1/host/"
VIRUSTOTAL_URL = "https://www.virustotal.com/api/v3/domains/{domain}"
SAFEBROWSING_URL = "https://safebrowsing.googleapis.com/v4/threatMatches:find"


def host_matches(host: str, domain: str) -> bool:
    host, domain = host.lower().rstrip("."), domain.lower().rstrip(".")
    return host == domain or host.endswith("." + domain)


def openphish_matches(feed_text: Optional[str], domain: str) -> List[str]:
    """URLs in the OpenPhish feed hosted on the domain or one of its subdomains."""
    matches: List[str] = []
    for line in (feed_text or "").splitlines():
        url = line.strip()
        if not url:
            continue
        host = urlsplit(url if "://" in url else f"http://{url}").hostname or ""
        if host_matches(host, domain):
            matches.append(url)
    return matches


async def check_urlhaus(session: Any, domain: str, auth_key: str, timeout: float = 15.0) -> Dict:
    if not auth_key:
        return {"skipped": True}
    status, data = await post_json(
        session, URLHAUS_HOST_URL, headers={"Auth-Key": auth_key}, data={"host": domain}, timeout=timeout
    )
    if status != 200 or not isinstance(data, dict):
        return {"error": f"URLhaus lookup failed: {data if status is None else f'HTTP {status}'}"}
    if data.get("query_status") != "ok":
        return {"listed": False, "urls": 0, "online": 0}
    urls = data.get("urls") or []
    return {
        "listed": bool(urls),
        "urls": len(urls),
        "online": sum(1 for u in urls if isinstance(u, dict) and u.get("url_status") == "online"),
    }


async def check_virustotal(session: Any, domain: str, api_key: str, timeout: float = 15.0) -> Dict:
    if not api_key:
        return {"skipped": True}
    status, data = await get_json(
        session, VIRUSTOTAL_URL.format(domain=domain), headers={"x-apikey": api_key},
        timeout=timeout, attempts=1,
    )
    if status == 404:
        return {"malicious": 0, "suspicious": 0, "known": False}
    if status != 200 or not isinstance(data, dict):
        return {"error": f"VirusTotal lookup failed: {data if status is None else f'HTTP {status}'}"}
    attributes = (data.get("data") or {}).get("attributes") or {}
    stats = attributes.get("last_analysis_stats") or {}
    return {
        "known": True,
        "malicious": int(stats.get("malicious") or 0),
        "suspicious": int(stats.get("suspicious") or 0),
        "reputation": attributes.get("reputation"),
    }


async def check_safebrowsing(session: Any, domain: str, api_key: str, timeout: float = 15.0) -> Dict:
    if not api_key:
        return {"skipped": True}
    body = {
        "client": {"clientId": "omnivision", "clientVersion": "1"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE",
                            "POTENTIALLY_HARMFUL_APPLICATION"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": f"http://{domain}/"}, {"url": f"https://{domain}/"}],
        },
    }
    status, data = await post_json(
        session, SAFEBROWSING_URL, params={"key": api_key}, json_body=body, timeout=timeout
    )
    if status != 200 or not isinstance(data, dict):
        return {"error": f"Safe Browsing lookup failed: {data if status is None else f'HTTP {status}'}"}
    threats = sorted({m.get("threatType", "UNKNOWN") for m in data.get("matches") or []})
    return {"listed": bool(threats), "threats": threats}


async def check_domain_reputation(
    session: Any,
    domain: str,
    feeds: FeedCache,
    *,
    abusech_auth_key: str = "",
    virustotal_api_key: str = "",
    safebrowsing_api_key: str = "",
    timeout: float = 15.0,
) -> Dict:
    """Check whether a domain is listed for phishing or malware."""
    findings: List[Dict] = []
    lines: List[str] = []
    sources: Dict[str, Any] = {}

    feed = await feeds.get("openphish", OPENPHISH_URL)
    if feed is None:
        sources["openphish"] = {"error": "feed unavailable"}
        lines.append("OpenPhish: feed unavailable")
    else:
        matches = openphish_matches(feed, domain)
        sources["openphish"] = {"listed": bool(matches), "urls": matches[:10]}
        lines.append(f"OpenPhish: {'LISTED (' + str(len(matches)) + ' URLs)' if matches else 'not listed'}")
        if matches:
            findings.append(
                make_finding("CRITICAL", "Phishing",
                             f"{len(matches)} URLs on {domain} are in the OpenPhish phishing feed, "
                             f"e.g. {matches[0]}", "threat_intel.phishing_listed")
            )

    urlhaus = await check_urlhaus(session, domain, abusech_auth_key, timeout)
    sources["urlhaus"] = urlhaus
    if urlhaus.get("listed"):
        lines.append(f"URLhaus: LISTED ({urlhaus['urls']} URLs, {urlhaus['online']} online)")
        findings.append(
            make_finding("CRITICAL" if urlhaus["online"] else "HIGH", "Malware",
                         f"URLhaus lists {urlhaus['urls']} malware URLs on {domain} "
                         f"({urlhaus['online']} currently online)", "threat_intel.malware_listed")
        )
    elif not urlhaus.get("skipped"):
        lines.append(f"URLhaus: {urlhaus.get('error', 'not listed')}")

    virustotal = await check_virustotal(session, domain, virustotal_api_key, timeout)
    sources["virustotal"] = virustotal
    if virustotal.get("malicious") or virustotal.get("suspicious"):
        flagged = virustotal.get("malicious", 0)
        lines.append(f"VirusTotal: {flagged} vendors flag the domain as malicious, "
                     f"{virustotal.get('suspicious', 0)} as suspicious")
        if flagged:
            findings.append(
                make_finding("HIGH" if flagged >= 3 else "MEDIUM", "Threat Intelligence",
                             f"{flagged} security vendors on VirusTotal flag {domain} as malicious",
                             "threat_intel.vendor_flagged")
            )
    elif not virustotal.get("skipped"):
        lines.append(f"VirusTotal: {virustotal.get('error', 'clean')}")

    safebrowsing = await check_safebrowsing(session, domain, safebrowsing_api_key, timeout)
    sources["safebrowsing"] = safebrowsing
    if safebrowsing.get("listed"):
        lines.append(f"Google Safe Browsing: LISTED ({', '.join(safebrowsing['threats'])})")
        findings.append(
            make_finding("CRITICAL", "Phishing",
                         f"Google Safe Browsing flags {domain}: {', '.join(safebrowsing['threats'])}",
                         "threat_intel.phishing_listed")
        )
    elif not safebrowsing.get("skipped"):
        lines.append(f"Google Safe Browsing: {safebrowsing.get('error', 'not listed')}")

    skipped = [name for name in ("urlhaus", "virustotal", "safebrowsing") if sources[name].get("skipped")]
    if skipped:
        lines.append(f"Not checked (no API key): {', '.join(skipped)}")

    return {"sources": sources, "findings": findings,
            "report": {"title": "PHISHING AND MALWARE REPUTATION", "lines": lines}}
