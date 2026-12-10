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
from .threatfox import describe as describe_threatfox
from .threatfox import threatfox_findings, threatfox_lookup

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
    try:
        total = int(data.get("url_count") or 0)     # the urls list can be shorter than the total
    except (TypeError, ValueError):
        total = 0
    return {
        "listed": bool(urls) or total > 0,
        "urls": max(total, len(urls)),
        "online": sum(1 for u in urls if isinstance(u, dict) and u.get("url_status") == "online"),
        "first_seen": data.get("firstseen"),
    }


def urlhaus_finding(target: str, urlhaus: Dict) -> Dict:
    """Live malware hosting is critical; a record with nothing online is history worth reviewing."""
    if urlhaus.get("online"):
        return make_finding(
            "CRITICAL", "Malware",
            f"URLhaus lists {urlhaus['urls']} malware URLs on {target} "
            f"({urlhaus['online']} currently online)", "threat_intel.malware_listed")
    since = f" since {str(urlhaus['first_seen'])[:10]}" if urlhaus.get("first_seen") else ""
    return make_finding(
        "MEDIUM", "Malware",
        f"URLhaus has recorded {urlhaus['urls']} malware URLs on {target}{since}; none are online "
        f"now. Confirm the cause was found and removed", "threat_intel.malware_history")


async def check_ip_abusech(session: Any, ip: str, auth_key: str, timeout: float = 15.0) -> Dict:
    """URLhaus and ThreatFox records for one address. Needs the abuse.ch Auth-Key."""
    if not auth_key:
        return {"skipped": True}
    urlhaus = await check_urlhaus(session, ip, auth_key, timeout)
    threatfox = await threatfox_lookup(session, ip, auth_key, timeout)
    findings: List[Dict] = []
    if urlhaus.get("listed"):
        findings.append(urlhaus_finding(ip, urlhaus))
    findings.extend(threatfox_findings(ip, threatfox))
    return {"urlhaus": urlhaus, "threatfox": threatfox, "findings": findings}


async def check_virustotal(session: Any, domain: str, api_key: str, timeout: float = 15.0) -> Dict:
    if not api_key:
        return {"skipped": True}
    status, data = await get_json(
        session, VIRUSTOTAL_URL.format(domain=domain), headers={"x-apikey": api_key},
        timeout=timeout, attempts=1,
    )
    if status == 404:
        return {"malicious": 0, "suspicious": 0, "known": False}
    if status == 401:
        return {"error": "VirusTotal lookup failed: the API key was rejected"}
    if status == 429:
        return {"error": "VirusTotal lookup failed: request quota used up (the free key allows "
                         "4 lookups a minute and 500 a day); try again later"}
    if status != 200 or not isinstance(data, dict):
        return {"error": f"VirusTotal lookup failed: {data if status is None else f'HTTP {status}'}"}
    attributes = (data.get("data") or {}).get("attributes") or {}
    stats = attributes.get("last_analysis_stats") or {}
    verdicts = attributes.get("last_analysis_results") or {}
    flagged_by = sorted(
        name for name, verdict in verdicts.items()
        if isinstance(verdict, dict) and verdict.get("category") in ("malicious", "suspicious"))
    return {
        "known": True,
        "malicious": int(stats.get("malicious") or 0),
        "suspicious": int(stats.get("suspicious") or 0),
        "reputation": attributes.get("reputation"),
        "flagged_by": flagged_by,
    }


SAFEBROWSING_MAX_URLS = 500      # limit of one threatMatches request


async def check_safebrowsing(session: Any, domain: str, api_key: str, timeout: float = 15.0,
                             urls: Optional[List[str]] = None) -> Dict:
    """Ask Google Safe Browsing about a site, or about the given URLs.

    Safe Browsing lists exact pages as well as whole sites. Only the URLs
    asked about can match, so a listing for a page deep inside a site is not
    found by asking about the site's front page.
    """
    if not api_key:
        return {"skipped": True}
    if urls is None:
        urls = [f"http://{domain}/", f"https://{domain}/"]
    urls = list(dict.fromkeys(urls))[:SAFEBROWSING_MAX_URLS]
    if not urls:
        return {"listed": False, "threats": [], "matches": {}}
    body = {
        "client": {"clientId": "omnivision", "clientVersion": "1"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE",
                            "POTENTIALLY_HARMFUL_APPLICATION"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url} for url in urls],
        },
    }
    status, data = await post_json(
        session, SAFEBROWSING_URL, params={"key": api_key}, json_body=body, timeout=timeout
    )
    if status != 200 or not isinstance(data, dict):
        reason = data if status is None else f"HTTP {status}"
        if isinstance(data, dict) and isinstance(data.get("error"), dict) and data["error"].get("message"):
            reason = f"{reason}: {data['error']['message']}"
        return {"error": f"Safe Browsing lookup failed: {reason}"}
    matches: Dict[str, List[str]] = {}
    for match in data.get("matches") or []:
        url = (match.get("threat") or {}).get("url") or "unknown"
        kind = match.get("threatType", "UNKNOWN")
        if kind not in matches.setdefault(url, []):
            matches[url].append(kind)
    threats = sorted({kind for kinds in matches.values() for kind in kinds})
    return {"listed": bool(threats), "threats": threats, "matches": matches}


async def check_safebrowsing_hosts(session: Any, hosts: List[str], api_key: str,
                                   timeout: float = 15.0) -> Dict:
    """Safe Browsing status of many host names in one request. Returns flagged hosts only."""
    urls = [f"https://{host}/" for host in hosts] + [f"http://{host}/" for host in hosts]
    result = await check_safebrowsing(session, "", api_key, timeout, urls=urls)
    if result.get("skipped") or result.get("error"):
        return result
    flagged: Dict[str, List[str]] = {}
    for url, kinds in result["matches"].items():
        host = urlsplit(url).hostname or url
        flagged[host] = sorted(set(flagged.get(host, [])) | set(kinds))
    findings = [
        make_finding("CRITICAL", "Phishing",
                     f"Google Safe Browsing flags {host}: {', '.join(kinds)}. Browsers show visitors "
                     f"a warning page", "threat_intel.phishing_listed")
        for host, kinds in sorted(flagged.items())
    ]
    return {"checked": len(hosts), "flagged": flagged, "findings": findings}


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
        findings.append(urlhaus_finding(domain, urlhaus))
    elif not urlhaus.get("skipped"):
        lines.append(f"URLhaus: {urlhaus.get('error', 'not listed')}")

    threatfox = await threatfox_lookup(session, domain, abusech_auth_key, timeout)
    sources["threatfox"] = threatfox
    if threatfox.get("listed"):
        lines.append(f"ThreatFox: LISTED - {describe_threatfox(threatfox)}")
        findings.extend(threatfox_findings(domain, threatfox))
    elif not threatfox.get("skipped"):
        lines.append(f"ThreatFox: {threatfox.get('error', 'not listed')}")

    virustotal = await check_virustotal(session, domain, virustotal_api_key, timeout)
    sources["virustotal"] = virustotal
    if virustotal.get("malicious") or virustotal.get("suspicious"):
        flagged = virustotal.get("malicious", 0)
        vendors = virustotal.get("flagged_by") or []
        named = f" ({', '.join(vendors[:5])}{' and others' if len(vendors) > 5 else ''})" if vendors else ""
        lines.append(f"VirusTotal: {flagged} vendors flag the domain as malicious, "
                     f"{virustotal.get('suspicious', 0)} as suspicious{named}")
        if flagged:
            findings.append(
                make_finding("HIGH" if flagged >= 3 else "MEDIUM", "Threat Intelligence",
                             f"{flagged} security vendors on VirusTotal flag {domain} as malicious{named}",
                             "threat_intel.vendor_flagged")
            )
        else:
            findings.append(
                make_finding("LOW", "Threat Intelligence",
                             f"{virustotal['suspicious']} security vendors on VirusTotal rate {domain} "
                             f"as suspicious{named}; none call it malicious")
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

    skipped = [name for name in ("urlhaus", "threatfox", "virustotal", "safebrowsing")
               if sources[name].get("skipped")]
    if skipped:
        lines.append(f"Not checked (no API key): {', '.join(skipped)}")

    return {"sources": sources, "findings": findings,
            "report": {"title": "PHISHING AND MALWARE REPUTATION", "lines": lines}}
