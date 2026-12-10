"""Subdomain discovery and subdomain-takeover detection."""
from __future__ import annotations

import asyncio
import logging
from typing import Any, Dict, Iterable, List, Optional, Tuple

from ..findings import make_finding
from .ct_logs import is_non_production_name
from ..http import get_text
from ..targets import is_valid_hostname, registrable_domain
from .dns import Lookup, dns_lookup, try_lookup

logger = logging.getLogger(__name__)

COMMON_SUBDOMAINS = [
    "www", "mail", "webmail", "smtp", "imap", "pop", "mx", "ns1", "ns2", "ftp", "sftp", "vpn",
    "remote", "gateway", "portal", "intranet", "extranet", "admin", "login", "sso", "auth", "id",
    "api", "app", "apps", "mobile", "m", "dev", "test", "staging", "stage", "uat", "qa", "demo",
    "beta", "preprod", "blog", "shop", "store", "support", "help", "docs", "wiki", "status",
    "cdn", "static", "assets", "media", "img", "files", "download", "git", "gitlab", "jenkins",
    "ci", "jira", "confluence", "grafana", "kibana", "monitor", "db", "mysql", "backup", "old",
    "autodiscover", "owa", "exchange", "citrix", "rdp", "crm", "erp", "hr", "cloud", "secure",
]

# CNAME suffix -> (service, text shown by the service for an unclaimed name or None)
TAKEOVER_SERVICES: Dict[str, Tuple[str, Optional[str]]] = {
    "github.io": ("GitHub Pages", "There isn't a GitHub Pages site here"),
    "herokuapp.com": ("Heroku", "No such app"),
    "herokudns.com": ("Heroku", "No such app"),
    "s3.amazonaws.com": ("Amazon S3", "NoSuchBucket"),
    "s3-website": ("Amazon S3 website", "NoSuchBucket"),
    "azurewebsites.net": ("Azure App Service", None),
    "cloudapp.net": ("Azure Cloud Services", None),
    "cloudapp.azure.com": ("Azure VM", None),
    "trafficmanager.net": ("Azure Traffic Manager", None),
    "blob.core.windows.net": ("Azure Blob Storage", None),
    "azureedge.net": ("Azure CDN", None),
    "azure-api.net": ("Azure API Management", None),
    "elasticbeanstalk.com": ("AWS Elastic Beanstalk", None),
    "ghost.io": ("Ghost", "Domain error"),
    "myshopify.com": ("Shopify", "Sorry, this shop is currently unavailable"),
    "surge.sh": ("Surge", "project not found"),
    "bitbucket.io": ("Bitbucket", "Repository not found"),
    "pantheonsite.io": ("Pantheon", "The gods are wise"),
    "zendesk.com": ("Zendesk", "Help Center Closed"),
    "readme.io": ("ReadMe", "Project doesnt exist"),
    "helpscoutdocs.com": ("Help Scout", "No settings were found for this company"),
    "unbouncepages.com": ("Unbounce", "The requested URL was not found on this server"),
    "wordpress.com": ("WordPress.com", "Do you want to register"),
    "fastly.net": ("Fastly", "Fastly error: unknown domain"),
    "readthedocs.io": ("Read the Docs", "unknown to Read the Docs"),
    "webflow.io": ("Webflow", "The page you are looking for doesn't exist or has been moved"),
    "tumblr.com": ("Tumblr", "There's nothing here"),
    "cargocollective.com": ("Cargo", "404 Not Found"),
}
MAX_SUBDOMAINS = 300


def match_service(cname: str) -> Optional[Tuple[str, Optional[str]]]:
    cname = cname.lower().rstrip(".")
    for suffix, service in TAKEOVER_SERVICES.items():
        if cname.endswith("." + suffix) or cname == suffix or (suffix == "s3-website" and ".s3-website" in cname):
            return service
    return None


def names_from_certificates(certificates: Iterable[Dict], domain: str) -> List[str]:
    """Hostnames under ``domain`` found in certificate transparency entries."""
    zone = registrable_domain(domain)
    names = set()
    for certificate in certificates or []:
        for name in str(certificate.get("name") or "").splitlines():
            name = name.strip().lower().lstrip("*.")
            if name != zone and name.endswith("." + zone) and is_valid_hostname(name):
                names.add(name)
    return sorted(names)


async def inspect_subdomain(name: str, lookup: Lookup, session: Any = None, timeout: float = 8.0) -> Optional[Dict]:
    """Resolve a name. Returns None when it does not exist at all."""
    cnames = await try_lookup(lookup, name, "CNAME") or []
    addresses = await try_lookup(lookup, name, "A")
    if not cnames and not addresses:
        return None
    entry: Dict[str, Any] = {"name": name, "cname": cnames[0] if cnames else None,
                             "addresses": addresses or [], "status": "ok"}
    if not cnames:
        return entry

    service = match_service(cnames[0])
    if addresses == []:                       # the alias points at a name that no longer exists
        entry["status"] = "takeover" if service else "dangling"
        entry["service"] = service[0] if service else None
        return entry

    if service and service[1] and session is not None:
        for scheme in ("https", "http"):
            status, body, _ = await get_text(session, f"{scheme}://{name}/", timeout=timeout, max_bytes=200_000)
            if status is not None:
                if service[1].lower() in body.lower():
                    entry["status"] = "takeover"
                    entry["service"] = service[0]
                break
    return entry


async def check_subdomains(
    domain: str,
    certificates: Optional[Iterable[Dict]] = None,
    session: Any = None,
    lookup: Optional[Lookup] = None,
    *,
    wordlist: Optional[List[str]] = None,
    concurrency: int = 30,
    max_names: int = MAX_SUBDOMAINS,
) -> Dict:
    """Discover subdomains and flag the ones that can be taken over."""
    lookup = lookup or dns_lookup
    zone = registrable_domain(domain)
    wordlist = COMMON_SUBDOMAINS if wordlist is None else wordlist

    from_ct = names_from_certificates(certificates or [], zone)
    candidates: List[str] = []
    for name in from_ct + [f"{word}.{zone}" for word in wordlist]:
        if name not in candidates:
            candidates.append(name)
    truncated = len(candidates) > max_names
    candidates = candidates[:max_names]

    # With wildcard DNS every guessed name resolves, so guesses prove nothing.
    wildcard = bool(await try_lookup(lookup, f"omnivision-wildcard-check.{zone}", "A"))
    if wildcard:
        candidates = [name for name in candidates if name in from_ct]

    semaphore = asyncio.Semaphore(max(1, concurrency))

    async def guarded(name: str) -> Optional[Dict]:
        async with semaphore:
            try:
                return await inspect_subdomain(name, lookup, session)
            except Exception as exc:
                logger.debug("Subdomain check failed for %s: %s", name, exc)
                return None

    entries = [e for e in await asyncio.gather(*(guarded(name) for name in candidates)) if e]
    entries.sort(key=lambda e: e["name"])

    findings: List[Dict] = []
    for entry in entries:
        if entry["status"] == "takeover":
            findings.append(make_finding(
                "HIGH", "Subdomain Takeover",
                f"{entry['name']} points to an unclaimed {entry.get('service')} resource "
                f"({entry['cname']}); an attacker can claim it and serve content on your domain",
                "subdomains.takeover"))
        elif entry["status"] == "dangling":
            findings.append(make_finding(
                "MEDIUM", "Subdomain Takeover",
                f"{entry['name']} is an alias for {entry['cname']}, which no longer exists "
                f"(dangling DNS record)", "subdomains.dangling_cname"))

    live = [e for e in entries if e["addresses"]]
    non_production = [e["name"] for e in live if is_non_production_name(e["name"][: -len(zone) - 1])]
    if non_production:
        shown = ", ".join(non_production[:5]) + (f" and {len(non_production) - 5} more" if len(non_production) > 5 else "")
        findings.append(make_finding(
            "LOW", "Subdomains",
            f"Non-production or legacy hosts are publicly reachable: {shown}. Such systems are "
            f"often unpatched and less protected", "subdomains.non_production"))
    lines = [f"Discovered {len(entries)} subdomains ({len(live)} resolving); "
             f"{len(from_ct)} names came from certificate logs"]
    if wildcard:
        lines.append("Wildcard DNS detected: name guessing was skipped")
    if truncated:
        lines.append(f"Only the first {max_names} candidate names were checked")
    for entry in entries[:25]:
        target = entry["cname"] or ", ".join(entry["addresses"][:2])
        flag = "" if entry["status"] == "ok" else f"  [{entry['status'].upper()}]"
        lines.append(f"  {entry['name']} -> {target}{flag}")
    if len(entries) > 25:
        lines.append(f"  ... and {len(entries) - 25} more (see the JSON report)")

    return {"subdomains": entries, "wildcard": wildcard, "findings": findings,
            "report": {"title": "SUBDOMAINS", "lines": lines}}
