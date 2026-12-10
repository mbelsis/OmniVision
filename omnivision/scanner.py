"""Scan orchestration: run every check for a target and score the result."""
from __future__ import annotations

import asyncio
import logging
from datetime import datetime, timezone
from typing import Any, Awaitable, Dict, List, Optional, Sequence

import aiohttp

from .checks import typosquatting
from .checks.dns_hardening import check_dns_hardening
from .checks.email_security import check_email_security
from .checks.external_tools import run_tool
from .checks.subdomains import check_subdomains
from .checks.web_security import check_web_security
from .feeds import FeedCache
from .http import make_session
from .intel.asn import NetworkInfo, routing_findings
from .intel.blocklists import IpFeeds, check_domain_dnsbl, check_ip_blacklists
from .intel.hibp import check_breaches
from .intel.leak_sites import check_leak_sites
from .intel.leakcheck import leakcheck_lookup
from .intel.xposedornot import check_email_exposure, xposedornot_domain
from .intel.internetdb import internetdb_findings, internetdb_lookup
from .intel.rdap import check_domain_registration
from .intel.reputation import check_domain_reputation, check_ip_abusech, check_safebrowsing_hosts
from .intel.vulns import cve_findings, enrich_cves
from .checks.cloud import check_cloud_exposure
from .checks.ct_logs import check_certificate_logs
from .checks.dns import check_dns_security
from .checks.http_headers import check_http_headers
from .checks.nmap import WEAK_CIPHER_GRADES, run_nmap
from .checks.tls import check_ssl_cert, evaluate_tls
from .config import CRITICAL_SERVICES, Settings
from .findings import (calculate_risk_score, make_finding, overall_risk_level, summarize_categories,
                       unscore_duplicate_tool_findings)
from .intel.abuseipdb import abuseipdb_lookup
from .intel.censys import censys_lookup
from .intel.otx import otx_lookup
from .intel.shodan import shodan_lookup
from .progress import ProgressTracker
from .targets import InvalidTarget, is_public_ip, parse_target, resolve_domain

logger = logging.getLogger(__name__)

CDN_KEYWORDS = ("cloudflare", "akamai", "fastly", "cloudfront", "incapsula", "imperva", "cdn")
TYPOSQUATTING_TIMEOUT = 120.0
_NOT_PUBLIC = {"error": "Address is not publicly routable", "skipped": True}


def collect_open_ports(ip_result: Dict) -> Dict[int, List[str]]:
    """Merge open ports from every source into {port: [sources]}."""
    ports: Dict[int, List[str]] = {}

    def add(port: Any, source: str) -> None:
        try:
            number = int(port)
        except (TypeError, ValueError):
            return
        sources = ports.setdefault(number, [])
        if source not in sources:
            sources.append(source)

    for service in ip_result.get("nmap", {}).get("services", []) or []:
        if service.get("state", "open") == "open":
            add(service.get("port"), "nmap")
    for port in ip_result.get("shodan", {}).get("ports", []) or []:
        add(port, "Shodan")
    for port in ip_result.get("internetdb", {}).get("ports", []) or []:
        add(port, "InternetDB")
    for service in ip_result.get("censys", {}).get("services", []) or []:
        add(service.get("port"), "Censys")
    return dict(sorted(ports.items()))


def collect_vulns(ip_result: Dict) -> List[str]:
    """CVE ids reported for a host by Shodan and InternetDB."""
    vulns = set(ip_result.get("shodan", {}).get("vulns") or [])
    vulns.update(ip_result.get("internetdb", {}).get("vulns") or [])
    return sorted(vulns)


def ip_findings(ip: str, ip_result: Dict, enrichment: Optional[Dict[str, Dict]] = None) -> List[Dict]:
    """Derive findings from the data collected for one IP address."""
    findings: List[Dict] = []

    vulns = collect_vulns(ip_result)
    if vulns:
        findings.extend(cve_findings(ip, vulns, enrichment or {}))
    findings.extend(internetdb_findings(ip, ip_result.get("internetdb", {})))
    findings.extend(ip_result.get("blacklists", {}).get("findings") or [])
    findings.extend(ip_result.get("abusech", {}).get("findings") or [])
    if vulns:
        findings.append(
            make_finding(
                "HIGH",
                "Vulnerabilities",
                f"Found {len(vulns)} known vulnerabilities for {ip}",
                "known_vulnerabilities",
            )
        )

    score = ip_result.get("abuseipdb", {}).get("abuseConfidenceScore")
    if isinstance(score, (int, float)) and score > 0:
        severity = "HIGH" if score > 50 else "MEDIUM" if score > 20 else "LOW"
        findings.append(
            make_finding(
                severity,
                "Abuse Reports",
                f"AbuseIPDB confidence score: {score}% for {ip}",
                "abuse_reports" if severity != "LOW" else None,
            )
        )

    for port, sources in collect_open_ports(ip_result).items():
        if port in CRITICAL_SERVICES:
            findings.append(
                make_finding(
                    "MEDIUM",
                    "Exposed Services",
                    f"Critical service {CRITICAL_SERVICES[port]} exposed on {ip} port {port} "
                    f"(seen by {', '.join(sources)})",
                    "exposed_services",
                )
            )

    for service in ip_result.get("nmap", {}).get("services", []) or []:
        grade = service.get("tls_least_strength")
        if grade in WEAK_CIPHER_GRADES:
            findings.append(
                make_finding(
                    "MEDIUM",
                    "SSL Configuration",
                    f"Weak TLS cipher suites offered on {ip} port {service.get('port')} "
                    f"(weakest grade {grade})",
                    "weak_ciphers",
                )
            )
    return findings


def detect_cdn(results: Dict) -> Optional[str]:
    """Name the CDN in front of the target, if any source reveals one."""
    cdn = results.get("http_headers", {}).get("cdn")
    if cdn:
        return cdn
    for ip_result in results.get("ip_results", {}).values():
        shodan = ip_result.get("shodan", {})
        for value in (shodan.get("organization"), shodan.get("isp")):
            if isinstance(value, str) and any(word in value.lower() for word in CDN_KEYWORDS):
                return value
    return None


def typosquatting_findings(section: Dict) -> List[Dict]:
    domains = section.get("similar_domains") or []
    if not domains:
        return []
    count = len(domains)
    severity = "HIGH" if count > 5 else "MEDIUM" if count > 2 else "LOW"
    return [
        make_finding(
            severity,
            "Typosquatting",
            f"Found {count} recently registered similar domains",
            "typosquatting",
        )
    ]


# Domain sections whose results carry a ready-made "findings" list.
DOMAIN_SECTIONS = (
    "dns_security", "email_security", "dns_hardening", "http_headers", "web_security",
    "certificate_logs", "subdomains", "cloud_exposure", "reputation", "domain_blacklists",
    "registration", "breaches", "leaked_credentials", "exposed_accounts", "email_exposure",
    "leak_sites", "otx",
)


SHARED_HOSTING_HINTS = (
    "bluehost", "hostgator", "unifiedlayer", "websitewelcome", "secureserver.net", "siteground",
    "dreamhost", "hostinger", "inmotionhosting", "a2hosting", "namecheaphosting",
)


def shared_hosting_provider(ip_result: Dict) -> Optional[str]:
    """The reverse DNS name, when it shows the address is a shared hosting server."""
    reverse = str((ip_result.get("network") or {}).get("reverse_dns") or "").lower()
    return reverse if any(hint in reverse for hint in SHARED_HOSTING_HINTS) else None


def _attribute(ip: str, ip_result: Dict, findings: List[Dict]) -> List[Dict]:
    """Say which host names an address serves, and do not score a hosting provider's own server.

    On shared hosting the open ports and vulnerabilities belong to the
    provider's platform and to its other customers; the site owner cannot fix them.
    """
    names = ip_result.get("hostnames") or []
    shared = shared_hosting_provider(ip_result)
    if not names and not shared:
        return findings
    label = f"{ip} ({', '.join(names[:3])})" if names else ip
    attributed = []
    for finding in findings:
        finding = dict(finding, finding=str(finding.get("finding", "")).replace(ip, label))
        if shared:
            finding["severity"] = "INFO"
            finding.pop("risk_key", None)
            finding.pop("weight", None)
            finding["finding"] += f" [shared hosting server {shared}: the provider's platform, not scored]"
        attributed.append(finding)
    if shared:
        attributed.insert(0, make_finding(
            "LOW", "Subdomains" if names else "Exposed Services",
            f"{label} is on a shared hosting server ({shared}). Sites there share an address and "
            f"software with other customers, outside your control", "subdomains.shared_hosting"))
    return attributed


def compile_findings(results: Dict, now: Optional[datetime] = None) -> List[Dict]:
    """Collect the findings of every section of a scan."""
    findings: List[Dict] = []
    enrichment = results.get("vulnerability_intel") or {}
    for ip, ip_result in results.get("ip_results", {}).items():
        findings.extend(_attribute(ip, ip_result, ip_findings(ip, ip_result, enrichment)))
    findings.extend(results.get("routing", {}).get("findings") or [])

    if results.get("target_type") == "domain":
        domain_findings: List[Dict] = []
        for section in DOMAIN_SECTIONS:
            domain_findings.extend(results.get(section, {}).get("findings") or [])
        findings.extend(merge_account_findings(results, domain_findings))
        findings.extend(evaluate_tls(results.get("ssl_cert", {"error": "not checked"}), now))
        findings.extend(typosquatting_findings(results.get("typosquatting", {})))
        for tool_result in (results.get("external_tools") or {}).values():
            findings.extend(tool_result.get("findings") or [])
    return unscore_duplicate_tool_findings(findings)


def _account_sources(results: Dict) -> List[Dict]:
    """What each breach source says about the organization's accounts, in one common shape."""
    sources = []
    hibp = results.get("breaches") or {}
    if "exposed_accounts" in hibp:
        sources.append({"name": "Have I Been Pwned", "exposed": hibp.get("exposed_accounts") or 0,
                        "stolen": len(hibp.get("stealer_log_accounts") or []), "unit": "addresses"})
    leakcheck = results.get("leaked_credentials") or {}
    if "accounts" in leakcheck:
        with_password = leakcheck.get("accounts_with_password") or 0
        sources.append({"name": "LeakCheck", "exposed": leakcheck.get("accounts") or 0,
                        "stolen": len(leakcheck.get("stealer_log_accounts") or []), "unit": "accounts",
                        "extra": f", {with_password} with a password" if with_password else ""})
    xposed = results.get("exposed_accounts") or {}
    if "exposed_accounts" in xposed:
        sources.append({"name": "XposedOrNot", "exposed": xposed.get("exposed_accounts") or 0,
                        "stolen": 0, "unit": "addresses"})
    listed = results.get("email_exposure") or {}
    if "addresses" in listed:
        checked = [a for a in listed["addresses"] if a.get("checked")]
        sources.append({"name": "your address list", "exposed": listed.get("exposed") or 0,
                        "stolen": sum(1 for a in checked if a.get("stealer_logs")),
                        "unit": f"of {len(checked)} addresses"})
    return sources


ACCOUNT_KEYS = ("breaches.exposed_accounts", "breaches.stealer_logs")


def merge_account_findings(results: Dict, findings: List[Dict]) -> List[Dict]:
    """Report exposed accounts once, however many breach sources found them.

    Have I Been Pwned, LeakCheck, XposedOrNot and the address list all
    describe the same exposure. When more than one reports it, their findings
    are replaced by a single one that gives each source's count.
    """
    sources = _account_sources(results)
    merged: List[Dict] = []
    done = set()
    for finding in findings:
        key = finding.get("risk_key")
        if key not in ACCOUNT_KEYS or sum(1 for f in findings if f.get("risk_key") == key) < 2:
            merged.append(finding)
            continue
        if key in done:
            continue
        done.add(key)
        if key == "breaches.exposed_accounts":
            parts = "; ".join(f"{s['name']}: {s['exposed']} {s['unit']}{s.get('extra', '')}"
                              for s in sources if s["exposed"])
            merged.append(make_finding(
                "MEDIUM", "Data Breaches",
                f"Email accounts of the organization appear in third-party breaches ({parts}). "
                f"Their passwords may be known to attackers", key))
        else:
            parts = "; ".join(f"{s['name']}: {s['stolen']}" for s in sources if s["stolen"])
            merged.append(make_finding(
                "HIGH", "Data Breaches",
                f"Accounts of the organization appear in infostealer logs ({parts}): malware on a device "
                f"captured their passwords. Reset them and check those devices", key))
    return merged


async def _guarded(name: str, awaitable: Awaitable[Dict], progress: Optional[ProgressTracker]) -> Dict:
    """Run one check, turning an unexpected failure into an error result."""
    try:
        return await awaitable
    except Exception as exc:  # a failing check must not abort the scan
        logger.exception("%s failed", name)
        return {"error": f"{name} failed: {type(exc).__name__}: {exc}"}
    finally:
        if progress is not None:
            progress.update(message=name)


async def _scan_typosquatting(domain: str, days: int) -> Dict:
    try:
        similar = await asyncio.wait_for(
            typosquatting.find_similar_domains(domain, max_age_days=days),
            timeout=TYPOSQUATTING_TIMEOUT,
        )
    except asyncio.TimeoutError:
        return {
            "error": f"Typosquatting check timed out after {int(TYPOSQUATTING_TIMEOUT)} seconds",
            "similar_domains": [],
        }
    return {
        "similar_domains": similar,
        "report": typosquatting.format_typosquatting_report(similar),
    }


class ScanContext:
    """Objects shared by every check in one scan."""

    def __init__(self, session: Any, settings: Settings):
        self.session = session
        self.settings = settings
        self.feeds = FeedCache(session, settings.cache_dir, settings.cache_ttl)
        self.ip_feeds = IpFeeds(self.feeds)
        self.network = NetworkInfo(session, timeout=settings.request_timeout)
        self._censys_lock: Optional[asyncio.Lock] = None

    def enabled(self, name: str) -> bool:
        return name not in self.settings.skip

    def censys_lock(self) -> asyncio.Lock:
        """Censys allows one request at a time, so every lookup in a scan shares this lock."""
        if self._censys_lock is None:
            self._censys_lock = asyncio.Lock()
        return self._censys_lock


CDN_EDGE_NOTE = "Port scan skipped: this address is a CDN edge, so a scan would describe the CDN, not your server"
SUBDOMAIN_HOST_NOTE = ("Not port-scanned: found through a subdomain and may be shared or third-party "
                       "hosting. Use --scan-subdomains to port-scan such hosts")
SHARED_HOST_NOTE = ("Not port-scanned: this is a shared hosting server that belongs to the provider "
                    "and serves other customers")


def subdomain_hosts(section: Dict, known_ips: Sequence[str], limit: int) -> Dict[str, List[str]]:
    """Addresses that subdomains point at directly and that the main scan did not cover.

    Names that are aliases (CNAME) are left out: they usually belong to a
    service provider, not to the organisation being assessed.
    """
    hosts: Dict[str, List[str]] = {}
    for entry in section.get("subdomains") or []:
        if entry.get("cname"):
            continue
        for address in entry.get("addresses") or []:
            if address in known_ips or not is_public_ip(address):
                continue
            if address not in hosts and len(hosts) >= limit:
                continue
            hosts.setdefault(address, []).append(entry["name"])
    return hosts


def outside_cdn_finding(ip_results: Dict[str, Dict]) -> Optional[Dict]:
    """Note hosts that bypass the CDN protecting the main site."""
    exposed = [
        f"{', '.join(result['hostnames'][:2])} ({ip})"
        for ip, result in sorted(ip_results.items())
        if result.get("hostnames") and "cdn" not in (result.get("internetdb", {}).get("tags") or [])
    ]
    if not exposed:
        return None
    shown = "; ".join(exposed[:5]) + (f" and {len(exposed) - 5} more" if len(exposed) > 5 else "")
    return make_finding(
        "INFO", "Subdomains",
        f"The main site is behind a CDN, but these hosts are reachable directly and do not get its "
        f"protection: {shown}")


async def _scan_ip(context: ScanContext, ip: str, semaphore: asyncio.Semaphore,
                   port_scan: bool = True, from_subdomain: bool = False) -> Dict:
    session, settings = context.session, context.settings
    retry = {
        "timeout": settings.request_timeout,
        "attempts": settings.retry_attempts,
        "delay": settings.retry_delay,
    }
    async with semaphore:
        result: Dict = {}
        if is_public_ip(ip):
            result["shodan"] = await shodan_lookup(session, ip, settings.shodan_api_key, **retry)
            result["abuseipdb"] = await abuseipdb_lookup(session, ip, settings.abuseipdb_api_key, **retry)
            if settings.censys_api_token:
                result["censys"] = await censys_lookup(
                    session, ip, settings.censys_api_token, lock=context.censys_lock(), **retry
                )
            if context.enabled("internetdb"):
                result["internetdb"] = await internetdb_lookup(session, ip, **retry)
            if context.enabled("blacklists"):
                result["blacklists"] = await check_ip_blacklists(ip, context.ip_feeds)
                if settings.abusech_auth_key:
                    result["abusech"] = await check_ip_abusech(
                        session, ip, settings.abusech_auth_key, settings.request_timeout)
            if context.enabled("routing"):
                result["network"] = await context.network.for_ip(ip)
        else:
            result["shodan"] = dict(_NOT_PUBLIC)
            result["abuseipdb"] = dict(_NOT_PUBLIC)
        if not port_scan:
            result["nmap"] = {"error": SUBDOMAIN_HOST_NOTE, "skipped": True, "services": []}
        elif settings.passive or not context.enabled("nmap"):
            result["nmap"] = {"error": "Port scan skipped", "skipped": True, "services": []}
        elif "cdn" in (result.get("internetdb", {}).get("tags") or []):
            result["nmap"] = {"error": CDN_EDGE_NOTE, "skipped": True, "services": []}
        elif from_subdomain and shared_hosting_provider(result):
            result["nmap"] = {"error": SHARED_HOST_NOTE, "skipped": True, "services": []}
        else:
            result["nmap"] = await run_nmap(ip, settings.nmap_args, settings.nmap_timeout)
        return result


async def _check_subdomain_reputation(session: Any, settings: Settings, results: Dict) -> None:
    """Ask Google Safe Browsing about every live subdomain, not only the main domain."""
    reputation = results.get("reputation")
    names = [entry["name"] for entry in (results.get("subdomains") or {}).get("subdomains") or []
             if entry.get("addresses")]
    if not settings.safebrowsing_api_key or not names or not isinstance(reputation, dict):
        return
    try:
        outcome = await check_safebrowsing_hosts(
            session, names, settings.safebrowsing_api_key, settings.request_timeout)
    except Exception as exc:    # an optional extra must not abort the scan
        logger.warning("Safe Browsing subdomain check failed: %s", exc)
        return
    reputation.setdefault("sources", {})["safebrowsing_subdomains"] = outcome
    lines = reputation.setdefault("report", {"title": "PHISHING AND MALWARE REPUTATION", "lines": []})["lines"]
    if outcome.get("error"):
        lines.append(f"Google Safe Browsing (subdomains): {outcome['error']}")
        return
    flagged = outcome.get("flagged") or {}
    lines.append(f"Google Safe Browsing (subdomains): {len(flagged)} of {outcome.get('checked', 0)} flagged"
                 + (f" - {', '.join(sorted(flagged))}" if flagged else ""))
    reputation.setdefault("findings", []).extend(outcome.get("findings") or [])


async def _run_external_tools(domain: str, settings: Settings) -> Dict:
    url = f"https://{domain}"
    outcomes = await asyncio.gather(
        *(run_tool(tool, url, settings.tool_timeout) for tool in settings.tools)
    )
    return dict(zip(settings.tools, outcomes))


async def analyze_target(
    target: str,
    settings: Optional[Settings] = None,
    session: Any = None,
) -> Dict:
    """Analyze a domain, IP address or subnet and return the full results.

    Raises :class:`omnivision.targets.InvalidTarget` for a malformed target.
    """
    settings = settings or Settings.from_env()
    parsed = parse_target(target, settings.max_hosts)

    results: Dict = {
        "target": parsed.value,
        "target_type": parsed.type,
        "scan_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "mode": "passive" if settings.passive else "active",
        "notes": [],
        "ips": list(parsed.ips),
        "ip_results": {},
        "findings": [],
        "risk_score": 0,
        "risk_level": "INFO",
    }
    if parsed.truncated:
        results["notes"].append(
            f"Subnet is larger than --max-hosts; only the first {settings.max_hosts} hosts were scanned"
        )

    progress = ProgressTracker(1, "Analyzing target", disable=not settings.show_progress)
    own_session = session is None
    if own_session:
        session = make_session()
    try:
        if parsed.type == "domain":
            results["ips"] = (await resolve_domain(parsed.value))[: settings.max_hosts]
            if not results["ips"]:
                results["notes"].append(
                    "Domain did not resolve to an IPv4 address; IP-based checks were skipped"
                )

        context = ScanContext(session, settings)
        active = not settings.passive
        domain_checks: Dict[str, Awaitable[Dict]] = {}
        if parsed.type == "domain":
            domain = parsed.value
            timeout = settings.request_timeout
            available: Dict[str, Any] = {
                "dns_security": lambda: check_dns_security(domain),
                "email_security": lambda: check_email_security(
                    domain, session, timeout=timeout, **({} if active else {"smtp_probe": None})),
                "dns_hardening": lambda: check_dns_hardening(
                    domain, **({} if active else {"axfr_probe": None, "recursion_probe": None})),
                "http_headers": lambda: check_http_headers(domain, session, timeout),
                "web_security": lambda: check_web_security(
                    domain, session, timeout=timeout, probe_paths=active),
                "certificate_logs": lambda: check_certificate_logs(domain, session),
                "cloud_exposure": lambda: check_cloud_exposure(domain, session, timeout),
                "reputation": lambda: check_domain_reputation(
                    session, domain, context.feeds,
                    abusech_auth_key=settings.abusech_auth_key,
                    virustotal_api_key=settings.virustotal_api_key,
                    safebrowsing_api_key=settings.safebrowsing_api_key,
                    timeout=timeout),
                "domain_blacklists": lambda: check_domain_dnsbl(domain),
                "registration": lambda: check_domain_registration(session, domain, timeout),
                "breaches": lambda: check_breaches(session, domain, timeout, api_key=settings.hibp_api_key),
                "leaked_credentials": lambda: leakcheck_lookup(session, domain, settings.leakcheck_api_key, timeout),
                "exposed_accounts": lambda: xposedornot_domain(
                    session, domain, settings.xposedornot_api_key, timeout),
                "leak_sites": lambda: check_leak_sites(
                    session, domain, settings.company, timeout, api_key=settings.ransomware_live_api_key),
                "otx": lambda: otx_lookup(
                    session, domain, settings.otx_api_key, timeout=timeout,
                    attempts=settings.retry_attempts, delay=settings.retry_delay),
                "typosquatting": lambda: _scan_typosquatting(domain, settings.typosquat_days),
                "ssl_cert": lambda: check_ssl_cert(domain, timeout=timeout, probe_protocols=active),
            }
            if settings.emails:
                available["email_exposure"] = lambda: check_email_exposure(session, settings.emails, timeout)
            domain_checks = {name: build() for name, build in available.items() if context.enabled(name)}

        ips = results["ips"]
        follow_ups = 2 if parsed.type == "domain" else 0
        progress.set_total(len(ips) + len(domain_checks) + follow_ups + 1)
        semaphore = asyncio.Semaphore(5 * max(1, settings.parallel_factor))

        ip_tasks = [
            _guarded(f"IP scan {ip}", _scan_ip(context, ip, semaphore), progress)
            for ip in ips
        ]
        domain_tasks = [
            _guarded(name, awaitable, progress) for name, awaitable in domain_checks.items()
        ]
        outcomes = await asyncio.gather(*ip_tasks, *domain_tasks)

        for ip, outcome in zip(ips, outcomes[: len(ips)]):
            if "error" in outcome and "nmap" not in outcome:
                outcome = {"shodan": dict(outcome), "abuseipdb": dict(outcome), "nmap": dict(outcome, services=[])}
            results["ip_results"][ip] = outcome
        for name, outcome in zip(domain_checks, outcomes[len(ips):]):
            results[name] = outcome

        # Second pass: checks that build on the first.
        if parsed.type == "domain":
            if context.enabled("subdomains"):
                certificates = results.get("certificate_logs", {}).get("certificates") or []
                results["subdomains"] = await _guarded(
                    "subdomains", check_subdomains(parsed.value, certificates, session), progress)
                await _check_subdomain_reputation(session, settings, results)
                # Subdomains often point at servers the main domain does not: look those up too.
                extra = subdomain_hosts(results["subdomains"], ips, settings.max_hosts)
                scans = await asyncio.gather(*(
                    _guarded(f"IP scan {ip}", _scan_ip(
                        context, ip, semaphore, port_scan=settings.scan_subdomain_hosts,
                        from_subdomain=True), None)
                    for ip in extra))
                for (ip, names), outcome in zip(extra.items(), scans):
                    if "error" in outcome and "nmap" not in outcome:
                        continue
                    outcome["hostnames"] = names
                    results["ip_results"][ip] = outcome
            else:
                progress.update()
            if settings.tools and active:
                results["external_tools"] = await _guarded(
                    "external tools", _run_external_tools(parsed.value, settings), progress)
            else:
                progress.update()

        all_cves = sorted({cve for r in results["ip_results"].values() for cve in collect_vulns(r)})
        if all_cves:
            try:
                results["vulnerability_intel"] = await enrich_cves(
                    session, all_cves, context.feeds, settings.request_timeout)
            except Exception as exc:
                logger.warning("CVE enrichment failed: %s", exc)

        if context.network.networks:
            networks = context.network.networks
            results["routing"] = {
                "networks": networks,
                "findings": routing_findings(networks),
                "report": {
                    "title": "NETWORK AND ROUTING",
                    "lines": [
                        f"{prefix} - AS{info.get('asn')} {info.get('name') or ''} - RPKI: "
                        f"{info.get('rpki') or 'not checked'}"
                        for prefix, info in sorted(networks.items())
                    ],
                },
            }

        cdn = detect_cdn(results)
        if cdn:
            results["cdn_detected"] = cdn
            note = outside_cdn_finding(results["ip_results"])
            if note and isinstance(results.get("subdomains"), dict):
                results["subdomains"].setdefault("findings", []).append(note)

        results["findings"] = compile_findings(results, datetime.now(timezone.utc))
        results["risk_score"] = calculate_risk_score(results["findings"])
        results["risk_level"] = overall_risk_level(results["risk_score"], results["findings"])
        results["category_summary"] = summarize_categories(results["findings"])
        progress.update(message="Analysis complete")
    finally:
        progress.close()
        if own_session:
            await session.close()

    return results


__all__ = [
    "InvalidTarget",
    "analyze_target",
    "collect_open_ports",
    "collect_vulns",
    "compile_findings",
    "detect_cdn",
    "ip_findings",
    "typosquatting_findings",
]
