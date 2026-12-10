"""Plain-text report."""
from __future__ import annotations

from datetime import datetime
from typing import Dict, List

from ..checks.tls import days_until
from ..config import SEVERITY_ORDER
from ..findings import group_by_severity, summarize_categories
from .recommendations import build_recommendations

RULE = "-" * 50
CLOUD_SECTIONS = (
    ("s3_buckets", "S3 Buckets"),
    ("azure_blobs", "Azure Storage Accounts"),
    ("gcp_storage", "Google Cloud Storage"),
)


def _has_data(section: Dict) -> bool:
    return bool(section) and "error" not in section


def describe_asset(asset) -> str:
    """One line for a cloud storage asset (dict from the scanner, or a plain URL)."""
    if isinstance(asset, dict):
        access = f" ({asset['access']})" if asset.get("access") else ""
        return f"{asset.get('url', asset.get('name', 'Unknown'))}{access}"
    return str(asset)


# Sections rendered from the "report" block each check returns, in this order.
GENERIC_SECTIONS = (
    "http_headers", "email_security", "dns_hardening", "web_security", "subdomains", "reputation",
    "domain_blacklists", "otx", "registration", "breaches", "routing",
)


def generic_sections(results: Dict) -> List[Dict]:
    """Title and lines for every check that describes itself with a report block."""
    sections: List[Dict] = []
    candidates = [(name, results.get(name)) for name in GENERIC_SECTIONS]
    candidates += sorted((results.get("external_tools") or {}).items())
    for name, section in candidates:
        if not isinstance(section, dict):
            continue
        report = section.get("report") or {}
        title = report.get("title") or name.replace("_", " ").upper()
        if section.get("error"):
            sections.append({"title": title, "lines": [f"Error: {section['error']}"]})
        elif report.get("lines"):
            sections.append({"title": title, "lines": [str(line) for line in report["lines"]]})
    return sections


def recent_certificates(certificates: List[Dict], limit: int = 5) -> List[Dict]:
    """The newest certificates, without the duplicates that logs record for each issuance."""
    seen, unique = set(), []
    for cert in certificates:
        key = (cert.get("name"), str(cert.get("date") or "")[:10])
        if key in seen:
            continue
        seen.add(key)
        unique.append(cert)
        if len(unique) == limit:
            break
    return unique


def protocol_label(ssl_data: Dict) -> str:
    label = str(ssl_data.get("protocol"))
    if ssl_data.get("client_limited") and label != "TLSv1.3":
        label += " (the newest this Python installation supports; the server may offer TLSv1.3)"
    return label


def ip_extra_lines(ip_result: Dict) -> List[str]:
    """Lines for the keyless per-IP sources: InternetDB, blacklists and routing."""
    lines: List[str] = []
    if ip_result.get("hostnames"):
        lines.append(f"Hosts: {', '.join(ip_result['hostnames'])}")
    internetdb = ip_result.get("internetdb", {})
    if internetdb.get("found"):
        lines.append(f"Open Ports (InternetDB): {', '.join(map(str, internetdb.get('ports', []))) or 'None'}")
        if internetdb.get("vulns"):
            shown = internetdb["vulns"][:10]
            more = len(internetdb["vulns"]) - len(shown)
            lines.append("Known CVEs (InternetDB): " + ", ".join(shown) + (f" and {more} more" if more > 0 else ""))
        if internetdb.get("tags"):
            lines.append(f"Tags: {', '.join(internetdb['tags'])}")
    network = ip_result.get("network", {})
    if network.get("asn"):
        owner = f"AS{network['asn']}" + (f" ({network['name']})" if network.get("name") else "")
        lines.append(f"Network: {network.get('prefix')} - {owner} - RPKI: {network.get('rpki') or 'not checked'}")
        if network.get("reverse_dns"):
            lines.append(f"Reverse DNS: {network['reverse_dns']}")
    elif network.get("error"):
        lines.append("Network: owner and routing data not available")
    blacklists = ip_result.get("blacklists", {})
    dnsbl = blacklists.get("dnsbl") or {}
    if dnsbl.get("checked"):
        listed = dnsbl.get("listed_on") or []
        lines.append(f"DNS Blocklists: {'listed on ' + ', '.join(listed) if listed else 'clean'} "
                     f"({dnsbl['checked']} checked)")
    abusech = ip_result.get("abusech") or {}
    if abusech and not abusech.get("skipped"):
        parts = []
        for label, key in (("URLhaus", "urlhaus"), ("ThreatFox", "threatfox")):
            source = abusech.get(key) or {}
            parts.append(f"{label} {'error' if source.get('error') else 'LISTED' if source.get('listed') else 'clean'}")
        lines.append(f"abuse.ch: {', '.join(parts)}")
    hits = [name for name, hit in (blacklists.get("feeds") or {}).items() if hit]
    if hits:
        lines.append(f"Threat Feeds: listed in {', '.join(hits)}")
    return lines


def format_report_text(results: Dict) -> str:
    """Format analysis results into a readable text report."""
    report: List[str] = []
    report.append("=" * 50)
    report.append(f"EXTERNAL RECONNAISSANCE REPORT FOR {results.get('target', 'unknown')}")
    report.append("=" * 50)
    report.append(f"Scan Time: {results.get('scan_time', 'Unknown')}")
    report.append(f"Target Type: {str(results.get('target_type', 'unknown')).upper()}")
    report.append(f"Risk Level: {results.get('risk_level', 'INFO')}")
    report.append(f"Risk Score: {results.get('risk_score', 0)}")
    report.append("")

    for note in results.get("notes", []):
        report.append(f"NOTE: {note}")
    if results.get("notes"):
        report.append("")

    if results.get("cdn_detected"):
        report.append("WARNING: Target appears to be behind a CDN")
        report.append(f"CDN Provider: {results['cdn_detected']}")
        report.append("This may affect the accuracy of IP-based reconnaissance.")
        report.append("")

    findings = results.get("findings", [])
    summary = results.get("category_summary") or summarize_categories(findings)
    if summary:
        report.append("RISK BY CATEGORY")
        report.append(RULE)
        for entry in summary:
            report.append(f"  {entry['category']:<32} {entry['worst']:<9} "
                          f"{entry['count']:>3} findings  score {entry['score']}")
        report.append("")

    report.append("FINDINGS SUMMARY")
    report.append(RULE)
    if not findings:
        report.append("No significant findings detected.")
        report.append("")
    else:
        groups = group_by_severity(findings)
        for severity in SEVERITY_ORDER:
            if groups[severity]:
                report.append(f"{severity} Severity Findings:")
                for index, finding in enumerate(groups[severity], 1):
                    report.append(f"  {index}. [{finding.get('category', 'Unknown')}] {finding.get('finding', '')}")
                report.append("")

    if results.get("ip_results"):
        report.append("IP DETAILS")
        report.append(RULE)
        for ip, ip_result in results["ip_results"].items():
            report.append(f"IP: {ip}")

            shodan = ip_result.get("shodan", {})
            if _has_data(shodan) and shodan.get("found", True):
                report.append(f"  Organization: {shodan.get('organization', 'Unknown')}")
                report.append(f"  Country: {shodan.get('country', 'Unknown')}")
                report.append(f"  City: {shodan.get('city', 'Unknown')}")
                report.append(f"  Open Ports (Shodan): {', '.join(map(str, shodan.get('ports', []))) or 'None'}")
                if shodan.get("vulns"):
                    report.append(f"  Vulnerabilities: {', '.join(shodan['vulns'])}")
            elif _has_data(shodan):
                report.append("  Shodan: no data for this address")

            abuse = ip_result.get("abuseipdb", {})
            if _has_data(abuse):
                report.append(f"  Abuse Confidence Score: {abuse.get('abuseConfidenceScore', 'N/A')}%")
                report.append(f"  Total Reports: {abuse.get('totalReports', 'N/A')}")

            censys = ip_result.get("censys", {})
            if _has_data(censys) and censys.get("services"):
                ports = ", ".join(str(s.get("port")) for s in censys["services"] if s.get("port"))
                report.append(f"  Open Ports (Censys): {ports}")

            for line in ip_extra_lines(ip_result):
                report.append(f"  {line}")

            nmap = ip_result.get("nmap", {})
            if nmap.get("error"):
                report.append(f"  Port Scan: {nmap['error']}")
            elif nmap.get("services"):
                report.append("  Services:")
                for service in nmap["services"]:
                    report.append(
                        f"    {service.get('port')}/{service.get('protocol', 'tcp')} - {service.get('service', 'unknown')}"
                    )
            else:
                report.append("  Services: no open ports found")
            report.append("")

    if results.get("target_type") == "domain":
        ssl_data = results.get("ssl_cert", {})
        if _has_data(ssl_data):
            report.append("SSL CERTIFICATE")
            report.append(RULE)
            expiry = ssl_data.get("expiry_date")
            if isinstance(expiry, datetime):
                report.append(f"Expiry Date: {expiry.strftime('%Y-%m-%d')}")
                report.append(f"Days to Expiry: {days_until(expiry)}")
            report.append(f"Issuer: {ssl_data.get('issuer', {}).get('organizationName', 'Unknown')}")
            report.append(f"Subject: {ssl_data.get('subject', {}).get('commonName', 'Unknown')}")
            if ssl_data.get("verified") is not None:
                report.append(f"Trusted: {'Yes' if ssl_data['verified'] else 'No'}")
            if ssl_data.get("cipher_suite"):
                report.append(f"Cipher Suite: {ssl_data['cipher_suite']}")
            if ssl_data.get("protocol"):
                report.append(f"Protocol: {protocol_label(ssl_data)}")
            report.append("")
        elif ssl_data.get("error"):
            report.append("SSL CERTIFICATE")
            report.append(RULE)
            report.append(f"Error: {ssl_data['error']}")
            report.append("")

        dns_data = results.get("dns_security", {})
        if _has_data(dns_data):
            report.append("DNS SECURITY")
            report.append(RULE)
            spf = dns_data.get("spf", {})
            report.append(f"SPF Record: {'Present' if spf.get('exists') else 'Missing'}")
            if spf.get("record"):
                report.append(f"  {spf['record']}")
            dmarc = dns_data.get("dmarc", {})
            inherited = f" (inherited from {dmarc['inherited_from']})" if dmarc.get("inherited_from") else ""
            report.append(f"DMARC Record: {'Present' if dmarc.get('exists') else 'Missing'}{inherited}")
            if dmarc.get("record"):
                report.append(f"  {dmarc['record']}")
            mx = dns_data.get("mx", {})
            report.append(f"MX Records: {'Present' if mx.get('exists') else 'Missing'}")
            for record in mx.get("records", []):
                report.append(f"  {record}")
            report.append(f"Nameservers: {', '.join(dns_data.get('ns', [])) or 'None found'}")
            for error in dns_data.get("errors", []):
                report.append(f"Lookup error: {error}")
            report.append("")

        cert_data = results.get("certificate_logs", {})
        if cert_data:
            report.append("CERTIFICATE TRANSPARENCY")
            report.append(RULE)
            if cert_data.get("error"):
                report.append(f"Error: {cert_data['error']}")
            elif cert_data.get("certificates"):
                certificates = cert_data["certificates"]
                report.append(f"Found {len(certificates)} certificates in transparency logs")
                report.append("Most recent certificates:")
                for index, cert in enumerate(recent_certificates(certificates), 1):
                    names = ", ".join(str(cert.get("name") or "Unknown").splitlines())
                    report.append(f"  {index}. Issuer: {cert.get('issuer') or 'Unknown'}")
                    report.append(f"     Subject: {names}")
                    report.append(f"     Date: {cert.get('date') or 'Unknown'}")
            else:
                report.append("No certificates found in transparency logs")
            report.append("")

        cloud_data = results.get("cloud_exposure", {})
        if _has_data(cloud_data):
            report.append("CLOUD EXPOSURE")
            report.append(RULE)
            assets = cloud_data.get("cloud_assets", {})
            if assets.get("github"):
                report.append("GitHub Assets:")
                for asset in assets["github"]:
                    report.append(f"  Organization: {asset.get('url', 'Unknown')}")
                    report.append(f"  Public Repos: {asset.get('public_repos', 0)}")
            for key, title in CLOUD_SECTIONS:
                if assets.get(key):
                    report.append(f"{title}:")
                    for asset in assets[key]:
                        report.append(f"  {describe_asset(asset)}")
            if not any(assets.values()):
                report.append("No cloud assets named after the domain were found")
            report.append("")

        typo = results.get("typosquatting", {})
        if typo:
            report.append("TYPOSQUATTING DETECTION")
            report.append(RULE)
            if typo.get("error"):
                report.append(f"Error: {typo['error']}")
            elif typo.get("similar_domains"):
                domains = typo["similar_domains"]
                report.append(f"Found {len(domains)} recently registered similar domains:")
                for index, domain in enumerate(domains, 1):
                    created = domain.get("creation_date")
                    created_text = created.strftime("%Y-%m-%d") if isinstance(created, datetime) else str(created)
                    report.append(f"  {index}. {domain.get('domain')}")
                    report.append(f"     Registered: {created_text}")
                    report.append(f"     Registrar: {domain.get('registrar') or 'Unknown'}")
            else:
                report.append("No suspicious similar domains found")
            report.append("")

    for section in generic_sections(results):
        report.append(section["title"])
        report.append(RULE)
        report.extend(section["lines"])
        report.append("")

    report.append("RECOMMENDATIONS")
    report.append(RULE)
    for index, recommendation in enumerate(build_recommendations(findings), 1):
        report.append(f"{index}. {recommendation}")

    return "\n".join(report)
