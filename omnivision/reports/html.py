"""HTML report. Every value that comes from a scan is escaped."""
from __future__ import annotations

from datetime import datetime
from html import escape
from typing import Dict, List

from ..checks.tls import days_until
from ..config import SEVERITY_ORDER
from ..findings import group_by_severity, summarize_categories
from .recommendations import build_recommendations
from .text import (CLOUD_SECTIONS, describe_asset, generic_sections, ip_extra_lines,
                   protocol_label, recent_certificates)

STYLE = """
    body { font-family: Arial, sans-serif; line-height: 1.6; margin: 0; padding: 20px; color: #333; }
    h1, h2, h3 { color: #2c3e50; }
    h1 { border-bottom: 2px solid #3498db; padding-bottom: 10px; }
    h2 { border-bottom: 1px solid #bdc3c7; padding-bottom: 5px; margin-top: 30px; }
    .container { max-width: 1200px; margin: 0 auto; }
    .summary { background-color: #f8f9fa; padding: 15px; border-radius: 5px; margin-bottom: 20px; }
    .warning { background-color: #fff3cd; color: #856404; padding: 15px; border-radius: 5px; margin-bottom: 20px; }
    .finding { margin-bottom: 10px; padding: 10px; border-radius: 5px; }
    .finding.critical { background-color: #f1aeb5; color: #58151c; }
    .finding.high { background-color: #f8d7da; color: #721c24; }
    .finding.medium { background-color: #fff3cd; color: #856404; }
    .finding.low { background-color: #d1ecf1; color: #0c5460; }
    .finding.info { background-color: #d6d8d9; color: #1b1e21; }
    table { width: 100%; border-collapse: collapse; margin-bottom: 20px; }
    th, td { padding: 12px 15px; text-align: left; border-bottom: 1px solid #ddd; }
    th { background-color: #f2f2f2; }
    tr:hover { background-color: #f5f5f5; }
    .recommendation { background-color: #e8f4f8; padding: 10px; margin-bottom: 10px; border-radius: 5px; }
"""


def e(value) -> str:
    """Escape any value for use in HTML text or attributes."""
    return escape("" if value is None else str(value), quote=True)


def _row(label: str, value) -> str:
    return f"      <tr><td>{e(label)}</td><td>{e(value)}</td></tr>"


def _has_data(section: Dict) -> bool:
    return bool(section) and "error" not in section


def format_report_html(results: Dict) -> str:
    """Format analysis results into an HTML report."""
    findings = results.get("findings", [])
    html: List[str] = [
        "<!DOCTYPE html>",
        "<html lang='en'>",
        "<head>",
        "  <meta charset='UTF-8'>",
        "  <meta name='viewport' content='width=device-width, initial-scale=1.0'>",
        f"  <title>External Reconnaissance Report for {e(results.get('target'))}</title>",
        f"  <style>{STYLE}  </style>",
        "</head>",
        "<body>",
        "  <div class='container'>",
        f"    <h1>External Reconnaissance Report for {e(results.get('target'))}</h1>",
        "    <div class='summary'>",
        f"      <p><strong>Scan Time:</strong> {e(results.get('scan_time'))}</p>",
        f"      <p><strong>Target Type:</strong> {e(str(results.get('target_type', 'unknown')).upper())}</p>",
        f"      <p><strong>Risk Level:</strong> {e(results.get('risk_level', 'INFO'))}</p>",
        f"      <p><strong>Risk Score:</strong> {e(results.get('risk_score', 0))}</p>",
        "    </div>",
    ]

    for note in results.get("notes", []):
        html.append(f"    <div class='warning'><p>{e(note)}</p></div>")

    if results.get("cdn_detected"):
        html.append("    <div class='warning'>")
        html.append("      <h3>WARNING: Target appears to be behind a CDN</h3>")
        html.append(f"      <p><strong>CDN Provider:</strong> {e(results['cdn_detected'])}</p>")
        html.append("      <p>This may affect the accuracy of IP-based reconnaissance.</p>")
        html.append("    </div>")

    summary = results.get("category_summary") or summarize_categories(findings)
    if summary:
        html.append("    <h2>Risk by Category</h2>")
        html.append("    <table>")
        html.append("      <tr><th>Category</th><th>Worst Severity</th><th>Findings</th><th>Score</th></tr>")
        for entry in summary:
            html.append(
                f"      <tr><td>{e(entry['category'])}</td><td>{e(entry['worst'])}</td>"
                f"<td>{e(entry['count'])}</td><td>{e(entry['score'])}</td></tr>"
            )
        html.append("    </table>")

    html.append("    <h2>Findings Summary</h2>")
    if not findings:
        html.append("    <p>No significant findings detected.</p>")
    else:
        groups = group_by_severity(findings)
        for severity in SEVERITY_ORDER:
            if not groups[severity]:
                continue
            html.append(f"    <h3>{severity} Severity Findings</h3>")
            for finding in groups[severity]:
                html.append(f"    <div class='finding {severity.lower()}'>")
                html.append(f"      <strong>[{e(finding.get('category'))}]</strong> {e(finding.get('finding'))}")
                html.append("    </div>")

    if results.get("ip_results"):
        html.append("    <h2>IP Details</h2>")
        for ip, ip_result in results["ip_results"].items():
            html.append(f"    <h3>IP: {e(ip)}</h3>")

            shodan = ip_result.get("shodan", {})
            if _has_data(shodan) and shodan.get("found", True):
                html.append("    <table>")
                html.append("      <tr><th colspan='2'>Shodan Information</th></tr>")
                html.append(_row("Organization", shodan.get("organization", "Unknown")))
                html.append(_row("Country", shodan.get("country", "Unknown")))
                html.append(_row("City", shodan.get("city", "Unknown")))
                html.append(_row("Open Ports", ", ".join(map(str, shodan.get("ports", []))) or "None"))
                if shodan.get("vulns"):
                    html.append(_row("Vulnerabilities", ", ".join(shodan["vulns"])))
                html.append("    </table>")

            abuse = ip_result.get("abuseipdb", {})
            if _has_data(abuse):
                html.append("    <table>")
                html.append("      <tr><th colspan='2'>AbuseIPDB Information</th></tr>")
                html.append(_row("Abuse Confidence Score", f"{abuse.get('abuseConfidenceScore', 'N/A')}%"))
                html.append(_row("Total Reports", abuse.get("totalReports", "N/A")))
                html.append("    </table>")

            extra = ip_extra_lines(ip_result)
            if extra:
                html.append("    <ul>")
                for line in extra:
                    html.append(f"      <li>{e(line)}</li>")
                html.append("    </ul>")

            nmap = ip_result.get("nmap", {})
            if nmap.get("error"):
                html.append(f"    <p>Port scan: {e(nmap['error'])}</p>")
            elif nmap.get("services"):
                html.append("    <table>")
                html.append("      <tr><th colspan='3'>Open Services (Nmap)</th></tr>")
                html.append("      <tr><th>Port</th><th>Protocol</th><th>Service</th></tr>")
                for service in nmap["services"]:
                    html.append(
                        f"      <tr><td>{e(service.get('port'))}</td><td>{e(service.get('protocol'))}</td>"
                        f"<td>{e(service.get('service'))}</td></tr>"
                    )
                html.append("    </table>")

    if results.get("target_type") == "domain":
        ssl_data = results.get("ssl_cert", {})
        if _has_data(ssl_data):
            html.append("    <h2>SSL Certificate</h2>")
            html.append("    <table>")
            html.append("      <tr><th colspan='2'>Certificate Details</th></tr>")
            expiry = ssl_data.get("expiry_date")
            if isinstance(expiry, datetime):
                html.append(_row("Expiry Date", expiry.strftime("%Y-%m-%d")))
                html.append(_row("Days to Expiry", days_until(expiry)))
            html.append(_row("Issuer", ssl_data.get("issuer", {}).get("organizationName", "Unknown")))
            html.append(_row("Subject", ssl_data.get("subject", {}).get("commonName", "Unknown")))
            if ssl_data.get("verified") is not None:
                html.append(_row("Trusted", "Yes" if ssl_data["verified"] else "No"))
            if ssl_data.get("cipher_suite"):
                html.append(_row("Cipher Suite", ssl_data["cipher_suite"]))
            if ssl_data.get("protocol"):
                html.append(_row("Protocol", protocol_label(ssl_data)))
            html.append("    </table>")
        elif ssl_data.get("error"):
            html.append("    <h2>SSL Certificate</h2>")
            html.append(f"    <p>Error: {e(ssl_data['error'])}</p>")

        dns_data = results.get("dns_security", {})
        if _has_data(dns_data):
            html.append("    <h2>DNS Security</h2>")
            html.append("    <table>")
            html.append("      <tr><th>Record Type</th><th>Status</th><th>Value</th></tr>")
            spf = dns_data.get("spf", {})
            dmarc = dns_data.get("dmarc", {})
            mx = dns_data.get("mx", {})
            ns = ", ".join(dns_data.get("ns", []))
            rows = (
                ("SPF", spf.get("exists"), spf.get("record") or "N/A"),
                ("DMARC", dmarc.get("exists"), dmarc.get("record") or "N/A"),
                ("MX", mx.get("exists"), ", ".join(mx.get("records", [])) or "N/A"),
                ("Nameservers", bool(ns), ns or "N/A"),
            )
            for label, present, value in rows:
                html.append(
                    f"      <tr><td>{label}</td><td>{'Present' if present else 'Missing'}</td><td>{e(value)}</td></tr>"
                )
            html.append("    </table>")

        cert_data = results.get("certificate_logs", {})
        if cert_data:
            html.append("    <h2>Certificate Transparency</h2>")
            if cert_data.get("error"):
                html.append(f"    <p>Error: {e(cert_data['error'])}</p>")
            elif cert_data.get("certificates"):
                certificates = cert_data["certificates"]
                html.append(f"    <p>Found {len(certificates)} certificates in transparency logs</p>")
                html.append("    <table>")
                html.append("      <tr><th>Issuer</th><th>Subject</th><th>Date</th></tr>")
                for cert in recent_certificates(certificates):
                    names = ", ".join(str(cert.get("name") or "Unknown").splitlines())
                    html.append(
                        f"      <tr><td>{e(cert.get('issuer') or 'Unknown')}</td><td>{e(names)}</td>"
                        f"<td>{e(cert.get('date') or 'Unknown')}</td></tr>"
                    )
                html.append("    </table>")
            else:
                html.append("    <p>No certificates found in transparency logs</p>")

        cloud_data = results.get("cloud_exposure", {})
        if _has_data(cloud_data):
            html.append("    <h2>Cloud Exposure</h2>")
            assets = cloud_data.get("cloud_assets", {})
            if assets.get("github"):
                html.append("    <h3>GitHub Assets</h3>")
                html.append("    <table>")
                html.append("      <tr><th>Organization</th><th>Public Repos</th></tr>")
                for asset in assets["github"]:
                    html.append(
                        f"      <tr><td>{e(asset.get('url', 'Unknown'))}</td><td>{e(asset.get('public_repos', 0))}</td></tr>"
                    )
                html.append("    </table>")
            for key, title in CLOUD_SECTIONS:
                if assets.get(key):
                    html.append(f"    <h3>{title}</h3>")
                    html.append("    <ul>")
                    for asset in assets[key]:
                        html.append(f"      <li>{e(describe_asset(asset))}</li>")
                    html.append("    </ul>")
            if not any(assets.values()):
                html.append("    <p>No cloud assets named after the domain were found</p>")

        typo = results.get("typosquatting", {})
        if typo:
            html.append("    <h2>Typosquatting Detection</h2>")
            if typo.get("error"):
                html.append(f"    <p>Error: {e(typo['error'])}</p>")
            elif typo.get("similar_domains"):
                domains = typo["similar_domains"]
                html.append(f"    <p>Found {len(domains)} recently registered similar domains:</p>")
                html.append("    <table>")
                html.append("      <tr><th>Domain</th><th>Registration Date</th><th>Registrar</th></tr>")
                for domain in domains:
                    created = domain.get("creation_date")
                    created_text = created.strftime("%Y-%m-%d") if isinstance(created, datetime) else created
                    html.append(
                        f"      <tr><td>{e(domain.get('domain'))}</td><td>{e(created_text)}</td>"
                        f"<td>{e(domain.get('registrar') or 'Unknown')}</td></tr>"
                    )
                html.append("    </table>")
            else:
                html.append("    <p>No suspicious similar domains found</p>")

    for section in generic_sections(results):
        html.append(f"    <h2>{e(section['title'].title())}</h2>")
        html.append("    <ul>")
        for line in section["lines"]:
            html.append(f"      <li>{e(line)}</li>")
        html.append("    </ul>")

    html.append("    <h2>Recommendations</h2>")
    html.append("    <ol>")
    for recommendation in build_recommendations(findings):
        html.append(f"      <li class='recommendation'>{e(recommendation)}</li>")
    html.append("    </ol>")

    html.append("    <hr>")
    html.append(f"    <p><em>Report generated on {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</em></p>")
    html.append("  </div>")
    html.append("</body>")
    html.append("</html>")
    return "\n".join(html)
