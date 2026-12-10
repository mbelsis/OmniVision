import csv
import json
from datetime import datetime, timedelta, timezone

import pytest

from omnivision.findings import make_finding
from omnivision.reports import (
    build_recommendations,
    export_csv,
    format_report_html,
    format_report_text,
    report_basename,
    save_report,
)

IP = "93.184.216.34"


def domain_results():
    findings = [
        make_finding("HIGH", "Email Security", "No DMARC record found", "dns_security.no_dmarc"),
        make_finding("MEDIUM", "Email Security", "SPF record exists but does not end with a strict or soft fail directive",
                     "dns_security.weak_spf"),
        make_finding("MEDIUM", "Exposed Services", f"Critical service SSH exposed on {IP} port 22 (seen by nmap)",
                     "exposed_services"),
        make_finding("HIGH", "Cloud Storage", "Amazon S3 bucket 'example' is publicly listable", "cloud_exposure.public_storage"),
        make_finding("LOW", "Typosquatting", "Found 1 recently registered similar domains", "typosquatting"),
        make_finding("INFO", "Certificate Monitoring", "Found 2 certificates issued in the last 30 days"),
    ]
    return {
        "target": "example.com",
        "target_type": "domain",
        "scan_time": "2026-06-15 10:00:00",
        "notes": ["Subnet note"],
        "risk_score": 95,
        "risk_level": "HIGH",
        "cdn_detected": "Cloudflare",
        "ips": [IP],
        "findings": findings,
        "ip_results": {
            IP: {
                "shodan": {"found": True, "organization": "Example Org", "country": "Greece", "city": "Athens",
                           "ports": [22, 443], "vulns": ["CVE-2024-1"]},
                "abuseipdb": {"abuseConfidenceScore": 3, "totalReports": 1},
                "censys": {"found": True, "services": [{"port": 8443}]},
                "nmap": {"services": [{"port": 22, "protocol": "tcp", "state": "open", "service": "ssh OpenSSH 8.2p1"}]},
            }
        },
        "ssl_cert": {"expiry_date": datetime.now(timezone.utc) + timedelta(days=45, hours=1),
                     "issuer": {"organizationName": "Let's Encrypt"}, "subject": {"commonName": "example.com"},
                     "verified": True, "cipher_suite": "TLS_AES_256_GCM_SHA384", "protocol": "TLSv1.3"},
        "dns_security": {"spf": {"exists": True, "record": "v=spf1 mx"}, "dmarc": {"exists": False, "record": None},
                         "mx": {"exists": True, "records": ["mail.example.com"]},
                         "ns": ["ns1.example.com", "ns2.example.com"], "errors": [], "findings": []},
        "http_headers": {"cdn": "Cloudflare", "findings": []},
        "certificate_logs": {"certificates": [{"issuer": "R3", "name": "a.example.com\nb.example.com",
                                               "date": "2026-06-10T00:00:00+00:00"}], "findings": []},
        "cloud_exposure": {"cloud_assets": {
            "github": [{"url": "https://github.com/example", "public_repos": 4}],
            "s3_buckets": [{"name": "example", "url": "https://s3.amazonaws.com/example", "access": "public"}],
            "azure_blobs": [], "gcp_storage": []}, "findings": []},
        "typosquatting": {"similar_domains": [{"domain": "examp1e.com",
                                               "creation_date": datetime(2026, 6, 1, tzinfo=timezone.utc),
                                               "registrar": None, "name_servers": []}]},
    }


def minimal_results(**extra):
    base = {"target": "8.8.8.8", "target_type": "ip", "scan_time": "t", "risk_score": 0, "risk_level": "INFO",
            "findings": [], "ip_results": {}}
    base.update(extra)
    return base


# --- recommendations --------------------------------------------------------

def test_general_recommendations_are_always_present():
    assert build_recommendations([]) == [
        "Implement a vulnerability management program",
        "Regularly monitor for new vulnerabilities and security issues",
    ]


def test_recommendations_follow_findings_without_duplicates():
    findings = domain_results()["findings"] * 2
    recommendations = build_recommendations(findings)
    assert recommendations == sorted(set(recommendations))
    joined = "\n".join(recommendations)
    for expected in ("DMARC record", "SPF record", "firewalls", "Remove public access", "defensive registrations"):
        assert expected in joined


@pytest.mark.parametrize(
    "category, text, expected",
    [
        ("SSL Certificate", "SSL certificate expired 3 days ago", "Renew SSL certificate"),
        ("SSL Certificate", "SSL certificate expires in 5 days", "Renew SSL certificate"),
        ("SSL Certificate", "SSL certificate is not trusted: self-signed", "trusted CA"),
        ("SSL Configuration", "Weak TLS cipher suites", "Disable outdated TLS"),
        ("HTTP Security Headers", "HSTS not enabled", "HTTP security headers"),
        ("Vulnerabilities", "Found 2 known vulnerabilities", "Patch systems"),
        ("DNS Configuration", "Only one nameserver found", "two nameservers"),
        ("Abuse Reports", "AbuseIPDB confidence score: 80%", "abuse reports"),
        ("Malware", "Domain associated with 2 malware samples", "threat intelligence feeds"),
    ],
)
def test_recommendation_per_category(category, text, expected):
    assert expected in "\n".join(build_recommendations([make_finding("MEDIUM", category, text, "ssl_expired")]))


def test_private_bucket_does_not_recommend_removing_public_access():
    recs = "\n".join(build_recommendations([make_finding("INFO", "Cloud Storage", "bucket exists")]))
    assert "Remove public access" not in recs and "Review access controls" in recs


# --- text report ------------------------------------------------------------

def test_text_report_full_domain():
    text = format_report_text(domain_results())
    for expected in (
        "EXTERNAL RECONNAISSANCE REPORT FOR example.com", "Risk Level: HIGH", "Risk Score: 95",
        "NOTE: Subnet note", "CDN Provider: Cloudflare",
        "HIGH Severity Findings:", "  1. [Email Security] No DMARC record found",
        "MEDIUM Severity Findings:", "LOW Severity Findings:", "INFO Severity Findings:",
        f"IP: {IP}", "Organization: Example Org", "Open Ports (Shodan): 22, 443", "Vulnerabilities: CVE-2024-1",
        "Abuse Confidence Score: 3%", "Open Ports (Censys): 8443", "22/tcp - ssh OpenSSH 8.2p1",
        "SSL CERTIFICATE", "Days to Expiry: 45", "Issuer: Let's Encrypt", "Trusted: Yes",
        "DNS SECURITY", "SPF Record: Present", "DMARC Record: Missing", "mail.example.com",
        "Found 1 certificates in transparency logs", "Subject: a.example.com, b.example.com",
        "GitHub Assets:", "https://s3.amazonaws.com/example (public)",
        "examp1e.com", "Registered: 2026-06-01", "Registrar: Unknown",
        "RECOMMENDATIONS",
    ):
        assert expected in text, expected
    assert text.index("HIGH Severity") < text.index("MEDIUM Severity") < text.index("LOW Severity")


def test_text_report_minimal_ip():
    text = format_report_text(minimal_results())
    assert "No significant findings detected." in text
    assert "DNS SECURITY" not in text and "SSL CERTIFICATE" not in text
    assert "1. Implement a vulnerability management program" in text


def test_text_report_survives_errors_and_missing_sections():
    results = domain_results()
    results["ssl_cert"] = {"error": "SSL connection timed out"}
    results["dns_security"] = {"error": "boom"}
    results["certificate_logs"] = {"certificates": [], "findings": [], "error": "crt.sh returned HTTP 503"}
    results["typosquatting"] = {"error": "Typosquatting check timed out", "similar_domains": []}
    results["ip_results"][IP] = {"shodan": {"error": "no key", "skipped": True},
                                 "abuseipdb": {"error": "no key", "skipped": True},
                                 "nmap": {"error": "Nmap not installed", "services": []}}
    del results["cloud_exposure"], results["http_headers"]
    text = format_report_text(results)
    for expected in ("Error: SSL connection timed out", "Error: crt.sh returned HTTP 503",
                     "Error: Typosquatting check timed out", "Port Scan: Nmap not installed"):
        assert expected in text
    assert "DNS SECURITY" not in text and "Organization:" not in text


def test_text_report_with_unknown_and_critical_severities():
    # Unknown severities used to raise KeyError.
    results = minimal_results(findings=[{"severity": "CRITICAL", "category": "X", "finding": "bad"},
                                        {"severity": "odd", "category": "Y", "finding": "strange"}])
    text = format_report_text(results)
    assert "CRITICAL Severity Findings:" in text and "[Y] strange" in text


def test_text_report_shodan_host_not_indexed():
    results = minimal_results(ip_results={IP: {"shodan": {"ip": IP, "found": False, "ports": [], "vulns": []},
                                               "nmap": {"services": []}}})
    text = format_report_text(results)
    assert "Shodan: no data for this address" in text and "Services: no open ports found" in text


# --- HTML report ------------------------------------------------------------

def test_html_report_full_domain():
    html = format_report_html(domain_results())
    assert html.startswith("<!DOCTYPE html>") and html.rstrip().endswith("</html>")
    for expected in ("External Reconnaissance Report for example.com", "class='finding high'",
                     "class='finding medium'", "Shodan Information", "Open Services (Nmap)",
                     "Let&#x27;s Encrypt", "Certificate Transparency", "Typosquatting Detection",
                     "class='recommendation'"):
        assert expected in html, expected


def test_html_report_escapes_scan_data():
    payload = "<script>alert(1)</script>"
    results = domain_results()
    results["target"] = payload
    results["cdn_detected"] = payload
    results["notes"] = [payload]
    results["findings"].append({"severity": "HIGH", "category": payload, "finding": payload})
    results["ip_results"][IP]["shodan"]["organization"] = payload
    results["ip_results"][IP]["shodan"]["vulns"] = [payload]
    results["ip_results"][IP]["nmap"]["services"][0]["service"] = payload
    results["ssl_cert"]["issuer"]["organizationName"] = payload
    results["dns_security"]["spf"]["record"] = payload
    results["dns_security"]["ns"] = [payload]
    results["certificate_logs"]["certificates"][0].update(issuer=payload, name=payload, date=payload)
    results["cloud_exposure"]["cloud_assets"]["github"][0]["url"] = payload
    results["cloud_exposure"]["cloud_assets"]["s3_buckets"][0]["url"] = payload
    results["typosquatting"]["similar_domains"][0].update(domain=payload, registrar=payload)

    html = format_report_html(results)
    assert "<script>" not in html
    assert html.count("&lt;script&gt;alert(1)&lt;/script&gt;") >= 14


def test_html_report_minimal_and_error_sections():
    assert "No significant findings detected." in format_report_html(minimal_results())
    results = domain_results()
    results["ssl_cert"] = {"error": "<b>timeout</b>"}
    results["certificate_logs"] = {"error": "crt.sh returned HTTP 503"}
    results["typosquatting"] = {"error": "timed out"}
    html = format_report_html(results)
    assert "&lt;b&gt;timeout&lt;/b&gt;" in html and "crt.sh returned HTTP 503" in html


# --- CSV and saving ---------------------------------------------------------

def test_export_csv(tmp_path):
    path = tmp_path / "f.csv"
    results = minimal_results(findings=[
        make_finding("HIGH", "Email Security", 'Has "quotes", commas\nand a newline', "dns_security.no_spf"),
        {},
    ])
    export_csv(results, path)
    rows = list(csv.DictReader(path.open(newline="", encoding="utf-8")))
    assert rows == [
        {"Severity": "HIGH", "Category": "Email Security", "Finding": 'Has "quotes", commas\nand a newline'},
        {"Severity": "INFO", "Category": "Unknown", "Finding": "No details"},
    ]


@pytest.mark.parametrize(
    "target, expected",
    [("example.com", "recon_example_com_20260615_101112"),
     ("192.168.1.0/24", "recon_192_168_1_0_24_20260615_101112"),
     ("2001:db8::1", "recon_2001_db8_1_20260615_101112"),
     ("../../etc/passwd", "recon_etc_passwd_20260615_101112"),
     ("///", "recon_target_20260615_101112")],
)
def test_report_basename_is_filesystem_safe(target, expected):
    assert report_basename(target, datetime(2026, 6, 15, 10, 11, 12)) == expected


@pytest.mark.parametrize(
    "output_format, suffixes",
    [("text", [".json", ".txt"]), ("html", [".json", ".html"]),
     ("csv", [".json", "_findings.csv"]), ("all", [".json", ".txt", ".html", "_findings.csv"])],
)
def test_save_report_formats(tmp_path, output_format, suffixes):
    written = save_report(domain_results(), output_format, tmp_path / "new" / "dir", base_filename="r")
    assert [p.name for p in written] == ["r" + s for s in suffixes]
    assert all(p.exists() and p.stat().st_size > 0 for p in written)


def test_saved_json_round_trips_and_serializes_datetimes(tmp_path):
    written = save_report(domain_results(), "text", tmp_path, base_filename="r")
    data = json.loads(written[0].read_text(encoding="utf-8"))
    assert data["target"] == "example.com" and data["risk_score"] == 95
    assert isinstance(data["ssl_cert"]["expiry_date"], str)


def test_save_report_default_name_and_bad_format(tmp_path):
    written = save_report(minimal_results(target="10.0.0.0/30"), "text", tmp_path)
    assert written[0].parent == tmp_path and written[0].name.startswith("recon_10_0_0_0_30_")
    with pytest.raises(ValueError):
        save_report(minimal_results(), "pdf", tmp_path)
