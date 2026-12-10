"""Scanner, report and CLI behaviour for the perimeter checks added on top of the core scan."""
from datetime import datetime, timedelta, timezone

import pytest

from conftest import FakeSession, run
from omnivision import cli, scanner
from omnivision.config import Settings
from omnivision.findings import make_finding, summarize_categories
from omnivision.reports import build_recommendations, format_report_html, format_report_text
from omnivision.reports.text import generic_sections, ip_extra_lines
from omnivision.scanner import analyze_target, collect_open_ports, collect_vulns, ip_findings

IP = "93.184.216.34"


def keys(findings):
    return [f.get("risk_key") for f in findings]


class Calls(list):
    def names(self):
        return [name for name, _, _ in self]


@pytest.fixture
def stub(monkeypatch):
    calls = Calls()
    quiet = {"findings": []}
    defaults = {
        "resolve_domain": [IP],
        "shodan_lookup": {"error": "no key", "skipped": True},
        "abuseipdb_lookup": {"error": "no key", "skipped": True},
        "run_nmap": {"services": []},
        "internetdb_lookup": {"ip": IP, "found": True, "ports": [3389], "tags": [],
                              "vulns": ["CVE-2021-44228", "CVE-2022-1"]},
        "check_ip_blacklists": {"dnsbl": {"listed_on": ["SpamCop"], "checked": 8}, "feeds": {},
                                "findings": [make_finding("MEDIUM", "Blacklists", "listed", "blacklists.ip_dnsbl")]},
        "enrich_cves": {"CVE-2021-44228": {"kev": True, "ransomware": True, "epss": 0.97},
                        "CVE-2022-1": {"kev": False, "epss": 0.01}},
        "check_dns_security": quiet, "check_email_security": quiet, "check_dns_hardening": quiet,
        "check_http_headers": {"cdn": None, "findings": []}, "check_web_security": quiet,
        "check_certificate_logs": {"certificates": [{"name": "vpn.example.com"}], "findings": []},
        "check_cloud_exposure": quiet, "check_domain_reputation": quiet, "check_domain_dnsbl": quiet,
        "check_domain_registration": quiet, "check_breaches": quiet, "check_leak_sites": quiet, "leakcheck_lookup": {"skipped": True, "error": "no key"},
            "xposedornot_domain": {"skipped": True, "error": "no key"}, "otx_lookup": {"skipped": True},
        "check_ssl_cert": {"error": "skipped"},
        "check_subdomains": {"subdomains": [], "findings": [
            make_finding("HIGH", "Subdomain Takeover", "old.example.com", "subdomains.takeover")]},
        "run_tool": lambda tool, url, timeout: {"tool": tool, "issues": [], "findings": [
            make_finding("HIGH", "Web Vulnerability (Nuclei)", f"{tool} issue at {url}", "external_tools.high")]},
    }

    def install(**overrides):
        for name, result in {**defaults, **overrides}.items():
            def make(name=name, result=result):
                async def fake(*args, **kwargs):
                    calls.append((name, args, kwargs))
                    return result(*args, **kwargs) if callable(result) else result
                return fake
            monkeypatch.setattr(scanner, name, make())

        async def similar(*args, **kwargs):
            return []

        async def network(self, ip):
            self.networks["93.184.216.0/24"] = {"asn": "15133", "name": "EDGECAST", "rpki": "unknown"}
            return {"asn": "15133", "prefix": "93.184.216.0/24", "name": "EDGECAST", "rpki": "unknown",
                    "reverse_dns": None}

        monkeypatch.setattr(scanner.typosquatting, "find_similar_domains", similar)
        monkeypatch.setattr(scanner.NetworkInfo, "for_ip", network)
        return calls

    return install


def scan(target="example.com", **overrides):
    values = dict(show_progress=False, cache_dir=None)
    values.update(overrides)
    return run(analyze_target(target, Settings(**values), session=FakeSession()))


def test_keyless_sources_feed_ports_vulnerabilities_and_blacklists(stub):
    stub()
    results = scan()
    found = keys(results["findings"])
    # InternetDB alone (no Shodan key) surfaces the exposed RDP port and the exploited CVE.
    for expected in ("exposed_services", "vulnerabilities.known_exploited", "known_vulnerabilities",
                     "blacklists.ip_dnsbl", "routing.no_rpki", "subdomains.takeover"):
        assert expected in found, expected
    assert "vulnerabilities.high_epss" not in found
    assert results["vulnerability_intel"]["CVE-2021-44228"]["kev"] is True
    assert results["routing"]["networks"]["93.184.216.0/24"]["rpki"] == "unknown"
    assert results["mode"] == "active"
    assert results["category_summary"][0]["category"] == "Vulnerabilities"


def test_subdomain_check_receives_certificate_names(stub):
    calls = stub()
    scan()
    args = next(a for name, a, _ in calls if name == "check_subdomains")
    assert args[0] == "example.com" and args[1] == [{"name": "vpn.example.com"}]


def test_passive_mode_disables_every_intrusive_step(stub):
    calls = stub()
    results = scan(passive=True, tools=["nuclei"])
    assert "run_nmap" not in calls.names() and "run_tool" not in calls.names()
    assert results["ip_results"][IP]["nmap"]["skipped"] is True
    assert results["mode"] == "passive" and "external_tools" not in results
    by_name = {name: kwargs for name, _, kwargs in calls}
    assert by_name["check_email_security"]["smtp_probe"] is None
    assert by_name["check_dns_hardening"] == {"axfr_probe": None, "recursion_probe": None}
    assert by_name["check_web_security"]["probe_paths"] is False
    assert by_name["check_ssl_cert"]["probe_protocols"] is False


def test_active_mode_enables_probes(stub):
    calls = stub()
    scan()
    by_name = {name: kwargs for name, _, kwargs in calls}
    assert "smtp_probe" not in by_name["check_email_security"]
    assert by_name["check_dns_hardening"] == {}
    assert by_name["check_web_security"]["probe_paths"] is True
    assert by_name["check_ssl_cert"]["probe_protocols"] is True
    assert "run_nmap" in calls.names() and "run_tool" not in calls.names()


def test_external_tools_run_only_when_requested(stub):
    calls = stub()
    results = scan(tools=["nuclei", "zap"], tool_timeout=77)
    tool_calls = [(a, k) for name, a, k in calls if name == "run_tool"]
    assert [a for a, _ in tool_calls] == [("nuclei", "https://example.com", 77), ("zap", "https://example.com", 77)]
    assert set(results["external_tools"]) == {"nuclei", "zap"}
    assert keys(results["findings"]).count("external_tools.high") == 2


def test_external_tools_never_run_against_ip_targets(stub):
    calls = stub()
    scan("8.8.8.8", tools=["nuclei"])
    assert "run_tool" not in calls.names() and "check_subdomains" not in calls.names()


def test_skip_list(stub):
    calls = stub()
    results = scan(skip=["typosquatting", "subdomains", "blacklists", "internetdb", "routing", "nmap", "breaches"])
    names = calls.names()
    for skipped in ("check_subdomains", "check_ip_blacklists", "internetdb_lookup", "run_nmap", "check_breaches"):
        assert skipped not in names
    for section in ("typosquatting", "subdomains", "breaches", "routing"):
        assert section not in results
    assert "check_dns_security" in names


def test_cve_enrichment_failure_does_not_abort_the_scan(stub):
    async def boom(*args, **kwargs):
        raise RuntimeError("EPSS down")

    stub(enrich_cves=lambda *a, **k: (_ for _ in ()).throw(RuntimeError("EPSS down")))
    results = scan()
    assert "vulnerability_intel" not in results
    assert "known_vulnerabilities" in keys(results["findings"])


def test_no_enrichment_request_when_no_cves(stub):
    calls = stub(internetdb_lookup={"ip": IP, "found": True, "ports": [], "vulns": [], "tags": []})
    scan()
    assert "enrich_cves" not in calls.names()


def test_private_ip_gets_no_third_party_lookups(stub):
    calls = stub()
    scan("10.0.0.5")
    assert calls.names() == ["run_nmap"]


def test_collect_helpers_merge_internetdb():
    ip_result = {"shodan": {"ports": [22], "vulns": ["CVE-1"]}, "internetdb": {"ports": [22, 6379], "vulns": ["CVE-2", "CVE-1"]}}
    assert collect_open_ports(ip_result) == {22: ["Shodan", "InternetDB"], 6379: ["InternetDB"]}
    assert collect_vulns(ip_result) == ["CVE-1", "CVE-2"]
    findings = ip_findings(IP, ip_result, {})
    assert keys(findings).count("exposed_services") == 2 and "known_vulnerabilities" in keys(findings)


# --- category summary -------------------------------------------------------

def test_summarize_categories_orders_by_score():
    findings = [
        make_finding("LOW", "Web Security", "a", "web_security.no_csp"),
        make_finding("CRITICAL", "Web Security", "b", "web_security.exposed_sensitive_file"),
        make_finding("HIGH", "Email Security", "c", "dns_security.no_spf"),
        make_finding("INFO", "Notes", "d"),
        {"severity": "weird", "finding": "e"},
    ]
    summary = summarize_categories(findings)
    assert [(s["category"], s["count"], s["score"], s["worst"]) for s in summary] == [
        ("Web Security", 2, 35, "CRITICAL"), ("Email Security", 1, 20, "HIGH"),
        ("Notes", 1, 0, "INFO"), ("Unknown", 1, 0, "INFO")]
    assert summarize_categories([]) == []


# --- reports ----------------------------------------------------------------

def report_results():
    findings = [
        make_finding("CRITICAL", "Vulnerabilities", f"{IP} has 1 vulnerabilities that are being actively exploited", "vulnerabilities.known_exploited"),
        make_finding("HIGH", "DNS Hardening", "Zone transfer (AXFR) is allowed to anyone by ns1", "dns_hardening.zone_transfer"),
        make_finding("CRITICAL", "Web Security", "Exposed environment file with secrets: https://example.com/.env", "web_security.exposed_sensitive_file"),
        make_finding("HIGH", "Subdomain Takeover", "old.example.com points to an unclaimed Heroku resource", "subdomains.takeover"),
        make_finding("CRITICAL", "Phishing", "3 URLs on example.com are in the OpenPhish phishing feed", "threat_intel.phishing_listed"),
        make_finding("MEDIUM", "Blacklists", f"{IP} is listed on 1 DNS blocklists: SpamCop", "blacklists.ip_dnsbl"),
        make_finding("LOW", "Routing Security", "Prefix has no RPKI ROA", "routing.no_rpki"),
        make_finding("HIGH", "Domain Registration", "Registration of example.com expires in 10 days", "domain_registration.expiring_soon"),
        make_finding("MEDIUM", "Data Breaches", "example.com appears in 1 public breaches", "breaches.past_breach"),
        make_finding("LOW", "Email Security", "MTA-STS is not configured", "email_security.no_mta_sts"),
        make_finding("HIGH", "Web Vulnerability (OWASP ZAP)", "Cross Site Scripting", "external_tools.high"),
    ]
    return {
        "target": "example.com", "target_type": "domain", "scan_time": "t", "notes": [], "risk_score": 300,
        "risk_level": "CRITICAL", "findings": findings, "category_summary": summarize_categories(findings),
        "ip_results": {IP: {
            "shodan": {"error": "no key", "skipped": True}, "abuseipdb": {"error": "no key", "skipped": True},
            "internetdb": {"found": True, "ports": [443, 3389], "vulns": [f"CVE-2020-{i}" for i in range(12)], "tags": ["eol-os"]},
            "network": {"asn": "15133", "name": "EDGECAST", "prefix": "93.184.216.0/24", "rpki": "unknown", "reverse_dns": "host.example.com"},
            "blacklists": {"dnsbl": {"listed_on": ["SpamCop"], "checked": 8}, "feeds": {"spamhaus_drop": True, "feodo_c2": False}},
            "nmap": {"services": []}}},
        "email_security": {"findings": [], "report": {"title": "EMAIL HARDENING", "lines": ["MTA-STS: not configured"]}},
        "dns_hardening": {"findings": [], "report": {"title": "DNS HARDENING", "lines": ["Zone transfer: ALLOWED by ns1"]}},
        "web_security": {"error": "Could not fetch <b>x</b>", "findings": []},
        "subdomains": {"findings": [], "report": {"title": "SUBDOMAINS", "lines": ["Discovered 2 subdomains"]}},
        "reputation": {"findings": []},
        "external_tools": {"zap": {"tool": "zap", "findings": [], "report": {"title": "EXTERNAL SCANNER: ZAP", "lines": ["Result: 1 high"]}},
                           "nikto": {"tool": "nikto", "error": "nikto: Docker is not installed", "findings": []}},
    }


def test_generic_sections_order_errors_and_empty_sections():
    sections = generic_sections(report_results())
    assert [s["title"] for s in sections] == ["EMAIL HARDENING", "DNS HARDENING", "WEB SECURITY", "SUBDOMAINS",
                                              "NIKTO", "EXTERNAL SCANNER: ZAP"]
    assert sections[2]["lines"] == ["Error: Could not fetch <b>x</b>"]
    assert generic_sections({}) == []


def test_ip_extra_lines():
    lines = ip_extra_lines(report_results()["ip_results"][IP])
    assert lines[0] == "Open Ports (InternetDB): 443, 3389"
    assert "and 2 more" in lines[1] and lines[2] == "Tags: eol-os"
    assert lines[3] == "Network: 93.184.216.0/24 - AS15133 (EDGECAST) - RPKI: unknown"
    assert lines[4] == "Reverse DNS: host.example.com"
    assert lines[5] == "DNS Blocklists: listed on SpamCop (8 checked)"
    assert lines[6] == "Threat Feeds: listed in spamhaus_drop"
    assert ip_extra_lines({}) == []


def test_text_report_contains_new_sections():
    text = format_report_text(report_results())
    for expected in ("RISK BY CATEGORY", "CRITICAL Severity Findings:", "EMAIL HARDENING", "MTA-STS: not configured",
                     "DNS HARDENING", "Zone transfer: ALLOWED by ns1", "EXTERNAL SCANNER: ZAP",
                     "Error: nikto: Docker is not installed", "Network: 93.184.216.0/24",
                     "DNS Blocklists: listed on SpamCop"):
        assert expected in text, expected
    assert text.index("RISK BY CATEGORY") < text.index("FINDINGS SUMMARY") < text.index("RECOMMENDATIONS")


def test_html_report_contains_new_sections_and_escapes_them():
    html = format_report_html(report_results())
    for expected in ("Risk by Category", "Email Hardening", "Dns Hardening", "class='finding critical'",
                     "Could not fetch &lt;b&gt;x&lt;/b&gt;", "DNS Blocklists: listed on SpamCop"):
        assert expected in html, expected
    assert "<b>x</b>" not in html


def test_recommendations_for_new_categories():
    text = "\n".join(build_recommendations(report_results()["findings"]))
    for expected in ("CISA KEV", "Restrict zone transfers", "rotate any secrets", "no longer control",
                     "phishing listing as an incident", "request delisting", "RPKI ROAs", "auto-renewal",
                     "multi-factor authentication", "MTA-STS policy", "web vulnerability scanners"):
        assert expected in text, expected


# --- CLI --------------------------------------------------------------------

def parse(*argv):
    return cli.build_settings(cli.build_parser().parse_args(["example.com", *argv]), {})


def test_cli_new_flags():
    settings = parse("--passive", "--skip", "typosquatting, subdomains", "--no-cache", "--virustotal-key", "V",
                     "--abusech-key", "A", "--safebrowsing-key", "G", "--tool-timeout", "60")
    assert settings.passive and settings.skip == ["typosquatting", "subdomains"] and settings.cache_dir is None
    assert (settings.virustotal_api_key, settings.abusech_auth_key, settings.safebrowsing_api_key) == ("V", "A", "G")
    assert settings.tool_timeout == 60 and settings.tools == []
    assert parse().cache_dir and parse().passive is False


def test_cli_new_keys_from_environment():
    args = cli.build_parser().parse_args(["example.com"])
    settings = cli.build_settings(args, {"VIRUSTOTAL_API_KEY": "v", "ABUSECH_AUTH_KEY": "a", "GOOGLE_SAFE_BROWSING_KEY": "g"})
    assert (settings.virustotal_api_key, settings.abusech_auth_key, settings.safebrowsing_api_key) == ("v", "a", "g")


def test_parse_tools():
    assert cli.parse_tools("") == []
    assert cli.parse_tools("Nuclei, zap,nuclei") == ["nuclei", "zap"]
    assert cli.parse_tools("all") == ["nuclei", "nikto", "zap", "testssl"]
    with pytest.raises(ValueError):
        cli.parse_tools("nuclei,nessus")


@pytest.mark.parametrize("argv", [["--tools", "nessus"], ["--tools", "nuclei", "--passive"], ["--tool-timeout", "0"]])
def test_cli_rejects_bad_tool_options(argv, capsys):
    with pytest.raises(SystemExit) as error:
        cli.main(["example.com", *argv])
    assert error.value.code == 2


def test_recommendations_match_what_the_email_finding_is_about():
    lookups = build_recommendations([make_finding("MEDIUM", "Email Security", "SPF record needs 12 DNS lookups; receivers stop at 10", "email_security.spf_too_many_lookups")])
    assert any("Flatten the SPF record" in r for r in lookups) and not any("strict policy" in r for r in lookups)
    partial = build_recommendations([make_finding("LOW", "Email Security", "DMARC record is incomplete: subdomains are exempt (sp=none)", "email_security.dmarc_partial")])
    assert any("Complete the DMARC record" in r for r in partial) and not any("at least a quarantine" in r for r in partial)
