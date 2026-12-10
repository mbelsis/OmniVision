"""Hosts found through subdomains, CDN-aware port scanning and the related report changes."""
import pytest

from conftest import FakeResponse, FakeSession, make_lookup, run
from omnivision import scanner
from omnivision.checks import subdomains
from omnivision.checks.http_headers import check_http_headers
from omnivision.config import Settings
from omnivision.findings import make_finding
from omnivision.intel import asn
from omnivision.reports import build_recommendations, format_report_html, format_report_text
from omnivision.reports.text import ip_extra_lines, protocol_label, recent_certificates
from omnivision.scanner import analyze_target, outside_cdn_finding, subdomain_hosts

APEX = "104.26.0.173"
ORIGIN = "93.184.216.34"
VPN = "93.184.216.99"

SUBDOMAINS = {"subdomains": [
    {"name": "www.example.com", "cname": None, "addresses": [APEX], "status": "ok"},
    {"name": "old.example.com", "cname": None, "addresses": [ORIGIN], "status": "ok"},
    {"name": "staging.example.com", "cname": None, "addresses": [ORIGIN], "status": "ok"},
    {"name": "vpn.example.com", "cname": None, "addresses": [VPN], "status": "ok"},
    {"name": "mail.example.com", "cname": "outlook.office365.com", "addresses": ["52.96.0.1"], "status": "ok"},
    {"name": "intranet.example.com", "cname": None, "addresses": ["10.0.0.5"], "status": "ok"},
], "findings": []}


def test_subdomain_hosts_selects_only_new_public_directly_addressed_hosts():
    hosts = subdomain_hosts(SUBDOMAINS, [APEX], 10)
    assert hosts == {ORIGIN: ["old.example.com", "staging.example.com"], VPN: ["vpn.example.com"]}
    assert subdomain_hosts(SUBDOMAINS, [APEX], 1) == {ORIGIN: ["old.example.com", "staging.example.com"]}
    assert subdomain_hosts({"error": "failed"}, [], 10) == {}


def test_outside_cdn_finding():
    ip_results = {
        APEX: {"internetdb": {"tags": ["cdn"]}},
        ORIGIN: {"hostnames": ["old.example.com", "staging.example.com"], "internetdb": {"tags": []}},
        VPN: {"hostnames": ["vpn.example.com"]},
        "1.1.1.1": {"hostnames": ["shop.example.com"], "internetdb": {"tags": ["cdn"]}},
    }
    finding = outside_cdn_finding(ip_results)
    assert finding["severity"] == "INFO" and finding.get("risk_key") is None
    assert f"old.example.com, staging.example.com ({ORIGIN})" in finding["finding"]
    assert "vpn.example.com" in finding["finding"] and "shop.example.com" not in finding["finding"]
    assert outside_cdn_finding({APEX: {"internetdb": {"tags": ["cdn"]}}}) is None


@pytest.fixture
def stub(monkeypatch):
    calls = []
    quiet = {"findings": []}

    def install(tags_by_ip=None, **overrides):
        tags_by_ip = tags_by_ip or {}
        defaults = {
            "resolve_domain": [APEX],
            "shodan_lookup": {"error": "no key", "skipped": True},
            "abuseipdb_lookup": {"error": "no key", "skipped": True},
            "run_nmap": {"services": [{"port": 443, "protocol": "tcp", "service": "https"}]},
            "internetdb_lookup": lambda session, ip, **kw: {
                "ip": ip, "found": True, "tags": tags_by_ip.get(ip, []),
                "ports": [22] if ip == ORIGIN else [443], "vulns": ["CVE-2021-44228"] if ip == ORIGIN else []},
            "check_ip_blacklists": {"dnsbl": {"listed_on": [], "checked": 8}, "feeds": {}, "findings": []},
            "enrich_cves": {"CVE-2021-44228": {"kev": True, "ransomware": True, "epss": 0.97}},
            "check_dns_security": quiet, "check_email_security": quiet, "check_dns_hardening": quiet,
            "check_http_headers": {"cdn": "Cloudflare", "findings": []}, "check_web_security": quiet,
            "check_certificate_logs": {"certificates": [], "findings": []},
            "check_cloud_exposure": quiet, "check_domain_reputation": quiet, "check_domain_dnsbl": quiet,
            "check_domain_registration": quiet, "check_breaches": quiet, "check_leak_sites": quiet, "leakcheck_lookup": {"skipped": True, "error": "no key"},
            "xposedornot_domain": {"skipped": True, "error": "no key"}, "otx_lookup": {"skipped": True},
            "check_ssl_cert": {"error": "skipped"},
            "check_subdomains": {"subdomains": list(SUBDOMAINS["subdomains"]), "findings": []},
        }
        for name, result in {**defaults, **overrides}.items():
            def make(name=name, result=result):
                async def fake(*args, **kwargs):
                    calls.append((name, args))
                    return result(*args, **kwargs) if callable(result) else result
                return fake
            monkeypatch.setattr(scanner, name, make())

        async def similar(*args, **kwargs):
            return []

        async def network(self, ip):
            return {"error": "No routing information found"}

        monkeypatch.setattr(scanner.typosquatting, "find_similar_domains", similar)
        monkeypatch.setattr(scanner.NetworkInfo, "for_ip", network)
        return calls

    return install


def scan(**overrides):
    values = dict(show_progress=False, cache_dir=None)
    values.update(overrides)
    return run(analyze_target("example.com", Settings(**values), session=FakeSession()))


def test_hosts_behind_subdomains_are_assessed_passively_and_never_port_scanned(stub):
    calls = stub(tags_by_ip={APEX: ["cdn"]})
    results = scan()
    assert set(results["ip_results"]) == {APEX, ORIGIN, VPN}
    origin = results["ip_results"][ORIGIN]
    assert origin["hostnames"] == ["old.example.com", "staging.example.com"]
    assert origin["nmap"]["skipped"] and "Not port-scanned" in origin["nmap"]["error"]
    assert [args[0] for name, args in calls if name == "run_nmap"] == []      # apex is a CDN edge
    keys = [f.get("risk_key") for f in results["findings"]]
    assert "vulnerabilities.known_exploited" in keys                         # found on the origin host
    assert any("reachable directly" in f["finding"] for f in results["findings"])
    assert results["ips"] == [APEX]


def test_cdn_edges_are_not_port_scanned_but_ordinary_hosts_are(stub):
    calls = stub(tags_by_ip={APEX: ["cdn"]})
    results = scan()
    assert "CDN edge" in results["ip_results"][APEX]["nmap"]["error"]

    calls.clear()
    stub(tags_by_ip={})
    results = scan()
    assert [args[0] for name, args in calls if name == "run_nmap"] == [APEX]
    assert results["ip_results"][APEX]["nmap"]["services"]


def test_skipping_subdomains_adds_no_extra_hosts(stub):
    stub()
    assert set(scan(skip=["subdomains"])["ip_results"]) == {APEX}


def test_no_outside_cdn_note_without_a_cdn(stub):
    stub(check_http_headers={"cdn": None, "findings": []})
    assert not any("reachable directly" in f["finding"] for f in scan()["findings"])


# --- subdomain check --------------------------------------------------------

def test_non_production_hosts_are_flagged():
    records = {("old.example.com", "A"): ["93.184.216.34"], ("staging.example.com", "A"): ["93.184.216.34"],
               ("www.example.com", "A"): ["93.184.216.35"], ("dev-api.example.com", "A"): ["93.184.216.36"]}
    result = run(subdomains.check_subdomains("example.com", [], None, make_lookup(records),
                                             wordlist=["old", "staging", "www", "dev-api", "gone"]))
    finding = next(f for f in result["findings"] if f.get("risk_key") == "subdomains.non_production")
    assert finding["severity"] == "LOW"
    for name in ("dev-api.example.com", "old.example.com", "staging.example.com"):
        assert name in finding["finding"]
    assert "www.example.com" not in finding["finding"]


def test_zone_name_itself_does_not_trigger_the_non_production_rule():
    records = {("www.test.com", "A"): ["93.184.216.35"]}
    result = run(subdomains.check_subdomains("test.com", [], None, make_lookup(records), wordlist=["www"]))
    assert result["findings"] == []


# --- routing fallback -------------------------------------------------------

def test_network_info_falls_back_to_ripestat_when_dns_lookup_is_blocked():
    session = FakeSession({
        asn.NETWORK_INFO_URL: FakeResponse(200, {"data": {"asns": ["13335"], "prefix": "104.26.0.0/20"}}),
        asn.AS_OVERVIEW_URL: FakeResponse(200, {"data": {"holder": "CLOUDFLARENET"}}),
        asn.RPKI_URL: FakeResponse(200, {"data": {"status": "valid"}}),
    })
    network = asn.NetworkInfo(session, make_lookup({}))
    info = run(network.for_ip(APEX))
    assert info == {"asn": "13335", "prefix": "104.26.0.0/20", "name": "CLOUDFLARENET",
                    "reverse_dns": None, "rpki": "valid"}
    assert network.networks["104.26.0.0/20"]["rpki"] == "valid"


def test_network_info_reports_an_error_when_both_sources_fail():
    session = FakeSession({asn.NETWORK_INFO_URL: FakeResponse(500)})
    assert run(asn.NetworkInfo(session, make_lookup({})).for_ip(APEX)) == {"error": "No routing information found"}
    session = FakeSession({asn.NETWORK_INFO_URL: FakeResponse(200, {"data": {"asns": [], "prefix": None}})})
    assert "error" in run(asn.NetworkInfo(session, make_lookup({})).for_ip(APEX))


# --- reports ----------------------------------------------------------------

def test_http_headers_check_describes_itself():
    session = FakeSession({"https://example.com/": FakeResponse(
        200, headers={"Strict-Transport-Security": "max-age=1", "X-Frame-Options": "DENY"},
        url="https://example.com/")})
    result = run(check_http_headers("example.com", session))
    assert result["present"] == ["strict-transport-security", "x-frame-options"]
    assert "content-security-policy" in result["missing"]
    assert result["report"]["title"] == "HTTP SECURITY HEADERS"
    assert result["report"]["lines"][1] == "Present: strict-transport-security, x-frame-options"


def test_reports_show_header_section_hostnames_and_unavailable_network():
    results = {
        "target": "example.com", "target_type": "domain", "scan_time": "t", "notes": [], "risk_score": 0,
        "risk_level": "INFO", "findings": [],
        "http_headers": {"findings": [], "report": {"title": "HTTP SECURITY HEADERS", "lines": ["Missing: none"]}},
        "ip_results": {ORIGIN: {"hostnames": ["old.example.com"], "network": {"error": "x"},
                                "nmap": {"error": scanner.SUBDOMAIN_HOST_NOTE, "skipped": True, "services": []}}},
        "ssl_cert": {"protocol": "TLSv1.2", "client_limited": True},
    }
    text = format_report_text(results)
    for expected in ("HTTP SECURITY HEADERS", "Missing: none", "Hosts: old.example.com",
                     "Network: owner and routing data not available", "Not port-scanned",
                     "Protocol: TLSv1.2 (the newest this Python installation supports"):
        assert expected in text, expected
    html = format_report_html(results)
    assert "Hosts: old.example.com" in html and "Http Security Headers" in html

    failed = dict(results, http_headers={"error": "Could not fetch", "findings": [],
                                         "report": {"title": "HTTP SECURITY HEADERS", "lines": []}})
    assert "HTTP SECURITY HEADERS" in format_report_text(failed)
    assert ip_extra_lines({"hostnames": ["a", "b"]}) == ["Hosts: a, b"]


def test_protocol_label_only_qualifies_a_limited_client():
    assert protocol_label({"protocol": "TLSv1.2"}) == "TLSv1.2"
    assert protocol_label({"protocol": "TLSv1.3", "client_limited": True}) == "TLSv1.3"
    assert "newest this Python" in protocol_label({"protocol": "TLSv1.2", "client_limited": True})


def test_recent_certificates_drops_duplicate_log_entries():
    certs = [{"name": "a", "date": "2026-10-07T17:38:11+00:00"}, {"name": "a", "date": "2026-10-07T17:38:11+00:00"},
             {"name": "a", "date": "2026-10-07T17:03:32+00:00"}, {"name": "b", "date": "2026-10-04T01:48:54+00:00"},
             {"name": "b", "date": None}, {"name": "c", "date": None}]
    assert [(c["name"], c["date"]) for c in recent_certificates(certs, 3)] == [
        ("a", "2026-10-07T17:38:11+00:00"), ("b", "2026-10-04T01:48:54+00:00"), ("b", None)]
    assert recent_certificates([]) == []


def test_recommendations_for_subdomain_findings():
    text = "\n".join(build_recommendations([
        make_finding("LOW", "Subdomains", "Non-production or legacy hosts are publicly reachable: old.example.com",
                     "subdomains.non_production"),
        make_finding("INFO", "Subdomains", "The main site is behind a CDN, but these hosts are reachable directly"),
    ]))
    assert "Take non-production and legacy hosts off the internet" in text
    assert "Review hosts outside the CDN" in text


def test_findings_name_the_hosts_and_shared_hosting_is_not_scored():
    ip_result = {"hostnames": ["old.example.com", "staging.example.com"],
                 "internetdb": {"found": True, "ports": [3306], "vulns": ["CVE-2021-44228"], "tags": []},
                 "network": {"reverse_dns": "box5281.bluehost.com"}}
    results = {"target_type": "ip", "ip_results": {ORIGIN: ip_result},
               "vulnerability_intel": {"CVE-2021-44228": {"kev": True, "ransomware": False, "epss": 0.9}}}
    findings = scanner.compile_findings(results)
    assert findings[0]["risk_key"] == "subdomains.shared_hosting" and findings[0]["severity"] == "LOW"
    rest = findings[1:]
    assert rest and all(f["severity"] == "INFO" and "risk_key" not in f for f in rest)
    assert all(f"{ORIGIN} (old.example.com, staging.example.com)" in f["finding"] for f in rest)
    assert all("not scored" in f["finding"] for f in rest)
    assert scanner.calculate_risk_score(findings) == 5

    ip_result["network"] = {"reverse_dns": "srv1.example.net"}
    own = scanner.compile_findings(results)
    assert "vulnerabilities.known_exploited" in [f.get("risk_key") for f in own]
    assert all("old.example.com" in f["finding"] for f in own)


def test_concurrent_addresses_in_one_prefix_share_the_rpki_answer():
    import asyncio

    records = {}
    for last in (34, 35):
        records[(f"{last}.216.184.93.origin.asn.cymru.com", "TXT")] = ["15133 | 93.184.216.0/24 | US | arin | 2008"]
    session = FakeSession({asn.RPKI_URL: FakeResponse(200, {"data": {"status": "valid"}})})
    network = asn.NetworkInfo(session, make_lookup(records))

    async def both():
        return await asyncio.gather(network.for_ip("93.184.216.34"), network.for_ip("93.184.216.35"))

    first, second = run(both())
    assert first["rpki"] == second["rpki"] == "valid" and len(session.calls) == 1


def test_provider_owned_findings_produce_no_fix_it_recommendations():
    text = "\n".join(build_recommendations([
        make_finding("INFO", "Exposed Services", "Critical service MySQL exposed on 1.2.3.4 port 3306 "
                     "[shared hosting server box.bluehost.com: the provider's platform, not scored]"),
        make_finding("LOW", "Subdomains", "1.2.3.4 (old.example.com) is on a shared hosting server (box.bluehost.com).",
                     "subdomains.shared_hosting"),
    ]))
    assert "firewalls" not in text and "Move sites off shared hosting" in text


def test_abusech_is_queried_per_address_only_with_a_key(stub):
    listed = {"urlhaus": {"listed": False}, "threatfox": {"listed": True}, "findings": [
        make_finding("CRITICAL", "Malware", "ThreatFox records x as malware infrastructure", "threat_intel.malware_listed")]}
    calls = stub(check_ip_abusech=listed)
    results = scan(passive=True)
    assert "check_ip_abusech" not in [name for name, _ in calls]
    assert "abusech" not in results["ip_results"][APEX]

    results = scan(passive=True, abusech_auth_key="K")
    assert results["ip_results"][ORIGIN]["abusech"]["threatfox"]["listed"]
    assert "threat_intel.malware_listed" in [f.get("risk_key") for f in results["findings"]]
    assert ip_extra_lines(results["ip_results"][APEX])[-2:] != [] and \
        "abuse.ch: URLhaus clean, ThreatFox LISTED" in ip_extra_lines(results["ip_results"][APEX])


def test_subdomains_are_checked_with_safe_browsing_when_a_key_is_set(stub):
    flagged = {"checked": 5, "flagged": {"old.example.com": ["MALWARE"]}, "findings": [
        make_finding("CRITICAL", "Phishing", "Google Safe Browsing flags old.example.com: MALWARE",
                     "threat_intel.phishing_listed")]}
    calls = stub(check_safebrowsing_hosts=flagged,
                 check_domain_reputation={"sources": {}, "findings": [], "report": {"title": "R", "lines": ["x"]}})
    results = scan(passive=True)
    assert "check_safebrowsing_hosts" not in [name for name, _ in calls]

    results = scan(passive=True, safebrowsing_api_key="G")
    hosts = next(args[1] for name, args in calls if name == "check_safebrowsing_hosts")
    assert "old.example.com" in hosts and "vpn.example.com" in hosts
    assert results["reputation"]["report"]["lines"][-1] == \
        "Google Safe Browsing (subdomains): 1 of 5 flagged - old.example.com"
    assert "threat_intel.phishing_listed" in [f.get("risk_key") for f in results["findings"]]


def test_scan_subdomains_option_port_scans_own_hosts_but_not_cdn_or_shared_hosting(stub, monkeypatch):
    calls = stub(tags_by_ip={APEX: ["cdn"]})

    async def network(self, ip):
        return {"reverse_dns": "box5281.bluehost.com"} if ip == ORIGIN else {"error": "none"}

    monkeypatch.setattr(scanner.NetworkInfo, "for_ip", network)
    results = scan(scan_subdomain_hosts=True)
    assert [args[0] for name, args in calls if name == "run_nmap"] == [VPN]
    assert results["ip_results"][VPN]["nmap"]["services"][0]["port"] == 443
    assert results["ip_results"][ORIGIN]["nmap"]["error"] == scanner.SHARED_HOST_NOTE
    assert results["ip_results"][APEX]["nmap"]["error"] == scanner.CDN_EDGE_NOTE


def test_scan_subdomains_option_respects_passive_mode(stub):
    calls = stub()
    scan(scan_subdomain_hosts=True, passive=True)
    assert [name for name, _ in calls if name == "run_nmap"] == []
