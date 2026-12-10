from datetime import datetime, timedelta, timezone

import pytest

from conftest import FakeSession, run
from omnivision import scanner
from omnivision.config import Settings
from omnivision.findings import make_finding
from omnivision.scanner import (
    analyze_target,
    collect_open_ports,
    compile_findings,
    detect_cdn,
    ip_findings,
    typosquatting_findings,
)
from omnivision.targets import InvalidTarget

IP = "93.184.216.34"   # must be publicly routable, or third-party lookups are skipped
NOW = datetime(2026, 6, 15, tzinfo=timezone.utc)


def keys(findings):
    return [f.get("risk_key") for f in findings]


def nmap_service(port, **extra):
    return dict({"port": port, "protocol": "tcp", "state": "open", "service": "x"}, **extra)


# --- pure helpers -----------------------------------------------------------

def test_collect_open_ports_merges_sources():
    ip_result = {
        "nmap": {"services": [nmap_service(22), nmap_service(443)]},
        "shodan": {"ports": [22, 3306]},
        "censys": {"services": [{"port": 3306}, {"port": None}, {"port": "8080"}]},
    }
    assert collect_open_ports(ip_result) == {
        22: ["nmap", "Shodan"], 443: ["nmap"], 3306: ["Shodan", "Censys"], 8080: ["Censys"]
    }


def test_collect_open_ports_handles_error_results():
    assert collect_open_ports({"nmap": {"error": "x", "services": []}, "shodan": {"error": "y"}}) == {}
    assert collect_open_ports({}) == {}


def test_critical_services_are_scored():
    # The old code looked up a weight key that did not exist, so this never scored.
    findings = ip_findings(IP, {"nmap": {"services": [nmap_service(22), nmap_service(3389), nmap_service(443)]}})
    assert keys(findings) == ["exposed_services", "exposed_services"]
    assert "SSH" in findings[0]["finding"] and "RDP" in findings[1]["finding"]
    assert IP in findings[0]["finding"]


def test_critical_service_seen_only_by_shodan_is_still_reported():
    findings = ip_findings(IP, {"nmap": {"error": "Nmap not installed", "services": []},
                                "shodan": {"ports": [27017]}})
    assert keys(findings) == ["exposed_services"]
    assert "MongoDB" in findings[0]["finding"] and "Shodan" in findings[0]["finding"]


def test_same_port_from_two_sources_is_reported_once():
    findings = ip_findings(IP, {"nmap": {"services": [nmap_service(22)]}, "shodan": {"ports": [22]}})
    assert len(findings) == 1


def test_vulnerabilities():
    findings = ip_findings(IP, {"shodan": {"vulns": ["CVE-1", "CVE-2"]}})
    assert keys(findings) == ["known_vulnerabilities"]
    assert findings[0]["severity"] == "HIGH" and "2 known vulnerabilities" in findings[0]["finding"]
    assert ip_findings(IP, {"shodan": {"vulns": []}}) == []


@pytest.mark.parametrize(
    "score, severity, key",
    [(0, None, None), (5, "LOW", None), (20, "LOW", None), (21, "MEDIUM", "abuse_reports"),
     (50, "MEDIUM", "abuse_reports"), (51, "HIGH", "abuse_reports"), (100, "HIGH", "abuse_reports")],
)
def test_abuse_score_severity(score, severity, key):
    findings = ip_findings(IP, {"abuseipdb": {"abuseConfidenceScore": score}})
    if severity is None:
        assert findings == []
    else:
        assert findings[0]["severity"] == severity and findings[0].get("risk_key") == key


def test_abuse_error_result_is_ignored():
    assert ip_findings(IP, {"abuseipdb": {"error": "no key", "skipped": True}}) == []


@pytest.mark.parametrize("grade, flagged", [("A", False), ("B", False), ("C", True), ("F", True)])
def test_weak_tls_grade_from_nmap(grade, flagged):
    findings = ip_findings(IP, {"nmap": {"services": [nmap_service(443, tls_least_strength=grade)]}})
    assert (keys(findings) == ["weak_ciphers"]) is flagged


def test_detect_cdn_prefers_headers_then_shodan():
    assert detect_cdn({"http_headers": {"cdn": "Fastly"},
                       "ip_results": {IP: {"shodan": {"organization": "Cloudflare, Inc."}}}}) == "Fastly"
    assert detect_cdn({"ip_results": {IP: {"shodan": {"organization": "Cloudflare, Inc."}}}}) == "Cloudflare, Inc."
    assert detect_cdn({"ip_results": {IP: {"shodan": {"organization": "Unknown", "isp": "Akamai Technologies"}}}}) \
        == "Akamai Technologies"
    assert detect_cdn({"ip_results": {IP: {"shodan": {"error": "no key"}}}}) is None
    assert detect_cdn({}) is None


@pytest.mark.parametrize("count, severity", [(0, None), (1, "LOW"), (2, "LOW"), (3, "MEDIUM"), (5, "MEDIUM"), (6, "HIGH")])
def test_typosquatting_findings(count, severity):
    findings = typosquatting_findings({"similar_domains": [{"domain": f"d{i}.com"} for i in range(count)]})
    if severity is None:
        assert findings == []
    else:
        assert findings[0]["severity"] == severity and findings[0]["risk_key"] == "typosquatting"


def test_typosquatting_error_section_has_no_findings():
    assert typosquatting_findings({"error": "timed out", "similar_domains": []}) == []
    assert typosquatting_findings({}) == []


def test_compile_findings_collects_every_domain_section():
    results = {
        "target_type": "domain",
        "ip_results": {IP: {"nmap": {"services": [nmap_service(22)]}}},
        "dns_security": {"findings": [make_finding("HIGH", "Email Security", "No SPF record found", "dns_security.no_spf")]},
        "http_headers": {"findings": [make_finding("MEDIUM", "HTTP Security Headers", "HSTS", "http_headers.no_hsts")]},
        "certificate_logs": {"error": "crt.sh returned HTTP 503", "findings": []},
        "cloud_exposure": {"error": "boom"},
        "otx": {"error": "OTX API key not configured", "skipped": True},
        "ssl_cert": {"expiry_date": NOW - timedelta(days=2), "verified": False},
        "typosquatting": {"similar_domains": [{"domain": "examp1e.com"}]},
    }
    assert keys(compile_findings(results, NOW)) == [
        "exposed_services", "dns_security.no_spf", "http_headers.no_hsts", "ssl_expired", "typosquatting"
    ]


def test_compile_findings_ignores_domain_sections_for_ip_targets():
    results = {"target_type": "ip", "ip_results": {}, "dns_security": {"findings": [make_finding("HIGH", "c", "f", "ssl_expired")]}}
    assert compile_findings(results, NOW) == []


# --- analyze_target with every external dependency faked --------------------

class Recorder:
    def __init__(self):
        self.calls = []

    def stub(self, name, result):
        async def fake(*args, **kwargs):
            self.calls.append((name, args, kwargs))
            if isinstance(result, BaseException):
                raise result
            return result(*args, **kwargs) if callable(result) else result

        return fake

    def names(self):
        return [name for name, _, _ in self.calls]


@pytest.fixture
def stubs(monkeypatch):
    recorder = Recorder()
    defaults = {
        "resolve_domain": [IP],
        "shodan_lookup": {"ip": IP, "found": True, "organization": "Example Hosting", "isp": "ISP",
                          "ports": [22, 443], "vulns": ["CVE-2024-1"]},
        "abuseipdb_lookup": {"abuseConfidenceScore": 60, "totalReports": 9},
        "censys_lookup": {"ip": IP, "found": True, "services": [{"port": 3306}]},
        "run_nmap": {"services": [nmap_service(22), nmap_service(443)]},
        "check_dns_security": {"spf": {"exists": False}, "findings": [
            make_finding("HIGH", "Email Security", "No SPF record found", "dns_security.no_spf"),
            make_finding("HIGH", "Email Security", "No DMARC record found", "dns_security.no_dmarc")]},
        "check_http_headers": {"cdn": None, "findings": []},
        "check_certificate_logs": {"certificates": [], "findings": []},
        "check_cloud_exposure": {"cloud_assets": {}, "findings": []},
        "otx_lookup": {"error": "OTX API key not configured", "skipped": True},
        "check_ssl_cert": {"expiry_date": datetime.now(timezone.utc) + timedelta(days=200), "verified": True,
                           "protocol": "TLSv1.3", "cipher_bits": 256},
    }
    quiet = {"findings": []}
    defaults.update({
        "check_email_security": quiet, "check_dns_hardening": quiet, "check_web_security": quiet,
        "check_domain_reputation": quiet, "check_domain_dnsbl": quiet, "check_domain_registration": quiet,
        "check_breaches": quiet, "check_leak_sites": quiet, "leakcheck_lookup": {"skipped": True, "error": "no key"},
            "xposedornot_domain": {"skipped": True, "error": "no key"}, "check_subdomains": {"subdomains": [], "findings": []},
        "internetdb_lookup": {"ip": IP, "found": False, "ports": [], "vulns": [], "tags": []},
        "check_ip_blacklists": {"dnsbl": {"listed_on": []}, "feeds": {}, "findings": []},
        "enrich_cves": {},
        "run_tool": {"tool": "x", "issues": [], "findings": []},
    })

    async def no_network_info(self, ip):
        recorder.calls.append(("network", (ip,), {}))
        return {"error": "No routing information found"}

    monkeypatch.setattr(scanner.NetworkInfo, "for_ip", no_network_info)

    def install(**overrides):
        similar = overrides.pop("find_similar_domains", [])
        for name, result in {**defaults, **overrides}.items():
            monkeypatch.setattr(scanner, name, recorder.stub(name, result))
        monkeypatch.setattr(scanner.typosquatting, "find_similar_domains",
                            recorder.stub("find_similar_domains", similar))
        return recorder

    return install


def settings(**overrides):
    values = dict(show_progress=False, shodan_api_key="s", abuseipdb_api_key="a", cache_dir=None)
    values.update(overrides)
    return Settings(**values)


def scan(target, **overrides):
    return run(analyze_target(target, settings(**overrides), session=FakeSession()))


def test_domain_scan_end_to_end(stubs):
    recorder = stubs()
    results = scan("https://Example.com/")

    assert results["target"] == "example.com" and results["target_type"] == "domain"
    assert results["ips"] == [IP]
    assert set(results["ip_results"][IP]) == {"shodan", "abuseipdb", "nmap", "internetdb", "blacklists", "network"}
    for section in ("dns_security", "http_headers", "certificate_logs", "cloud_exposure", "otx", "typosquatting", "ssl_cert"):
        assert section in results

    # vulns 25 + abuse 15 + SSH 20 + no SPF 20 + no DMARC 20
    assert sorted(keys(results["findings"])) == sorted(
        ["known_vulnerabilities", "abuse_reports", "exposed_services", "dns_security.no_spf", "dns_security.no_dmarc"]
    )
    assert results["risk_score"] == 100
    assert results["risk_level"] == "HIGH"   # unreachable for a single domain before the scoring fix
    assert "censys_lookup" not in recorder.names()


def test_censys_runs_only_with_a_token(stubs):
    recorder = stubs()
    results = scan("example.com", censys_api_token="censys_tok")
    assert "censys_lookup" in recorder.names()
    assert "MySQL" in " ".join(f["finding"] for f in results["findings"])


def test_ip_scan_skips_domain_checks(stubs):
    recorder = stubs()
    results = scan("8.8.8.8", shodan_api_key="s")
    assert results["target_type"] == "ip" and results["ips"] == ["8.8.8.8"]
    assert "dns_security" not in results and "ssl_cert" not in results
    assert not {"check_dns_security", "resolve_domain", "find_similar_domains"} & set(recorder.names())
    assert results["risk_level"] in {"MEDIUM", "HIGH"}


def test_private_ip_skips_third_party_lookups_but_is_still_port_scanned(stubs):
    recorder = stubs()
    results = scan("192.168.1.10")
    assert recorder.names() == ["run_nmap"]
    ip_result = results["ip_results"]["192.168.1.10"]
    assert ip_result["shodan"]["skipped"] and ip_result["abuseipdb"]["skipped"]
    assert keys(results["findings"]) == ["exposed_services"]


def test_subnet_scan_respects_max_hosts_and_notes_truncation(stubs):
    recorder = stubs()
    results = scan("192.168.1.0/24", max_hosts=3)
    assert results["target_type"] == "subnet"
    assert results["ips"] == ["192.168.1.1", "192.168.1.2", "192.168.1.3"]
    assert recorder.names().count("run_nmap") == 3
    assert any("--max-hosts" in note for note in results["notes"])
    assert results["risk_score"] == 60   # SSH on each of three hosts


def test_small_subnet_has_no_truncation_note(stubs):
    stubs()
    assert scan("192.168.1.0/30")["notes"] == []


def test_unresolvable_domain_still_runs_domain_checks(stubs):
    # The old code returned early here and then crashed printing the report.
    recorder = stubs(resolve_domain=[])
    results = scan("example.com")
    assert results["ips"] == [] and results["ip_results"] == {}
    assert "check_dns_security" in recorder.names()
    assert any("did not resolve" in note for note in results["notes"])
    assert results["risk_score"] == 40 and results["risk_level"] == "LOW"


def test_a_crashing_check_does_not_abort_the_scan(stubs):
    stubs(check_cloud_exposure=RuntimeError("kaboom"), run_nmap=OSError("no nmap for you"))
    results = scan("example.com")
    assert "kaboom" in results["cloud_exposure"]["error"]
    assert "no nmap for you" in results["ip_results"][IP]["nmap"]["error"]
    assert results["ip_results"][IP]["nmap"]["services"] == []
    assert "dns_security.no_spf" in keys(results["findings"])


def test_typosquatting_results_and_days_setting(stubs):
    similar = [{"domain": f"examp{i}e.com", "creation_date": datetime(2026, 6, 1, tzinfo=timezone.utc),
                "registrar": "R", "name_servers": []} for i in range(3)]
    recorder = stubs(find_similar_domains=similar)
    results = scan("example.com", typosquat_days=60)
    call = next(c for c in recorder.calls if c[0] == "find_similar_domains")
    assert call[1] == ("example.com",) and call[2] == {"max_age_days": 60}
    assert results["typosquatting"]["similar_domains"] == similar
    assert "examp0e.com" in results["typosquatting"]["report"]
    assert "typosquatting" in keys(results["findings"])


def test_cdn_detected_from_headers(stubs):
    stubs(check_http_headers={"cdn": "Cloudflare", "findings": []})
    assert scan("example.com")["cdn_detected"] == "Cloudflare"


def test_no_cdn_key_when_none_detected(stubs):
    stubs()
    assert "cdn_detected" not in scan("example.com")


def test_api_keys_and_retry_settings_reach_the_lookups(stubs):
    recorder = stubs()
    scan("example.com", shodan_api_key="SHODAN", abuseipdb_api_key="ABUSE", otx_api_key="OTX",
         request_timeout=9, retry_attempts=4, retry_delay=1)
    by_name = {name: (args, kwargs) for name, args, kwargs in recorder.calls}
    assert by_name["shodan_lookup"][0][1:] == (IP, "SHODAN")
    assert by_name["shodan_lookup"][1] == {"timeout": 9, "attempts": 4, "delay": 1}
    assert by_name["abuseipdb_lookup"][0][1:] == (IP, "ABUSE")
    assert by_name["otx_lookup"][0][1:] == ("example.com", "OTX")


def test_nmap_settings_are_used(stubs):
    recorder = stubs()
    scan("8.8.8.8", nmap_args=["-F"], nmap_timeout=12)
    call = next(c for c in recorder.calls if c[0] == "run_nmap")
    assert call[1] == ("8.8.8.8", ["-F"], 12)


def test_invalid_target_raises_before_any_work(stubs):
    recorder = stubs()
    with pytest.raises(InvalidTarget):
        scan("not a target")
    assert recorder.calls == []


def test_caller_session_is_not_closed(stubs):
    stubs()
    session = FakeSession()
    run(analyze_target("8.8.8.8", settings(), session=session))
    assert session.closed is False


def test_results_are_json_serializable(stubs):
    import json

    stubs()
    json.dumps(scan("example.com"), default=str)
