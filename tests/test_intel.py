import asyncio

import aiohttp
import pytest

from conftest import FakeResponse, FakeSession, run
from omnivision import http
from omnivision.http import get_json
from omnivision.intel.abuseipdb import abuseipdb_lookup
from omnivision.intel.censys import censys_lookup
from omnivision.intel.otx import otx_lookup
from omnivision.intel.shodan import shodan_lookup

IP = "203.0.113.10"
FAST = {"attempts": 2, "delay": 0}


@pytest.fixture(autouse=True)
def no_sleep(monkeypatch):
    slept = []

    async def fake_sleep(seconds):
        slept.append(seconds)

    monkeypatch.setattr(http.asyncio, "sleep", fake_sleep)
    return slept


# --- get_json ---------------------------------------------------------------

def test_get_json_success():
    session = FakeSession({"https://api.test/": FakeResponse(200, {"ok": True})})
    assert run(get_json(session, "https://api.test/x")) == (200, {"ok": True})


def test_get_json_non_json_body():
    session = FakeSession({"https://api.test/": FakeResponse(200, bad_json=True)})
    assert run(get_json(session, "https://api.test/x")) == (200, None)


def test_get_json_retries_server_errors_then_succeeds(no_sleep):
    session = FakeSession({"https://api.test/": [FakeResponse(503), FakeResponse(200, {"ok": 1})]})
    assert run(get_json(session, "https://api.test/x", attempts=3, delay=7)) == (200, {"ok": 1})
    assert len(session.calls) == 2 and no_sleep == [7]


def test_get_json_returns_last_retryable_status_when_attempts_run_out():
    session = FakeSession({"https://api.test/": FakeResponse(429, {"error": "slow down"})})
    assert run(get_json(session, "https://api.test/x", attempts=2, delay=0)) == (429, {"error": "slow down"})
    assert len(session.calls) == 2


def test_get_json_does_not_retry_client_errors():
    session = FakeSession({"https://api.test/": FakeResponse(401, {"error": "bad key"})})
    assert run(get_json(session, "https://api.test/x", attempts=3, delay=0))[0] == 401
    assert len(session.calls) == 1


def test_get_json_timeout_and_connection_errors():
    session = FakeSession({"https://api.test/": asyncio.TimeoutError()})
    assert run(get_json(session, "https://api.test/x", attempts=2, delay=0)) == (None, "request timed out")
    assert len(session.calls) == 2

    session = FakeSession({"https://api.test/": aiohttp.ClientConnectionError("boom")})
    status, message = run(get_json(session, "https://api.test/x", attempts=1))
    assert status is None and "boom" in message


def test_get_json_recovers_after_a_timeout():
    session = FakeSession({"https://api.test/": [asyncio.TimeoutError(), FakeResponse(200, [1])]})
    assert run(get_json(session, "https://api.test/x", attempts=2, delay=0)) == (200, [1])


# --- Shodan -----------------------------------------------------------------

SHODAN_HOST = {
    "org": "Example Org", "country_name": "Greece", "city": "Athens", "os": None,
    "ports": [443, 22, 443], "hostnames": ["a.example.com"], "domains": ["example.com"],
    "vulns": ["CVE-2023-2", "CVE-2021-1"], "asn": "AS1", "isp": "ISP", "last_update": "2026-06-01",
}


def test_shodan_without_key_makes_no_request():
    session = FakeSession()
    result = run(shodan_lookup(session, IP, ""))
    assert result["skipped"] and "not configured" in result["error"]
    assert session.calls == []


def test_shodan_success():
    session = FakeSession({"https://api.shodan.io/shodan/host/": FakeResponse(200, SHODAN_HOST)})
    result = run(shodan_lookup(session, IP, "KEY", **FAST))
    assert result["found"] is True
    assert result["organization"] == "Example Org" and result["os"] == "Unknown"
    assert result["ports"] == [22, 443]
    assert result["vulns"] == ["CVE-2021-1", "CVE-2023-2"]
    assert session.calls[0]["url"].endswith(IP) and session.calls[0]["params"] == {"key": "KEY"}


def test_shodan_vulns_as_mapping():
    host = dict(SHODAN_HOST, vulns={"CVE-2020-9": {"cvss": 9.8}})
    session = FakeSession({"https://api.shodan.io/": FakeResponse(200, host)})
    assert run(shodan_lookup(session, IP, "KEY", **FAST))["vulns"] == ["CVE-2020-9"]


def test_shodan_unknown_host_is_not_an_error_and_not_retried():
    session = FakeSession({"https://api.shodan.io/": FakeResponse(404, {"error": "No information available for that IP."})})
    result = run(shodan_lookup(session, IP, "KEY", **FAST))
    assert result == {"ip": IP, "found": False, "ports": [], "vulns": [], "hostnames": [], "domains": []}
    assert len(session.calls) == 1


def test_shodan_api_error_and_network_failure():
    session = FakeSession({"https://api.shodan.io/": FakeResponse(401, {"error": "Invalid API key"})})
    assert run(shodan_lookup(session, IP, "KEY", **FAST))["error"] == "Shodan API error: Invalid API key"
    session = FakeSession({"https://api.shodan.io/": asyncio.TimeoutError()})
    assert "request timed out" in run(shodan_lookup(session, IP, "KEY", **FAST))["error"]


def test_shodan_error_never_contains_the_api_key():
    session = FakeSession({"https://api.shodan.io/": aiohttp.ClientConnectionError("connect failed")})
    assert "SECRETKEY" not in str(run(shodan_lookup(session, IP, "SECRETKEY", **FAST)))


# --- AbuseIPDB --------------------------------------------------------------

def test_abuseipdb_without_key():
    session = FakeSession()
    assert run(abuseipdb_lookup(session, IP, ""))["skipped"] and session.calls == []


def test_abuseipdb_success():
    session = FakeSession({"https://api.abuseipdb.com/": FakeResponse(
        200, {"data": {"abuseConfidenceScore": 42, "totalReports": 7}})})
    result = run(abuseipdb_lookup(session, IP, "KEY", **FAST))
    assert result == {"abuseConfidenceScore": 42, "totalReports": 7}
    call = session.calls[0]
    assert call["headers"]["Key"] == "KEY"
    assert call["params"] == {"ipAddress": IP, "maxAgeInDays": "90"}


def test_abuseipdb_error_detail_and_retry_exhaustion():
    session = FakeSession({"https://api.abuseipdb.com/": FakeResponse(
        429, {"errors": [{"detail": "Daily rate limit exceeded", "status": 429}]})})
    result = run(abuseipdb_lookup(session, IP, "KEY", **FAST))
    assert result["error"] == "AbuseIPDB API error: Daily rate limit exceeded"
    assert len(session.calls) == 2


def test_abuseipdb_unexpected_body():
    session = FakeSession({"https://api.abuseipdb.com/": FakeResponse(200, {"data": None})})
    assert run(abuseipdb_lookup(session, IP, "KEY", **FAST)) == {}


# --- OTX --------------------------------------------------------------------

def otx_session(pulses=0, malware=0):
    base = "https://otx.alienvault.com/api/v1/indicators/domain/example.com/"
    return FakeSession({
        base + "general": FakeResponse(200, {"pulse_info": {"count": pulses}}),
        base + "malware": FakeResponse(200, {"count": malware, "data": []}),
    })


def test_otx_without_key():
    session = FakeSession()
    assert run(otx_lookup(session, "example.com", ""))["skipped"] and session.calls == []


def test_otx_clean_domain():
    session = otx_session()
    result = run(otx_lookup(session, "example.com", "KEY", **FAST))
    assert (result["pulse_count"], result["malware_count"], result["findings"]) == (0, 0, [])
    assert result["report"]["lines"][0] == "Community reports naming the domain: none"
    assert all(call["headers"] == {"X-OTX-API-KEY": "KEY"} for call in session.calls)


def otx_general(pulses, validation=()):
    base = "https://otx.alienvault.com/api/v1/indicators/domain/example.com/"
    return FakeSession({
        base + "general": FakeResponse(200, {"validation": list(validation),
                                             "pulse_info": {"count": len(pulses), "pulses": pulses}}),
        base + "malware": FakeResponse(200, {"count": 11}),
    })


PULSES = [
    {"name": "Old list", "created": "2023-01-25T10:00:00", "author": {"username": "alice"}, "id": "aaa", "tags": ["x"]},
    {"name": "CVD pointer", "created": "2026-05-01T10:00:00", "author": {"username": "bob"}, "id": "bbb"},
]


def test_otx_reports_are_named_and_treated_as_leads_not_proof():
    result = run(otx_lookup(otx_general(PULSES), "example.com", "KEY", **FAST))
    pulse, samples = result["findings"]
    assert pulse["severity"] == "LOW" and pulse["risk_key"] == "threat_intel.otx_pulses"
    assert '2 community threat reports' in pulse["finding"] and '"CVD pointer"; "Old list"' in pulse["finding"]
    # Samples that merely contacted the domain are information, never a scored malware finding.
    assert samples["severity"] == "INFO" and "risk_key" not in samples and "11 malware samples" in samples["finding"]
    lines = result["report"]["lines"]
    assert lines[1] == "  2026-05-01 - CVD pointer by bob" and lines[2] == "    https://otx.alienvault.com/pulse/bbb"
    assert result["report"]["title"].startswith("COMMUNITY THREAT REPORTS")


def test_otx_well_known_domains_are_not_scored():
    result = run(otx_lookup(otx_general(PULSES, [{"source": "whitelist", "name": "Whitelisted domain"}]),
                            "example.com", "KEY", **FAST))
    assert result["whitelisted"] is True
    assert [f["severity"] for f in result["findings"]] == ["INFO", "INFO"]
    assert all("risk_key" not in f for f in result["findings"])
    assert "OTX lists this domain as well-known and legitimate" in result["report"]["lines"]


def test_otx_count_without_details_and_many_reports():
    result = run(otx_lookup(otx_session(pulses=3, malware=0), "example.com", "KEY", **FAST))
    assert "3 community threat reports on AlienVault OTX. Review" in result["findings"][0]["finding"]
    many = [{"name": f"P{i}", "created": f"2026-01-{i + 10}"} for i in range(8)]
    result = run(otx_lookup(otx_general(many), "example.com", "KEY", **FAST))
    assert "and 5 more" in result["findings"][0]["finding"] and "  ... and 3 more" in result["report"]["lines"]


def test_otx_handles_null_fields_and_errors():
    base = "https://otx.alienvault.com/api/v1/indicators/domain/example.com/"
    session = FakeSession({base + "general": FakeResponse(200, {"pulse_info": None}),
                           base + "malware": FakeResponse(200, {"count": None})})
    assert run(otx_lookup(session, "example.com", "KEY", **FAST))["findings"] == []

    session = FakeSession({base: FakeResponse(403, {"detail": "forbidden"})})
    assert run(otx_lookup(session, "example.com", "KEY", **FAST))["error"] == "OTX API error: HTTP 403"


# --- Censys -----------------------------------------------------------------

def test_censys_requires_both_credentials():
    session = FakeSession()
    assert run(censys_lookup(session, IP, "id", ""))["skipped"]
    assert run(censys_lookup(session, IP, "", "secret"))["skipped"]
    assert session.calls == []


def test_censys_success_uses_basic_auth():
    body = {"result": {"last_updated_at": "2026-06-01", "location": {"country": "GR"},
                       "services": [{"port": 22, "service_name": "SSH", "transport_protocol": "TCP"}, "junk"]}}
    session = FakeSession({"https://search.censys.io/api/v2/hosts/": FakeResponse(200, body)})
    result = run(censys_lookup(session, IP, "id", "secret", **FAST))
    assert result["found"] and result["last_updated"] == "2026-06-01"
    assert result["services"] == [{"port": 22, "service_name": "SSH", "transport_protocol": "TCP"}]
    assert session.calls[0]["headers"]["Authorization"] == "Basic aWQ6c2VjcmV0"   # id:secret


def test_censys_not_found_and_error():
    session = FakeSession({"https://search.censys.io/": FakeResponse(404)})
    assert run(censys_lookup(session, IP, "id", "secret", **FAST)) == {"ip": IP, "found": False, "services": []}
    session = FakeSession({"https://search.censys.io/": FakeResponse(401)})
    assert run(censys_lookup(session, IP, "id", "secret", **FAST))["error"] == "Censys API error: HTTP 401"
