"""Tests for the keyless and optional-key threat intelligence sources."""
import asyncio
import json
import os
import time
from datetime import datetime, timedelta, timezone

import pytest

from conftest import FakeResponse, FakeSession, make_lookup, run
from omnivision import http
from omnivision.checks.dns import LookupFailed
from omnivision.feeds import FeedCache
from omnivision.intel import asn, blocklists, hibp, internetdb, rdap, reputation, vulns

IP = "93.184.216.34"
REVERSED = "34.216.184.93"
NOW = datetime(2026, 6, 15, tzinfo=timezone.utc)


@pytest.fixture(autouse=True)
def no_sleep(monkeypatch):
    async def fake_sleep(_):
        return None

    monkeypatch.setattr(http.asyncio, "sleep", fake_sleep)


def keys(findings):
    return [f.get("risk_key") for f in findings]


# --- feed cache -------------------------------------------------------------

def test_feed_is_downloaded_once_per_scan_and_cached_on_disk(tmp_path):
    session = FakeSession({"https://feeds.test/a": FakeResponse(200, text="one\ntwo\n")})
    cache = FeedCache(session, str(tmp_path))

    async def twice():
        return await asyncio.gather(cache.get("a", "https://feeds.test/a"), cache.get("a", "https://feeds.test/a"))

    assert run(twice()) == ["one\ntwo\n", "one\ntwo\n"]
    assert len(session.calls) == 1

    second_session = FakeSession()          # would return 404 if asked
    assert run(FeedCache(second_session, str(tmp_path)).get("a", "https://feeds.test/a")) == "one\ntwo\n"
    assert second_session.calls == []


def test_expired_cache_is_refreshed_and_stale_copy_used_when_download_fails(tmp_path):
    (tmp_path / "a.cache").write_text("old")
    old = time.time() - 10_000
    os.utime(tmp_path / "a.cache", (old, old))

    fresh = FakeSession({"https://feeds.test/a": FakeResponse(200, text="new")})
    assert run(FeedCache(fresh, str(tmp_path), ttl=60).get("a", "https://feeds.test/a")) == "new"

    os.utime(tmp_path / "a.cache", (old, old))
    broken = FakeSession({"https://feeds.test/a": FakeResponse(500)})
    assert run(FeedCache(broken, str(tmp_path), ttl=60).get("a", "https://feeds.test/a")) == "new"


def test_feed_unavailable_without_cache_returns_none():
    session = FakeSession({"https://feeds.test/a": FakeResponse(503)})
    assert run(FeedCache(session, None).get("a", "https://feeds.test/a")) is None


def test_feed_names_cannot_escape_the_cache_directory(tmp_path):
    session = FakeSession({"https://feeds.test/a": FakeResponse(200, text="x")})
    run(FeedCache(session, str(tmp_path / "cache")).get("../../evil", "https://feeds.test/a"))
    assert [p.name for p in (tmp_path / "cache").iterdir()] == [".._.._evil.cache"]
    assert not (tmp_path / "evil.cache").exists()


# --- InternetDB -------------------------------------------------------------

def test_internetdb_success_needs_no_key():
    body = {"ip": IP, "ports": [443, 22, 22], "vulns": ["CVE-2023-2", "CVE-2021-1"],
            "cpes": ["cpe:/a:nginx:nginx"], "tags": ["eol-product"], "hostnames": ["a.example.com"]}
    session = FakeSession({"https://internetdb.shodan.io/": FakeResponse(200, body)})
    result = run(internetdb.internetdb_lookup(session, IP, delay=0))
    assert result["found"] and result["ports"] == [22, 443]
    assert result["vulns"] == ["CVE-2021-1", "CVE-2023-2"]
    assert "params" not in session.calls[0] or not session.calls[0]["params"]


def test_internetdb_unknown_host_and_errors():
    session = FakeSession({"https://internetdb.shodan.io/": FakeResponse(404, {"detail": "No information available"})})
    assert run(internetdb.internetdb_lookup(session, IP, delay=0))["found"] is False
    session = FakeSession({"https://internetdb.shodan.io/": FakeResponse(500)})
    assert "error" in run(internetdb.internetdb_lookup(session, IP, delay=0))


def test_internetdb_tag_findings():
    findings = internetdb.internetdb_findings(IP, {"tags": ["compromised", "eol-os", "cdn", "c2"]})
    assert sorted(keys(findings)) == ["blacklists.compromised_host", "blacklists.compromised_host",
                                      "vulnerabilities.end_of_life"]
    assert internetdb.internetdb_findings(IP, {"tags": ["cdn", "cloud"]}) == []
    assert internetdb.internetdb_findings(IP, {"error": "x"}) == []


# --- KEV / EPSS -------------------------------------------------------------

KEV = json.dumps({"vulnerabilities": [
    {"cveID": "CVE-2021-44228", "vulnerabilityName": "Log4Shell", "knownRansomwareCampaignUse": "Known"},
    {"cveID": "CVE-2019-0708", "vulnerabilityName": "BlueKeep", "knownRansomwareCampaignUse": "Unknown"},
]})


def test_parse_kev():
    index = vulns.parse_kev(KEV)
    assert index["CVE-2021-44228"]["ransomware"] is True and index["CVE-2019-0708"]["ransomware"] is False
    assert vulns.parse_kev(None) == {} and vulns.parse_kev("not json") == {} and vulns.parse_kev("[]") == {}


def enrich(cves, epss_rows):
    session = FakeSession({
        vulns.KEV_URL: FakeResponse(200, text=KEV),
        vulns.EPSS_URL: FakeResponse(200, {"data": epss_rows}),
    })
    return run(vulns.enrich_cves(session, cves, FeedCache(session, None))), session


def test_enrich_cves_combines_kev_and_epss():
    result, session = enrich(["cve-2021-44228", "CVE-2020-1", "not-a-cve"],
                             [{"cve": "CVE-2021-44228", "epss": "0.97"}, {"cve": "CVE-2020-1", "epss": "0.01"},
                              {"cve": "CVE-BROKEN"}])
    assert set(result) == {"CVE-2021-44228", "CVE-2020-1"}
    assert result["CVE-2021-44228"] == {"kev": True, "kev_name": "Log4Shell", "ransomware": True, "epss": 0.97}
    assert result["CVE-2020-1"]["kev"] is False and result["CVE-2020-1"]["epss"] == 0.01
    epss_call = next(c for c in session.calls if c["url"] == vulns.EPSS_URL)
    assert epss_call["params"] == {"cve": "CVE-2020-1,CVE-2021-44228"}


def test_enrich_cves_with_nothing_to_do_makes_no_requests():
    result, session = enrich([], [])
    assert result == {} and session.calls == []


def test_epss_is_requested_in_batches():
    cves = [f"CVE-2020-{i}" for i in range(200)]
    session = FakeSession({vulns.EPSS_URL: FakeResponse(200, {"data": []})})
    run(vulns.fetch_epss(session, cves))
    assert len(session.calls) == 3


def test_cve_findings_prioritize_exploited_over_likely():
    enrichment = {
        "CVE-2021-44228": {"kev": True, "ransomware": True, "epss": 0.97},
        "CVE-2019-0708": {"kev": True, "ransomware": False, "epss": 0.9},
        "CVE-2022-1": {"kev": False, "epss": 0.8},
        "CVE-2022-2": {"kev": False, "epss": 0.02},
    }
    findings = vulns.cve_findings(IP, enrichment.keys(), enrichment)
    assert keys(findings) == ["vulnerabilities.known_exploited", "vulnerabilities.high_epss"]
    assert findings[0]["severity"] == "CRITICAL"
    assert "2 vulnerabilities" in findings[0]["finding"] and "1 used in ransomware" in findings[0]["finding"]
    assert "CVE-2022-1" in findings[1]["finding"] and "CVE-2022-2" not in findings[1]["finding"]


def test_cve_findings_without_enrichment_or_low_risk():
    assert vulns.cve_findings(IP, ["CVE-2022-2"], {}) == []
    assert vulns.cve_findings(IP, ["CVE-2022-2"], {"CVE-2022-2": {"kev": False, "epss": None}}) == []


# --- blacklists -------------------------------------------------------------

@pytest.mark.parametrize(
    "zone, answer, listed",
    [
        ("bl.spamcop.net", "127.0.0.2", True),
        ("zen.spamhaus.org", "127.0.0.4", True),
        ("zen.spamhaus.org", "127.255.255.254", False),    # query via public resolver refused
        ("zen.spamhaus.org", "127.255.255.252", False),
        ("multi.uribl.com", "127.0.0.1", False),           # query blocked
        ("multi.uribl.com", "127.0.0.2", True),
        ("multi.surbl.org", "127.0.0.1", False),
        ("multi.surbl.org", "127.0.0.64", True),
        ("dnsbl-1.uceprotect.net", "127.0.0.1", False),
        ("bl.spamcop.net", "93.184.216.34", False),        # wildcard/hijacked answer, not a listing
        ("bl.spamcop.net", "garbage", False),
    ],
)
def test_dnsbl_answer_interpretation(zone, answer, listed):
    assert blocklists.is_listing(zone, answer) is listed


def test_reverse_ipv4():
    assert blocklists.reverse_ipv4("1.2.3.4") == "4.3.2.1"
    assert blocklists.reverse_ipv4("::1") is None and blocklists.reverse_ipv4("x") is None


def test_ip_dnsbl_lists_hits_ignores_refusals_and_counts_failures():
    lookup = make_lookup({
        (f"{REVERSED}.bl.spamcop.net", "A"): ["127.0.0.2"],
        (f"{REVERSED}.b.barracudacentral.org", "A"): ["127.0.0.2"],
        (f"{REVERSED}.zen.spamhaus.org", "A"): ["127.255.255.254"],
        (f"{REVERSED}.psbl.surriel.com", "A"): LookupFailed("timeout"),
    })
    result = run(blocklists.check_ip_dnsbl(IP, lookup))
    assert result["listed_on"] == ["SpamCop", "Barracuda"]
    assert result["failed"] == ["PSBL"]
    assert result["checked"] == len(blocklists.IP_DNSBLS) - 1


def test_ip_dnsbl_clean_and_ipv6():
    assert run(blocklists.check_ip_dnsbl(IP, make_lookup({})))["listed_on"] == []
    assert run(blocklists.check_ip_dnsbl("2001:db8::1", make_lookup({})))["checked"] == 0


def test_domain_dnsbl():
    lookup = make_lookup({("example.com.dbl.spamhaus.org", "A"): ["127.0.1.2"],
                          ("example.com.multi.uribl.com", "A"): ["127.0.0.1"]})
    result = run(blocklists.check_domain_dnsbl("example.com", lookup))
    assert result["listed_on"] == ["Spamhaus DBL"]
    assert keys(result["findings"]) == ["blacklists.domain_dnsbl"]
    assert run(blocklists.check_domain_dnsbl("example.com", make_lookup({})))["findings"] == []


FEED = """; Spamhaus DROP List
# comment
93.184.0.0/16 ; SBL123
10.9.8.7
203.0.113.5,port 443
999.1.1.1
not an ip
"""


def test_parse_ip_feed_and_membership():
    feed = blocklists.parse_ip_feed(FEED)
    assert feed[0] == {"10.9.8.7", "203.0.113.5"} and [str(n) for n in feed[1]] == ["93.184.0.0/16"]
    assert blocklists.ip_in_feed(IP, feed) and blocklists.ip_in_feed("10.9.8.7", feed)
    assert not blocklists.ip_in_feed("8.8.8.8", feed) and not blocklists.ip_in_feed("junk", feed)
    assert blocklists.parse_ip_feed(None) == (set(), [])


def test_ip_feeds_download_once_and_report_unavailable_feeds():
    session = FakeSession({
        blocklists.DROP_URL: FakeResponse(200, text="93.184.0.0/16 ; SBL1\n"),
        blocklists.FEODO_URL: FakeResponse(200, text="# none\n"),
        blocklists.ET_COMPROMISED_URL: FakeResponse(500),
        blocklists.TOR_EXIT_URL: FakeResponse(200, text=f"{IP}\n"),
    })
    feeds = blocklists.IpFeeds(FeedCache(session, None))

    async def both():
        return await asyncio.gather(feeds.lookup(IP), feeds.lookup("8.8.8.8"))

    first, second = run(both())
    assert first == {"spamhaus_drop": True, "feodo_c2": False, "et_compromised": None, "tor_exits": True}
    assert second == {"spamhaus_drop": False, "feodo_c2": False, "et_compromised": None, "tor_exits": False}
    assert len(session.calls) == 4


def test_blacklist_findings():
    findings = blocklists.blacklist_findings(
        IP, {"listed_on": ["SpamCop", "Barracuda"]},
        {"spamhaus_drop": True, "feodo_c2": True, "et_compromised": True, "tor_exits": True})
    assert keys(findings) == ["blacklists.ip_dnsbl", "blacklists.ip_drop", "blacklists.botnet_c2",
                              "blacklists.compromised_host", None]
    assert [f["severity"] for f in findings] == ["HIGH", "CRITICAL", "CRITICAL", "HIGH", "INFO"]
    single = blocklists.blacklist_findings(IP, {"listed_on": ["SpamCop"]}, {})
    assert single[0]["severity"] == "MEDIUM"
    assert blocklists.blacklist_findings(IP, {"listed_on": []}, {"spamhaus_drop": None, "feodo_c2": False}) == []


# --- reputation -------------------------------------------------------------

OPENPHISH = """https://login.example.com/secure/
http://evil.test/example.com/login
https://notexample.com/
https://EXAMPLE.com/phish?a=1
example.com.evil.test/x
"""


def test_openphish_matching_is_by_hostname_not_substring():
    assert reputation.openphish_matches(OPENPHISH, "example.com") == [
        "https://login.example.com/secure/", "https://EXAMPLE.com/phish?a=1"]
    assert reputation.openphish_matches(None, "example.com") == []


def reputation_session(**routes):
    base = {reputation.OPENPHISH_URL: FakeResponse(200, text="https://other.test/\n")}
    base.update(routes)
    return FakeSession(base)


def check_reputation(session, **kwargs):
    return run(reputation.check_domain_reputation(session, "example.com", FeedCache(session, None), **kwargs))


def test_clean_domain_without_keys_only_uses_openphish():
    session = reputation_session()
    result = check_reputation(session)
    assert result["findings"] == []
    assert session.urls() == [reputation.OPENPHISH_URL]
    assert any("Not checked (no API key)" in line for line in result["report"]["lines"])


def test_domain_in_openphish_is_critical():
    session = reputation_session(**{reputation.OPENPHISH_URL: FakeResponse(200, text=OPENPHISH)})
    result = check_reputation(session)
    assert keys(result["findings"]) == ["threat_intel.phishing_listed"]
    assert result["findings"][0]["severity"] == "CRITICAL"


def test_openphish_feed_unavailable_is_reported_not_treated_as_clean():
    session = reputation_session(**{reputation.OPENPHISH_URL: FakeResponse(503)})
    result = check_reputation(session)
    assert result["sources"]["openphish"] == {"error": "feed unavailable"}
    assert "OpenPhish: feed unavailable" in result["report"]["lines"]


def test_keyed_sources():
    session = reputation_session(**{
        reputation.URLHAUS_HOST_URL: FakeResponse(200, {"query_status": "ok", "urls": [
            {"url_status": "online"}, {"url_status": "offline"}]}),
        "https://www.virustotal.com/": FakeResponse(200, {"data": {"attributes": {
            "last_analysis_stats": {"malicious": 5, "suspicious": 1}, "reputation": -20}}}),
        reputation.SAFEBROWSING_URL: FakeResponse(200, {"matches": [{"threatType": "SOCIAL_ENGINEERING"}]}),
    })
    result = check_reputation(session, abusech_auth_key="A", virustotal_api_key="V", safebrowsing_api_key="G")
    assert keys(result["findings"]) == ["threat_intel.malware_listed", "threat_intel.vendor_flagged",
                                        "threat_intel.phishing_listed"]
    by_url = {c["url"]: c for c in session.calls}
    assert by_url[reputation.URLHAUS_HOST_URL]["headers"] == {"Auth-Key": "A"}
    assert by_url[reputation.URLHAUS_HOST_URL]["data"] == {"host": "example.com"}
    assert by_url["https://www.virustotal.com/api/v3/domains/example.com"]["headers"] == {"x-apikey": "V"}
    assert by_url[reputation.SAFEBROWSING_URL]["params"] == {"key": "G"}


def test_keyed_sources_clean_and_failing():
    session = reputation_session(**{
        reputation.URLHAUS_HOST_URL: FakeResponse(200, {"query_status": "no_results"}),
        "https://www.virustotal.com/": FakeResponse(404),
        reputation.SAFEBROWSING_URL: FakeResponse(403, {"error": {"message": "bad key"}}),
    })
    result = check_reputation(session, abusech_auth_key="A", virustotal_api_key="V", safebrowsing_api_key="G")
    assert result["findings"] == []
    assert result["sources"]["urlhaus"]["listed"] is False
    assert "error" in result["sources"]["safebrowsing"]


def test_one_virustotal_detection_is_medium():
    session = reputation_session(**{"https://www.virustotal.com/": FakeResponse(200, {"data": {"attributes": {
        "last_analysis_stats": {"malicious": 1}}}})})
    assert check_reputation(session, virustotal_api_key="V")["findings"][0]["severity"] == "MEDIUM"


# --- ASN / RPKI -------------------------------------------------------------

def test_parse_cymru_origin():
    assert asn.parse_cymru_origin("15133 | 93.184.216.0/24 | US | arin | 2008-06-02") == {
        "asn": "15133", "prefix": "93.184.216.0/24", "country": "US", "registry": "arin"}
    assert asn.parse_cymru_origin("13335 32934 | 1.1.1.0/24 | AU")["asn"] == "13335"
    assert asn.parse_cymru_origin("garbage") is None


CYMRU = {
    (f"{REVERSED}.origin.asn.cymru.com", "TXT"): ["15133 | 93.184.216.0/24 | US | arin | 2008-06-02"],
    ("AS15133.asn.cymru.com", "TXT"): ["15133 | US | arin | 2007-03-19 | EDGECAST, US"],
    (f"{REVERSED}.in-addr.arpa", "PTR"): ["host.example.com"],
}


def test_lookup_asn():
    info = run(asn.lookup_asn(IP, make_lookup(CYMRU)))
    assert info["asn"] == "15133" and info["prefix"] == "93.184.216.0/24"
    assert info["name"] == "EDGECAST, US" and info["reverse_dns"] == "host.example.com"
    assert run(asn.lookup_asn(IP, make_lookup({}))) is None
    assert run(asn.lookup_asn("2001:db8::1", make_lookup(CYMRU))) is None


@pytest.mark.parametrize("api_status, expected", [("valid", "valid"), ("unknown", "unknown"),
                                                  ("invalid_asn", "invalid"), ("invalid_length", "invalid"),
                                                  ("weird", None)])
def test_rpki_status(api_status, expected):
    session = FakeSession({asn.RPKI_URL: FakeResponse(200, {"data": {"status": api_status}})})
    assert run(asn.rpki_status(session, "15133", "93.184.216.0/24")) == expected
    assert session.calls[0]["params"] == {"resource": "AS15133", "prefix": "93.184.216.0/24"}


def test_rpki_failure_is_none():
    assert run(asn.rpki_status(FakeSession({asn.RPKI_URL: FakeResponse(500)}), "1", "1.0.0.0/8")) is None


def test_network_info_queries_each_prefix_once():
    session = FakeSession({asn.RPKI_URL: FakeResponse(200, {"data": {"status": "unknown"}})})
    records = dict(CYMRU)
    records[("35.216.184.93.origin.asn.cymru.com", "TXT")] = CYMRU[(f"{REVERSED}.origin.asn.cymru.com", "TXT")]
    network = asn.NetworkInfo(session, make_lookup(records))

    async def both():
        return await asyncio.gather(network.for_ip(IP), network.for_ip("93.184.216.35"))

    first, _second = run(both())
    assert first["rpki"] == "unknown"
    assert len(session.calls) == 1
    assert keys(asn.routing_findings(network.networks)) == ["routing.no_rpki"]
    assert run(network.for_ip("8.8.8.8")) == {"error": "No routing information found"}


def test_routing_findings():
    networks = {"1.0.0.0/24": {"asn": "1", "name": "A", "rpki": "invalid"},
                "2.0.0.0/24": {"asn": "2", "name": None, "rpki": "valid"},
                "3.0.0.0/24": {"asn": "3", "rpki": None}}
    findings = asn.routing_findings(networks)
    assert keys(findings) == ["routing.rpki_invalid"] and findings[0]["severity"] == "HIGH"


# --- RDAP -------------------------------------------------------------------

def rdap_body(expires, statuses=("client transfer prohibited",)):
    return {"status": list(statuses),
            "events": [{"eventAction": "registration", "eventDate": "1995-08-14T04:00:00Z"},
                       {"eventAction": "expiration", "eventDate": expires}],
            "entities": [{"roles": ["registrar"],
                          "vcardArray": ["vcard", [["version", {}, "text", "4.0"], ["fn", {}, "text", "Example Registrar"]]]}]}


def registration(expires_in_days, statuses=("client transfer prohibited",), domain="www.example.co.uk"):
    expires = (NOW + timedelta(days=expires_in_days, hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    session = FakeSession({"https://rdap.org/domain/": FakeResponse(200, rdap_body(expires, statuses))})
    return run(rdap.check_domain_registration(session, domain, now=NOW)), session


def test_rdap_queries_the_registrable_domain_and_parses_fields():
    result, session = registration(400)
    assert session.calls[0]["url"] == "https://rdap.org/domain/example.co.uk"
    assert result["registrar"] == "Example Registrar" and result["registered"].year == 1995
    assert result["findings"] == []
    assert "Registrar: Example Registrar" in result["report"]["lines"]


@pytest.mark.parametrize(
    "days, severity, key",
    [(-5, "CRITICAL", "domain_registration.expiring_soon"), (10, "HIGH", "domain_registration.expiring_soon"),
     (60, "MEDIUM", "domain_registration.expiring"), (120, None, None)],
)
def test_rdap_expiry_thresholds(days, severity, key):
    findings = registration(days)[0]["findings"]
    if severity is None:
        assert findings == []
    else:
        assert findings[0]["severity"] == severity and findings[0]["risk_key"] == key


def test_rdap_missing_transfer_lock():
    findings = registration(400, statuses=("active",))[0]["findings"]
    assert keys(findings) == ["domain_registration.no_transfer_lock"]
    assert registration(400, statuses=())[0]["findings"] == []       # unknown status is not a finding


def test_rdap_errors():
    session = FakeSession({"https://rdap.org/domain/": FakeResponse(404)})
    assert "No RDAP data" in run(rdap.check_domain_registration(session, "example.gr"))["error"]
    session = FakeSession({"https://rdap.org/domain/": FakeResponse(500)})
    result = run(rdap.check_domain_registration(session, "example.com"))
    assert "RDAP lookup failed" in result["error"] and result["findings"] == []


# --- HIBP -------------------------------------------------------------------

def breach(name, date, count=1000):
    return {"Name": name, "BreachDate": date, "PwnCount": count, "DataClasses": ["Passwords"]}


def test_breaches_recent_and_past():
    session = FakeSession({hibp.API_URL: FakeResponse(200, [breach("Old", "2015-01-01", 5000),
                                                             breach("New", "2026-01-10", 250)])})
    result = run(hibp.check_breaches(session, "mail.example.com", now=NOW))
    assert session.calls[0]["params"] == {"Domain": "example.com"}
    assert [b["name"] for b in result["breaches"]] == ["New", "Old"]
    assert keys(result["findings"]) == ["breaches.recent_breach"]
    assert "5,250 accounts" in result["findings"][0]["finding"]

    session = FakeSession({hibp.API_URL: FakeResponse(200, [breach("Old", "2015-01-01")])})
    result = run(hibp.check_breaches(session, "example.com", now=NOW))
    assert keys(result["findings"]) == ["breaches.past_breach"] and result["findings"][0]["severity"] == "MEDIUM"


def test_no_breaches_and_errors():
    session = FakeSession({hibp.API_URL: FakeResponse(200, [])})
    result = run(hibp.check_breaches(session, "example.com", now=NOW))
    assert result["findings"] == [] and "No breach of example.com itself" in result["report"]["lines"][0]
    assert len(session.calls) == 1          # no key, so no account lookups
    session = FakeSession({hibp.API_URL: FakeResponse(429, {"message": "rate limit"})})
    assert "HIBP lookup failed" in run(hibp.check_breaches(session, "example.com"))["error"]


# --- abuse.ch: URLhaus totals and ThreatFox ---------------------------------

from omnivision.intel import threatfox  # noqa: E402


def tf_entry(ioc, ioc_type="domain", threat="botnet_cc", malware="Vidar"):
    return {"ioc": ioc, "ioc_type": ioc_type, "threat_type": threat, "malware_printable": malware,
            "confidence_level": 100, "first_seen": "2026-12-01 00:00:00 UTC", "last_seen": None}


@pytest.mark.parametrize(
    "ioc, ioc_type, host",
    [("C2.Example.com", "domain", "c2.example.com"), ("93.184.216.34:8080", "ip:port", "93.184.216.34"),
     ("https://pay.example.com/gate.php", "url", "pay.example.com"), ("abcdef", "sha256_hash", None)],
)
def test_ioc_host(ioc, ioc_type, host):
    assert threatfox.ioc_host(ioc, ioc_type) == host


def test_threatfox_keeps_only_indicators_on_the_target():
    body = {"query_status": "ok", "data": [
        tf_entry("c2.example.com"), tf_entry("example.com"), tf_entry("notexample.com"),
        tf_entry("example.com.evil.test"), tf_entry("http://evil.test/example.com/x", "url"),
        tf_entry("https://login.example.com/a", "url", "payload_delivery", "Lumma"),
        tf_entry("deadbeef", "sha256_hash"),
    ]}
    session = FakeSession({threatfox.THREATFOX_URL: FakeResponse(200, body)})
    result = run(threatfox.threatfox_lookup(session, "example.com", "KEY"))
    assert result["listed"] and result["count"] == 3
    assert result["malware"] == ["Lumma", "Vidar"] and result["threat_types"] == ["botnet_cc", "payload_delivery"]
    call = session.calls[0]
    assert call["headers"] == {"Auth-Key": "KEY"}
    assert call["json"] == {"query": "search_ioc", "search_term": "example.com", "exact_match": False}
    finding = threatfox.threatfox_findings("example.com", result)[0]
    assert finding["severity"] == "CRITICAL" and "3 indicators" in finding["finding"]


def test_threatfox_ip_no_result_errors_and_missing_key():
    body = {"query_status": "ok", "data": [tf_entry("93.184.216.34:443", "ip:port"), tf_entry("193.184.216.34:443", "ip:port")]}
    session = FakeSession({threatfox.THREATFOX_URL: FakeResponse(200, body)})
    assert run(threatfox.threatfox_lookup(session, IP, "K"))["count"] == 1

    none = FakeSession({threatfox.THREATFOX_URL: FakeResponse(200, {"query_status": "no_result", "data": "nothing"})})
    result = run(threatfox.threatfox_lookup(none, IP, "K"))
    assert result["listed"] is False and threatfox.threatfox_findings(IP, result) == []

    denied = FakeSession({threatfox.THREATFOX_URL: FakeResponse(403)})
    assert "HTTP 403" in run(threatfox.threatfox_lookup(denied, IP, "K"))["error"]
    odd = FakeSession({threatfox.THREATFOX_URL: FakeResponse(200, {"query_status": "illegal_search_term"})})
    assert "illegal_search_term" in run(threatfox.threatfox_lookup(odd, IP, "K"))["error"]

    silent = FakeSession()
    assert run(threatfox.threatfox_lookup(silent, IP, "")) == {"skipped": True} and silent.calls == []


def test_urlhaus_uses_the_reported_total_and_grades_history_lower():
    body = {"query_status": "ok", "url_count": "6", "firstseen": "2023-03-28 11:35:11 UTC",
            "urls": [{"url_status": "offline"}]}
    session = FakeSession({reputation.URLHAUS_HOST_URL: FakeResponse(200, body)})
    result = run(reputation.check_urlhaus(session, "example.com", "K"))
    assert result == {"listed": True, "urls": 6, "online": 0, "first_seen": "2023-03-28 11:35:11 UTC"}
    finding = reputation.urlhaus_finding("example.com", result)
    assert finding["severity"] == "MEDIUM" and finding["risk_key"] == "threat_intel.malware_history"
    assert "since 2023-03-28" in finding["finding"]
    live = reputation.urlhaus_finding("example.com", dict(result, online=2))
    assert live["severity"] == "CRITICAL" and live["risk_key"] == "threat_intel.malware_listed"


def test_ip_abusech_combines_both_sources_and_needs_a_key():
    session = FakeSession({
        reputation.URLHAUS_HOST_URL: FakeResponse(200, {"query_status": "ok", "url_count": "1", "urls": [{"url_status": "online"}]}),
        threatfox.THREATFOX_URL: FakeResponse(200, {"query_status": "ok", "data": [tf_entry(f"{IP}:443", "ip:port")]}),
    })
    result = run(reputation.check_ip_abusech(session, IP, "K"))
    assert keys(result["findings"]) == ["threat_intel.malware_listed", "threat_intel.malware_listed"]
    assert session.calls[0]["data"] == {"host": IP}
    assert run(reputation.check_ip_abusech(FakeSession(), IP, "")) == {"skipped": True}


def test_domain_reputation_includes_threatfox():
    session = reputation_session(**{
        reputation.URLHAUS_HOST_URL: FakeResponse(200, {"query_status": "no_results"}),
        threatfox.THREATFOX_URL: FakeResponse(200, {"query_status": "ok", "data": [tf_entry("c2.example.com")]}),
    })
    result = check_reputation(session, abusech_auth_key="A")
    assert keys(result["findings"]) == ["threat_intel.malware_listed"]
    assert any(line.startswith("ThreatFox: LISTED - 1 indicator (botnet_cc: Vidar)") for line in result["report"]["lines"])
    assert "threatfox" in check_reputation(reputation_session())["report"]["lines"][-1]


# --- Google Safe Browsing ---------------------------------------------------

def sb_match(url, kind):
    return {"threatType": kind, "threat": {"url": url}}


def test_safebrowsing_reports_matched_urls_and_google_error_text():
    session = FakeSession({reputation.SAFEBROWSING_URL: FakeResponse(200, {"matches": [
        sb_match("https://example.com/", "MALWARE"), sb_match("https://example.com/", "SOCIAL_ENGINEERING"),
        sb_match("https://example.com/", "MALWARE")]})})
    result = run(reputation.check_safebrowsing(session, "example.com", "G"))
    assert result == {"listed": True, "threats": ["MALWARE", "SOCIAL_ENGINEERING"],
                      "matches": {"https://example.com/": ["MALWARE", "SOCIAL_ENGINEERING"]}}
    entries = session.calls[0]["json"]["threatInfo"]["threatEntries"]
    assert entries == [{"url": "http://example.com/"}, {"url": "https://example.com/"}]

    denied = FakeSession({reputation.SAFEBROWSING_URL: FakeResponse(400, {"error": {"message": "API key not valid."}})})
    assert run(reputation.check_safebrowsing(denied, "example.com", "bad"))["error"] == \
        "Safe Browsing lookup failed: HTTP 400: API key not valid."


def test_safebrowsing_hosts_checks_all_names_in_one_request():
    session = FakeSession({reputation.SAFEBROWSING_URL: FakeResponse(200, {"matches": [
        sb_match("https://old.example.com/", "MALWARE"), sb_match("http://old.example.com/", "SOCIAL_ENGINEERING")]})})
    result = run(reputation.check_safebrowsing_hosts(session, ["www.example.com", "old.example.com"], "G"))
    assert len(session.calls) == 1 and len(session.calls[0]["json"]["threatInfo"]["threatEntries"]) == 4
    assert result["checked"] == 2 and result["flagged"] == {"old.example.com": ["MALWARE", "SOCIAL_ENGINEERING"]}
    assert keys(result["findings"]) == ["threat_intel.phishing_listed"]
    assert "old.example.com" in result["findings"][0]["finding"]


def test_safebrowsing_hosts_without_key_names_or_matches():
    assert run(reputation.check_safebrowsing_hosts(FakeSession(), ["a.example.com"], "")) == {"skipped": True}
    empty = FakeSession()
    assert run(reputation.check_safebrowsing(empty, "", "G", urls=[]))["listed"] is False and empty.calls == []
    clean = FakeSession({reputation.SAFEBROWSING_URL: FakeResponse(200, {})})
    result = run(reputation.check_safebrowsing_hosts(clean, ["a.example.com"], "G"))
    assert result == {"checked": 1, "flagged": {}, "findings": []}


# --- VirusTotal details -----------------------------------------------------

def vt_body(malicious=0, suspicious=0, verdicts=None):
    return {"data": {"attributes": {"last_analysis_stats": {"malicious": malicious, "suspicious": suspicious},
                                    "reputation": -5, "last_analysis_results": verdicts or {}}}}


def test_virustotal_names_the_vendors_that_flag_the_domain():
    verdicts = {"VendorB": {"category": "malicious"}, "VendorA": {"category": "suspicious"},
                "VendorC": {"category": "harmless"}, "Broken": None}
    session = reputation_session(**{"https://www.virustotal.com/": FakeResponse(200, vt_body(1, 1, verdicts))})
    result = check_reputation(session, virustotal_api_key="V")
    assert result["sources"]["virustotal"]["flagged_by"] == ["VendorA", "VendorB"]
    assert "(VendorA, VendorB)" in result["findings"][0]["finding"]


def test_virustotal_suspicious_only_is_an_unscored_low_finding():
    session = reputation_session(**{"https://www.virustotal.com/": FakeResponse(200, vt_body(0, 2))})
    finding = check_reputation(session, virustotal_api_key="V")["findings"][0]
    assert finding["severity"] == "LOW" and "risk_key" not in finding and "2 security vendors" in finding["finding"]


@pytest.mark.parametrize("status, text", [(401, "API key was rejected"), (429, "quota used up"), (500, "HTTP 500")])
def test_virustotal_errors_are_explained(status, text):
    session = FakeSession({"https://www.virustotal.com/": FakeResponse(status)})
    assert text in run(reputation.check_virustotal(session, "example.com", "V"))["error"]
    assert len(session.calls) == 1          # never retried: each call spends quota


# --- Have I Been Pwned with an API key ---------------------------------------

HIBP_DOMAIN = "https://haveibeenpwned.com/api/v3/breachedDomain/example.com"
HIBP_STEALER = "https://haveibeenpwned.com/api/v3/stealerLogsByEmailDomain/example.com"


def test_hibp_key_adds_exposed_accounts_and_stealer_logs():
    session = FakeSession({
        hibp.API_URL: FakeResponse(200, []),
        HIBP_DOMAIN: FakeResponse(200, {"ann": ["Adobe"], "bob": ["Adobe", "LinkedIn"], "cy": ["Adobe"]}),
        HIBP_STEALER: FakeResponse(200, {"bob": ["netflix.com", "vpn.example.com"], "ann": ["netflix.com"]}),
    })
    result = run(hibp.check_breaches(session, "www.example.com", now=NOW, api_key="KEY"))
    assert keys(result["findings"]) == ["breaches.exposed_accounts", "breaches.stealer_logs"]
    assert [f["severity"] for f in result["findings"]] == ["MEDIUM", "HIGH"]
    assert "3 email addresses at example.com" in result["findings"][0]["finding"]
    assert "Adobe (3), LinkedIn (1)" in result["findings"][0]["finding"]
    assert result["exposed_accounts"] == 3 and result["accounts_by_breach"] == {"Adobe": 3, "LinkedIn": 1}
    assert result["stealer_log_accounts"] == ["ann", "bob"]
    lines = result["report"]["lines"]
    assert "Email addresses at example.com found in breaches: 3" in lines and "  Adobe: 3" in lines
    assert "  Sites they logged in to: netflix.com, vpn.example.com" in lines
    keyed = [call for call in session.calls if "breachedDomain" in call["url"] or "stealerLogs" in call["url"]]
    assert len(keyed) == 2 and all(call["headers"]["hibp-api-key"] == "KEY" for call in keyed)
    assert all(call["headers"]["User-Agent"] for call in keyed)
    # The individual addresses found in breaches are counted, not listed.
    assert "error" not in result and not any("cy" == word for line in lines for word in line.split())


def test_hibp_key_clean_unverified_and_rejected():
    def scan(domain_response, stealer_response=FakeResponse(404)):
        session = FakeSession({hibp.API_URL: FakeResponse(200, []), HIBP_DOMAIN: domain_response,
                               HIBP_STEALER: stealer_response})
        return run(hibp.check_breaches(session, "example.com", now=NOW, api_key="KEY")), session

    result, _ = scan(FakeResponse(404))
    assert result["findings"] == [] and result["exposed_accounts"] == 0
    assert "Accounts captured by password-stealing malware: none" in result["report"]["lines"]

    result, session = scan(FakeResponse(403))
    assert result["findings"] == [] and "verify the domain" in result["report"]["lines"][-1]
    assert not any("stealerLogs" in call["url"] for call in session.calls)

    result, session = scan(FakeResponse(401))
    assert "API key was rejected" in result["report"]["lines"][-1] and result["findings"] == []
    assert not any("stealerLogs" in call["url"] for call in session.calls)

    result, _ = scan(FakeResponse(200, {"ann": ["Adobe"]}), FakeResponse(403))
    assert keys(result["findings"]) == ["breaches.exposed_accounts"]
    assert "1 email address at" in result["findings"][0]["finding"]
    assert result["report"]["lines"][-1] == "Infostealer logs: not included in this Have I Been Pwned subscription"

    result, _ = scan(FakeResponse(500), FakeResponse(404))
    assert result["findings"] == [] and "lookup failed (HTTP 500)" in result["report"]["lines"][-1]
