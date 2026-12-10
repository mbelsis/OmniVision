"""Tests for the ransomware leak-site check."""
from datetime import datetime, timezone

from conftest import FakeResponse, FakeSession, run
from omnivision.intel import leak_sites
from omnivision.intel.leak_sites import check_leak_sites, classify

NOW = datetime(2026, 12, 10, tzinfo=timezone.utc)
BASE = "https://api.ransomware.live/v2/searchvictims/"
NONE = FakeResponse(404, {"error": "No victims found"})


def victim(name, domain="", group="lockbit", date="2026-10-06T21:07:00+00:00", **extra):
    return {"victim": name, "domain": domain, "group": group, "attackdate": date, "country": "US",
            "url": "https://www.ransomware.live/id/abc", "claim_url": "http://xyz.onion/post", **extra}


def keys(findings):
    return [finding.get("risk_key") for finding in findings]


def test_classify_separates_the_domain_from_similar_names():
    assert classify(victim("acme.com", "acme.com"), "acme.com") == "confirmed"
    assert classify(victim("Acme Corp", "www.acme.com"), "acme.com") == "confirmed"
    assert classify(victim("https://shop.acme.com/", ""), "acme.com") == "confirmed"
    assert classify(victim("Acme Stamping & Wire", "acmestamping.com"), "acme.com") == "possible"
    assert classify(victim("Globex", "globex.com", description="supplier of acme"), "acme.com") is None
    assert classify(victim("Pacmen Ltd", "pacmen.io"), "acme.com") is None       # only whole words match
    assert classify(victim("Initech Holdings", "initech.io"), "acme.com", "Initech Holdings") == "possible"
    assert classify(victim("ABC Bank", "abcbank.com"), "abc.com") is None         # too short to trust


def test_listing_for_the_domain_is_critical_when_recent():
    session = FakeSession({BASE + "acme.com": FakeResponse(200, [victim("acme.com", "acme.com")]),
                           BASE + "acme": NONE})
    result = run(check_leak_sites(session, "www.acme.com", now=NOW))
    assert [call["url"] for call in session.calls] == [BASE + "acme.com", BASE + "acme"]
    finding = result["findings"][0]
    assert finding["severity"] == "CRITICAL" and finding["risk_key"] == "dark_web.ransomware_victim"
    assert "leak site of the lockbit ransomware group on 2026-10-06" in finding["finding"]
    assert result["confirmed"][0]["details"] == "https://www.ransomware.live/id/abc"
    # Report links go to the public index, never to the hidden service itself.
    assert not any(".onion" in line for line in result["report"]["lines"])
    assert result["report"]["title"] == leak_sites.REPORT_TITLE


def test_old_listing_is_high_and_similar_names_are_leads():
    session = FakeSession({
        BASE + "acme.com": FakeResponse(200, [victim("acme.com", "acme.com", date="2023-01-05T00:00:00")]),
        BASE + "Acme%20Group": FakeResponse(200, [
            victim("Acme Group Italia", "acmegroup.it", "akira"), victim("Unrelated", "other.com"),
            victim("acme.com", "acme.com", date="2023-01-05T00:00:00")]),
        BASE + "acme": FakeResponse(200, [victim(f"Acme {i}", f"acme{i}.net", date=f"2026-0{i}-01") for i in (1, 2, 3)]),
    })
    result = run(check_leak_sites(session, "acme.com", "Acme Group", now=NOW))
    assert keys(result["findings"]) == ["dark_web.past_ransomware_victim", "dark_web.possible_mention"]
    assert [f["severity"] for f in result["findings"]] == ["HIGH", "LOW"]
    assert len(result["confirmed"]) == 1 and len(result["possible"]) == 4
    assert "4 ransomware leak-site listings carry a name like yours" in result["findings"][1]["finding"]
    assert "and 1 more" in result["findings"][1]["finding"]
    assert result["keywords"] == ["acme.com", "Acme Group", "acme"]


def test_nothing_found_short_names_and_errors():
    session = FakeSession({BASE: NONE})
    result = run(check_leak_sites(session, "abc.com", now=NOW))
    assert result["findings"] == [] and len(session.calls) == 1        # "abc" is too short to search for
    assert result["report"]["lines"][-1] == "No leak-site listing names this organization"

    session = FakeSession({BASE: FakeResponse(503)})
    result = run(check_leak_sites(session, "acme.com", now=NOW))
    assert result["error"] == "ransomware.live lookup failed: HTTP 503" and result["findings"] == []

    # One failed keyword does not discard what the other one found.
    session = FakeSession({BASE + "acme.com": FakeResponse(200, [victim("acme.com", "acme.com")]),
                           BASE + "acme": FakeResponse(503)})
    assert keys(run(check_leak_sites(session, "acme.com", now=NOW))["findings"]) == ["dark_web.ransomware_victim"]
