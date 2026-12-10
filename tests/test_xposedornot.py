"""Tests for the XposedOrNot domain check and the keyless per-address check."""
import pytest

from conftest import FakeResponse, FakeSession, run
from omnivision import cli
from omnivision.intel import xposedornot as xon
from omnivision.intel.xposedornot import check_email_exposure, clean_emails, xposedornot_domain


def metrics(details, domains=None, info=None):
    return {"status": "success", "metrics": {
        "Breaches_Details": details, "Domain_Summary": domains or {"example.com": len(details)},
        "Detailed_Breach_Info": info or {}, "Breach_Summary": {}, "Top10_Breaches": {}, "Yearly_Metrics": {}}}


def entry(email, breach, domain="example.com"):
    return {"email": email, "breach": breach, "domain": domain}


def keys(findings):
    return [finding.get("risk_key") for finding in findings]


# --- domain ------------------------------------------------------------------

def test_domain_counts_accounts_per_breach():
    body = metrics([entry("ann@example.com", "Adobe"), entry("ANN@example.com", "LinkedIn"),
                    entry("bob@example.com", "Adobe"), entry("eve@other.org", "Adobe", "other.org"), "junk"],
                   info={"Adobe": {"breached_date": "2013-10-01T00:00:00+00:00", "password_risk": "easytocrack"}})
    session = FakeSession({xon.DOMAIN_URL: FakeResponse(200, body)})
    result = run(xposedornot_domain(session, "www.example.com", "KEY"))
    call = session.calls[0]
    assert call["method"] == "POST" and call["headers"] == {"x-api-key": "KEY", "Content-Length": "0"}
    assert result["exposed_accounts"] == 2 and result["accounts_by_breach"] == {"Adobe": 2, "LinkedIn": 1}
    assert keys(result["findings"]) == ["breaches.exposed_accounts"]
    assert "2 email addresses at example.com" in result["findings"][0]["finding"]
    lines = result["report"]["lines"]
    assert lines[1] == "  Adobe - 2013-10-01: 2, passwords easytocrack" and lines[2] == "  LinkedIn: 1"
    # Addresses are counted, not listed, and the key never reaches the result.
    assert "ann@" not in str(result) and "KEY" not in str(result)
    assert result["report"]["title"] == xon.DOMAIN_TITLE


def test_domain_clean_other_domain_and_errors():
    session = FakeSession({xon.DOMAIN_URL: FakeResponse(200, metrics([]))})
    result = run(xposedornot_domain(session, "example.com", "KEY"))
    assert result["findings"] == [] and result["report"]["lines"] == [
        "Email addresses at example.com found in breaches: 0"]

    body = metrics([entry("eve@other.org", "Adobe", "other.org")], domains={"other.org": 1})
    result = run(xposedornot_domain(FakeSession({xon.DOMAIN_URL: FakeResponse(200, body)}), "example.com", "KEY"))
    assert result["findings"] == [] and "This key covers other.org, not example.com" in result["report"]["lines"][-1]

    def error(status, payload=None):
        return run(xposedornot_domain(FakeSession({xon.DOMAIN_URL: FakeResponse(status, payload)}),
                                      "example.com", "KEY"))["error"]

    assert "the API key was rejected" in error(401, {"detail": "Invalid or missing API key"})
    assert "rate limit" in error(429) and error(500) == "XposedOrNot API error: HTTP 500"
    assert error(200, {"status": "success"}) == "XposedOrNot API error: HTTP 200"
    session = FakeSession()
    assert run(xposedornot_domain(session, "example.com", ""))["skipped"] and session.calls == []


# --- named addresses ---------------------------------------------------------

def test_clean_emails_keeps_valid_distinct_addresses():
    assert clean_emails(["  Ann@Example.com ", "# comment", "", "not-an-email", "ann@example.com",
                         "bob@example.com", "two words@example.com"]) == ["ann@example.com", "bob@example.com"]


def email_session(xon_routes, leak_routes):
    def xon_route(method, url, kwargs):
        return xon_routes(url.rsplit("/", 1)[-1])

    def leak_route(method, url, kwargs):
        return leak_routes(kwargs["params"]["check"])

    return FakeSession({"https://api.xposedornot.com/v1/check-email/": xon_route,
                        xon.LEAKCHECK_PUBLIC_URL: leak_route})


NOT_FOUND_XON = FakeResponse(200, {"Error": "Not found", "email": None})
NOT_FOUND_LEAK = FakeResponse(200, {"success": False, "error": "Not found"})


def test_addresses_are_checked_in_both_sources_and_merged():
    session = email_session(
        lambda email: FakeResponse(200, {"breaches": [["Adobe", "Canva"]]}) if email.startswith("ann") else NOT_FOUND_XON,
        lambda email: FakeResponse(200, {"success": True, "found": 3, "fields": ["password", "username"],
                                         "sources": [{"name": "Canva", "date": "2019-05"},
                                                     {"name": "Stealer Logs", "date": ""}]})
        if email.startswith("ann") else NOT_FOUND_LEAK)
    result = run(check_email_exposure(session, ["ann@example.com", "bob@example.com"], pause=0))
    ann, bob = result["addresses"]
    assert ann["breaches"] == ["Adobe", "Canva", "Stealer Logs"] and ann["password_exposed"] and ann["stealer_logs"]
    assert bob["breaches"] == [] and bob["checked"] == ["XposedOrNot", "LeakCheck"]
    assert keys(result["findings"]) == ["breaches.exposed_accounts", "breaches.stealer_logs"]
    assert "1 of 2 email addresses checked appear in breaches, 1 with a leaked password" in result["findings"][0]["finding"]
    lines = result["report"]["lines"]
    assert lines[0] == "Addresses checked: 2 of 2; found in breaches: 1"
    assert lines[1] == ("  ann@example.com: 3 breaches (Adobe, Canva, Stealer Logs) "
                        "[password exposed] [infostealer logs]")
    assert lines[2] == "  bob@example.com: 0 breaches" and "XposedOrNot (xposedornot.com)" in lines[-1]


def test_rate_limit_stops_one_source_and_the_other_carries_on():
    answers = iter([FakeResponse(200, {"breaches": [["Adobe"]]}), FakeResponse(429, {"detail": {}})])
    session = email_session(lambda email: next(answers), lambda email: NOT_FOUND_LEAK)
    result = run(check_email_exposure(session, [f"u{i}@example.com" for i in range(4)], pause=0))
    xon_calls = [c for c in session.calls if "xposedornot" in c["url"]]
    assert len(xon_calls) == 2 and len(session.calls) == 6          # no further XposedOrNot requests
    assert [r["checked"] for r in result["addresses"]] == [["XposedOrNot", "LeakCheck"]] + [["LeakCheck"]] * 3
    assert any("XposedOrNot stopped answering at address 2" in line for line in result["report"]["lines"])
    assert result["exposed"] == 1


def test_limit_errors_and_empty_input():
    session = email_session(lambda email: NOT_FOUND_XON, lambda email: FakeResponse(503))
    many = [f"user{i}@example.com" for i in range(xon.MAX_EMAILS + 3)]
    result = run(check_email_exposure(session, many, pause=0))
    assert len(result["addresses"]) == xon.MAX_EMAILS and result["findings"] == []
    lines = result["report"]["lines"]
    assert any("3 more addresses were not checked" in line for line in lines)
    assert any("LeakCheck failed for user0@example.com: HTTP 503" in line for line in lines)
    assert run(check_email_exposure(FakeSession(), ["nonsense"], pause=0))["skipped"]


# --- command line ------------------------------------------------------------

def test_emails_file_is_read_and_bad_files_are_refused(tmp_path):
    path = tmp_path / "staff.txt"
    path.write_text("# our people\nann@example.com\n\nBOB@example.com\nrubbish\n")
    args = cli.build_parser().parse_args(["example.com", "--emails", str(path), "--xposedornot-key", "k"])
    settings = cli.build_settings(args, {})
    assert settings.emails == ["ann@example.com", "bob@example.com"] and settings.xposedornot_api_key == "k"
    (tmp_path / "empty.txt").write_text("nothing here\n")
    for bad in ("empty.txt", "missing.txt"):
        with pytest.raises(ValueError):
            cli.build_settings(cli.build_parser().parse_args(["example.com", "--emails", str(tmp_path / bad)]), {})
