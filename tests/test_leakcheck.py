"""Tests for the LeakCheck leaked-credentials check."""
from conftest import FakeResponse, FakeSession, run
from omnivision.intel.leakcheck import API_URL, leakcheck_lookup, summarize

URL = API_URL.format(domain="example.com")


def row(email, source="Adobe", date="2013-10", **extra):
    return {"email": email, "source": {"name": source, "breach_date": date}, "fields": [], **extra}


ROWS = [
    row("ann@example.com", password="hunter2", first_name="Ann"),
    row("ANN@example.com", "LinkedIn", "2012-05", password="s3cret"),
    row("bob@example.com", password=""),
    {"email": "cy@example.com", "password": "pw", "collected": "2026-03-01", "source": {"name": "Stealer Logs"}},
    {"source": {"name": "Broken"}}, "junk",
]


def test_summary_counts_accounts_and_drops_secrets():
    summary = summarize(ROWS)
    assert summary["accounts"] == 3 and summary["accounts_with_password"] == 2
    assert summary["stealer_log_accounts"] == ["cy@example.com"]
    assert summary["sources"][0] == {"name": "Adobe", "date": "2013-10", "accounts": 2}
    assert all(secret not in str(summary) for secret in ("hunter2", "s3cret", "pw'", "Ann"))


def test_lookup_reports_counts_and_never_passwords():
    session = FakeSession({URL: FakeResponse(200, {"success": True, "found": 4, "quota": 399, "result": ROWS})})
    result = run(leakcheck_lookup(session, "www.example.com", "KEY"))
    call = session.calls[0]
    assert call["url"] == URL and call["params"] == {"type": "domain", "limit": "1000"}
    assert call["headers"]["X-API-Key"] == "KEY"
    assert [f["risk_key"] for f in result["findings"]] == ["breaches.exposed_accounts", "breaches.stealer_logs"]
    assert "3 accounts at example.com appear in leaked data (2 with a password)" in result["findings"][0]["finding"]
    lines = result["report"]["lines"]
    assert lines[0] == "Accounts at example.com found in leaked data: 3"
    assert "  Adobe - 2013-10: 2" in lines and "LeakCheck queries left on this key: 399" in lines
    assert "hunter2" not in str(result) and "s3cret" not in str(result) and "KEY" not in str(result)


def test_lookup_clean_truncated_and_skipped():
    session = FakeSession({URL: FakeResponse(200, {"success": True, "found": 0, "quota": 5, "result": []})})
    result = run(leakcheck_lookup(session, "example.com", "KEY"))
    assert result["findings"] == [] and result["accounts"] == 0
    many = [row(f"user{i}@example.com") for i in range(1000)]
    session = FakeSession({URL: FakeResponse(200, {"success": True, "found": 1000, "result": many})})
    result = run(leakcheck_lookup(session, "example.com", "KEY"))
    assert result["truncated"] and "at least 1000 accounts" in result["findings"][0]["finding"]
    session = FakeSession()
    assert run(leakcheck_lookup(session, "example.com", ""))["skipped"] and session.calls == []


def test_lookup_errors_are_explained():
    def error(status, body):
        return run(leakcheck_lookup(FakeSession({URL: FakeResponse(status, body)}), "example.com", "KEY"))["error"]

    plan = "Active plan required: your plan does not include the API (Monthly, Lifetime and Enterprise do)"
    assert error(403, {"success": False, "error": plan}) == f"LeakCheck API error: {plan}"
    assert error(401, {"success": False, "error": "Invalid X-API-Key"}) == "LeakCheck API error: the API key was rejected"
    assert error(400, {"success": False, "error": "Invalid X-API-Key"}) == "LeakCheck API error: the API key was rejected"
    assert error(429, {}) == "LeakCheck API error: too many requests"
    assert error(400, {"success": False, "error": "Invalid domain"}) == "LeakCheck API error: Invalid domain"
    assert error(500, None) == "LeakCheck API error: HTTP 500"
