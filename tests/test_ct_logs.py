import asyncio
from datetime import datetime, timedelta, timezone

import pytest

from conftest import FakeResponse, FakeSession, run
from omnivision.checks.ct_logs import (
    analyze_certificates,
    check_certificate_logs,
    is_non_production_name,
    parse_timestamp,
)

NOW = datetime(2026, 6, 15, 12, 0, tzinfo=timezone.utc)


def stamp(days_ago):
    return (NOW - timedelta(days=days_ago)).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3]


def entry(cert_id, name, days_ago, issuer="C=US, O=Let's Encrypt, CN=R3"):
    return {"id": cert_id, "name_value": name, "issuer_name": issuer, "entry_timestamp": stamp(days_ago)}


@pytest.mark.parametrize(
    "text, expected",
    [
        ("2026-06-01T10:20:30.123", datetime(2026, 6, 1, 10, 20, 30, 123000, tzinfo=timezone.utc)),
        ("2026-06-01T10:20:30", datetime(2026, 6, 1, 10, 20, 30, tzinfo=timezone.utc)),
        ("2026-06-01T10:20:30.1", datetime(2026, 6, 1, 10, 20, 30, 100000, tzinfo=timezone.utc)),
        ("2026-06-01T10:20:30.123456789", datetime(2026, 6, 1, 10, 20, 30, 123456, tzinfo=timezone.utc)),
        ("2026-06-01 10:20:30.123 UTC", datetime(2026, 6, 1, 10, 20, 30, 123000, tzinfo=timezone.utc)),
        ("2026-06-01T10:20:30Z", datetime(2026, 6, 1, 10, 20, 30, tzinfo=timezone.utc)),
    ],
)
def test_parse_timestamp_formats(text, expected):
    assert parse_timestamp(text) == expected


@pytest.mark.parametrize("text", [None, "", "yesterday", "2026-13-45T00:00:00"])
def test_parse_timestamp_rejects_garbage(text):
    assert parse_timestamp(text) is None


@pytest.mark.parametrize("name", ["dev.example.com", "api-staging.example.com", "uat.example.com",
                                  "test.example.com", "app_qa.example.com", "DEV.EXAMPLE.COM"])
def test_non_production_names(name):
    assert is_non_production_name(name)


@pytest.mark.parametrize("name", ["www.example.com", "devices.example.com", "contest.example.com",
                                  "latest.example.com", "developer.example.com", "stageleft.example.com"])
def test_production_names_are_not_flagged_by_substring(name):
    assert not is_non_production_name(name)


def test_recent_certificates_are_detected_with_real_crtsh_timestamps():
    # The old parser used a format crt.sh never returns, so this was always empty.
    result = analyze_certificates([entry(1, "www.example.com", 2), entry(2, "old.example.com", 200)], now=NOW)
    assert result["recent_count"] == 1
    assert [f["severity"] for f in result["findings"]] == ["INFO"]
    assert "1 certificates issued in the last 30 days" in result["findings"][0]["finding"]


def test_non_production_certificates_produce_one_scored_finding():
    entries = [entry(i, f"dev{i}-test.example.com\nwww.example.com", 1) for i in range(1, 9)]
    result = analyze_certificates(entries, now=NOW)
    scored = [f for f in result["findings"] if f.get("risk_key")]
    assert len(scored) == 1
    assert scored[0]["risk_key"] == "certificate_issues.non_production_cert"
    assert "and 3 more" in scored[0]["finding"]
    assert "www.example.com" not in scored[0]["finding"]


def test_old_non_production_certificates_are_ignored():
    result = analyze_certificates([entry(1, "dev.example.com", 90)], now=NOW)
    assert result["findings"] == []


def test_duplicates_are_removed_and_results_sorted_newest_first():
    entries = [entry(1, "a.example.com", 10), entry(1, "a.example.com", 10),
               entry(2, "b.example.com", 1), entry(3, "c.example.com", 5)]
    result = analyze_certificates(entries, now=NOW)
    assert [c["name"] for c in result["certificates"]] == ["b.example.com", "c.example.com", "a.example.com"]
    assert all("_logged" not in c for c in result["certificates"])


def test_malformed_entries_do_not_crash():
    entries = ["junk", {"id": 5}, {"id": 6, "name_value": None, "entry_timestamp": "garbage"}]
    result = analyze_certificates(entries, now=NOW)
    assert len(result["certificates"]) == 2 and result["findings"] == []


def test_check_certificate_logs_queries_crtsh_with_encoded_params():
    session = FakeSession({"https://crt.sh/": FakeResponse(200, [entry(1, "www.example.com", 1)])})
    result = run(check_certificate_logs("example.com", session, now=NOW))
    assert result["recent_count"] == 1
    call = session.calls[0]
    assert call["params"] == {"q": "%.example.com", "output": "json"}
    assert call["timeout"].total == 30.0
    assert not session.closed  # a caller-supplied session is left open


@pytest.mark.parametrize(
    "route, message",
    [
        (FakeResponse(503), "crt.sh returned HTTP 503"),
        (FakeResponse(200, {"error": "x"}), "unexpected response"),
        (FakeResponse(200, bad_json=True), "unexpected response"),
        (asyncio.TimeoutError(), "request timed out"),
    ],
)
def test_check_certificate_logs_errors(route, message, monkeypatch):
    async def no_sleep(_):
        return None

    monkeypatch.setattr("omnivision.checks.ct_logs.asyncio.sleep", no_sleep)
    session = FakeSession({"https://crt.sh/": route})
    result = run(check_certificate_logs("example.com", session))
    assert len(session.calls) == 3
    assert message in result["error"]
    assert result["certificates"] == [] and result["findings"] == []


def test_current_crtsh_responses_without_entry_timestamp_use_not_before():
    # crt.sh stopped returning entry_timestamp; issuance date is the fallback.
    entries = [{"id": 1, "name_value": "dev.example.com", "issuer_name": "CA", "not_before": stamp(3)},
               {"id": 2, "name_value": "www.example.com", "issuer_name": "CA", "not_before": stamp(300)}]
    result = analyze_certificates(entries, now=NOW)
    assert result["recent_count"] == 1
    assert all(c["date"] for c in result["certificates"])
    assert [f.get("risk_key") for f in result["findings"]] == [None, "certificate_issues.non_production_cert"]


def test_crtsh_transient_error_is_retried(monkeypatch):
    async def no_sleep(_):
        return None

    monkeypatch.setattr("omnivision.checks.ct_logs.asyncio.sleep", no_sleep)
    session = FakeSession({"https://crt.sh/": [FakeResponse(404), FakeResponse(200, [entry(1, "www.example.com", 1)])]})
    result = run(check_certificate_logs("example.com", session, now=NOW))
    assert "error" not in result and result["recent_count"] == 1 and len(session.calls) == 2
