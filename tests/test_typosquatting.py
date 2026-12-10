import asyncio
from datetime import datetime, timedelta, timezone

import pytest

from conftest import run
from omnivision.checks.typosquatting import (
    check_domain_age,
    find_similar_domains,
    format_typosquatting_report,
    generate_variations,
    normalize_date,
)
from omnivision.targets import is_valid_hostname

NOW = datetime(2026, 6, 15, tzinfo=timezone.utc)


def test_variations_are_valid_hostnames_and_exclude_the_original():
    variations = generate_variations("example.com", max_variations=10_000)
    assert variations
    assert "example.com" not in variations
    assert all(is_valid_hostname(v) for v in variations)
    # The old generator produced names with characters DNS does not allow.
    assert not any(c in v for v in variations for c in "@($!|")


def test_variations_are_deterministic_and_unique():
    first = generate_variations("example.com")
    assert first == generate_variations("example.com")
    assert len(first) == len(set(first))


def test_variations_respect_the_limit():
    assert len(generate_variations("example.com", max_variations=7)) == 7


def test_variations_cover_the_whole_name_and_each_technique():
    variations = set(generate_variations("example.com", max_variations=10_000))
    expected = {
        "exampl.com",       # omission at the end, beyond the old 3-character limit
        "exmaple.com",      # transposition
        "exammple.com",     # repetition
        "examp1e.com",      # look-alike
        "exarnple.com",     # m -> rn
        "exa-mple.com",     # hyphenation
        "examplw.com",      # keyboard neighbour
        "example.net",      # TLD swap
        "myexample.com",    # prefix
        "example-login.com",  # suffix
    }
    assert expected <= variations


def test_tld_swaps_come_first_so_a_small_limit_still_includes_them():
    assert generate_variations("example.com", max_variations=3) == ["example.net", "example.org", "example.info"]


def test_multi_label_suffix_is_kept_intact():
    variations = generate_variations("shop.example.co.uk", max_variations=10_000)
    assert "exampl.co.uk" in variations
    assert all(not v.startswith("shop.") for v in variations)


def test_invalid_domain_gives_no_variations():
    assert generate_variations("localhost") == []


def test_normalize_date_handles_naive_aware_lists_and_junk():
    naive = datetime(2026, 1, 1, 12, 0)
    aware = datetime(2026, 1, 1, 14, 0, tzinfo=timezone(timedelta(hours=2)))
    assert normalize_date(naive) == datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)
    assert normalize_date(aware) == datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)
    assert normalize_date([datetime(2026, 3, 1), datetime(2026, 1, 1), "junk"]) == datetime(
        2026, 1, 1, tzinfo=timezone.utc
    )
    assert normalize_date(None) is None
    assert normalize_date("2026-01-01") is None
    assert normalize_date([]) is None


def fake_whois(table):
    async def whois_fn(domain):
        return table.get(domain)

    return whois_fn


def fake_resolves(live):
    calls = []

    async def resolves(domain):
        calls.append(domain)
        return domain in live

    resolves.calls = calls
    return resolves


def test_check_domain_age_skips_whois_for_unresolved_domains():
    async def whois_fn(domain):
        raise AssertionError("WHOIS must not run for a domain that does not resolve")

    assert run(check_domain_age("nope.com", fake_resolves(set()), whois_fn)) is None


def test_check_domain_age_returns_none_without_creation_date():
    whois_fn = fake_whois({"a.com": {"creation_date": None, "registrar": "R"}})
    assert run(check_domain_age("a.com", fake_resolves({"a.com"}), whois_fn)) is None
    assert run(check_domain_age("b.com", fake_resolves({"b.com"}), whois_fn)) is None


def test_find_similar_domains_filters_by_age_and_mixes_naive_and_aware_dates():
    table = {
        "example.net": {"creation_date": NOW.replace(tzinfo=None) - timedelta(days=3),   # naive
                        "registrar": "Reg A", "name_servers": ["ns1.a.net"]},
        "example.org": {"creation_date": [NOW - timedelta(days=10), NOW - timedelta(days=9)],  # aware list
                        "registrar": "Reg B", "name_servers": []},
        "example.info": {"creation_date": NOW - timedelta(days=400), "registrar": "Old"},
    }
    resolves = fake_resolves(set(table) | {"exampl.com"})
    found = run(find_similar_domains("example.com", 30, resolves=resolves, whois_fn=fake_whois(table), now=NOW))

    assert [f["domain"] for f in found] == ["example.net", "example.org"]   # newest first
    assert all(f["creation_date"].tzinfo is not None for f in found)
    assert found[0]["registrar"] == "Reg A"
    assert len(resolves.calls) == len(set(resolves.calls))   # each variation checked once


def test_find_similar_domains_respects_max_age():
    table = {"example.net": {"creation_date": NOW - timedelta(days=45), "registrar": "R"}}
    kwargs = dict(resolves=fake_resolves({"example.net"}), whois_fn=fake_whois(table), now=NOW)
    assert run(find_similar_domains("example.com", 30, **kwargs)) == []
    assert len(run(find_similar_domains("example.com", 60, **kwargs))) == 1


def test_find_similar_domains_survives_failing_lookups():
    async def whois_fn(domain):
        if domain == "example.net":
            raise RuntimeError("whois server exploded")
        return {"creation_date": NOW - timedelta(days=1), "registrar": "R"}

    found = run(find_similar_domains(
        "example.com", 30, resolves=fake_resolves({"example.net", "example.org"}), whois_fn=whois_fn, now=NOW
    ))
    assert [f["domain"] for f in found] == ["example.org"]


def test_find_similar_domains_limits_concurrency():
    active = peak = 0

    async def resolves(domain):
        nonlocal active, peak
        active += 1
        peak = max(peak, active)
        await asyncio.sleep(0)
        active -= 1
        return False

    run(find_similar_domains("example.com", 30, concurrency=4, resolves=resolves, whois_fn=fake_whois({})))
    assert 1 <= peak <= 4


def test_format_report():
    assert "No suspicious similar domains" in format_typosquatting_report([])
    text = format_typosquatting_report([
        {"domain": "examp1e.com", "creation_date": NOW, "registrar": None, "name_servers": ["ns1.x.com"]}
    ])
    assert "examp1e.com" in text and "2026-06-15" in text and "Unknown" in text and "ns1.x.com" in text
