"""Exposed accounts are reported once, however many breach sources found them."""
from omnivision.findings import calculate_risk_score, make_finding
from omnivision.scanner import compile_findings, merge_account_findings

EXPOSED, STOLEN = "breaches.exposed_accounts", "breaches.stealer_logs"


def exposed(text="x"):
    return make_finding("MEDIUM", "Data Breaches", text, EXPOSED)


def stolen(text="y"):
    return make_finding("HIGH", "Data Breaches", text, STOLEN)


def results():
    return {
        "target_type": "domain", "ip_results": {},
        "breaches": {"exposed_accounts": 12, "stealer_log_accounts": ["ann", "bob"],
                     "findings": [make_finding("MEDIUM", "Data Breaches", "old breach", "breaches.past_breach"),
                                  exposed("hibp"), stolen("hibp")]},
        "leaked_credentials": {"accounts": 15, "accounts_with_password": 9, "stealer_log_accounts": ["cy@x"],
                               "findings": [exposed("leakcheck"), stolen("leakcheck")]},
        "exposed_accounts": {"exposed_accounts": 7, "findings": [exposed("xon")]},
        "email_exposure": {"exposed": 3, "addresses": [
            {"checked": ["LeakCheck"], "stealer_logs": True}, {"checked": ["LeakCheck"], "stealer_logs": False},
            {"checked": [], "stealer_logs": False}], "findings": [exposed("list"), stolen("list")]},
    }


def test_several_sources_become_one_finding_per_kind():
    data = results()
    findings = [f for f in compile_findings(data) if f["category"] == "Data Breaches"]
    assert [f.get("risk_key") for f in findings] == ["breaches.past_breach", EXPOSED, STOLEN]
    text = findings[1]["finding"]
    assert ("Have I Been Pwned: 12 addresses; LeakCheck: 15 accounts, 9 with a password; "
            "XposedOrNot: 7 addresses; your address list: 3 of 2 addresses") in text
    assert findings[1]["severity"] == "MEDIUM" and findings[2]["severity"] == "HIGH"
    assert "(Have I Been Pwned: 2; LeakCheck: 1; your address list: 1)" in findings[2]["finding"]
    assert calculate_risk_score(findings) == 10 + 10 + 25            # each kind is paid for once


def test_a_single_source_is_left_as_it_is():
    data = results()
    for section in ("leaked_credentials", "exposed_accounts", "email_exposure"):
        data[section] = {"findings": []}
    findings = [f for f in compile_findings(data) if f.get("risk_key") in (EXPOSED, STOLEN)]
    assert [f["finding"] for f in findings] == ["hibp", "hibp"]


def test_sources_with_nothing_found_are_not_named():
    data = {"breaches": {"exposed_accounts": 0}, "leaked_credentials": {"accounts": 4, "stealer_log_accounts": []},
            "exposed_accounts": {"exposed_accounts": 2}}
    merged = merge_account_findings(data, [exposed("a"), exposed("b"), stolen("only one")])
    assert len(merged) == 2 and "Have I Been Pwned" not in merged[0]["finding"]
    assert "LeakCheck: 4 accounts; XposedOrNot: 2 addresses" in merged[0]["finding"]
    assert merged[1]["finding"] == "only one"
