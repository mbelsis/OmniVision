import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.resolver
import pytest

from conftest import make_lookup, run
from omnivision.checks import dns as dns_checks
from omnivision.checks.dns import LookupFailed, analyze_dmarc, analyze_spf, check_dns_security
from omnivision.findings import calculate_risk_score

GOOD = {
    ("example.com", "TXT"): ["google-site-verification=abc", "v=spf1 include:_spf.example.com -all"],
    ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=reject; rua=mailto:d@example.com"],
    ("example.com", "MX"): ["mail.example.com"],
    ("example.com", "NS"): ["ns1.example.com", "ns2.example.com"],
}


def keys(findings):
    return [f.get("risk_key") for f in findings]


def test_well_configured_domain_has_no_findings():
    result = run(check_dns_security("example.com", make_lookup(GOOD)))
    assert result["findings"] == []
    assert result["errors"] == []
    assert result["spf"]["exists"] and result["dmarc"]["exists"] and result["mx"]["exists"]
    assert result["dmarc"]["policy"] == "reject"
    assert result["ns"] == ["ns1.example.com", "ns2.example.com"]


def test_txt_records_without_spf_are_reported_as_missing_spf():
    # The old code only reported a missing SPF record when the TXT query failed.
    records = dict(GOOD)
    records[("example.com", "TXT")] = ["google-site-verification=abc"]
    result = run(check_dns_security("example.com", make_lookup(records)))
    assert keys(result["findings"]) == ["dns_security.no_spf"]
    assert result["spf"]["exists"] is False


def test_missing_everything():
    result = run(check_dns_security("example.com", make_lookup({})))
    assert keys(result["findings"]) == ["dns_security.no_spf", "dns_security.no_dmarc", None]
    assert result["findings"][2]["severity"] == "INFO"
    assert calculate_risk_score(result["findings"]) == 40


def test_lookup_failure_is_an_error_not_a_missing_record():
    records = dict(GOOD)
    records[("example.com", "TXT")] = LookupFailed("TXT lookup for example.com failed: Timeout")
    result = run(check_dns_security("example.com", make_lookup(records)))
    assert result["findings"] == []
    assert result["errors"] == ["TXT lookup for example.com failed: Timeout"]


def test_single_nameserver_is_flagged_but_subdomain_without_ns_is_not():
    one = dict(GOOD)
    one[("example.com", "NS")] = ["ns1.example.com"]
    assert keys(run(check_dns_security("example.com", make_lookup(one)))["findings"]) == [
        "dns_security.single_nameserver"
    ]
    none = dict(GOOD)
    none[("example.com", "NS")] = []
    assert run(check_dns_security("example.com", make_lookup(none)))["findings"] == []


def test_null_mx_counts_as_no_mail():
    records = dict(GOOD)
    records[("example.com", "MX")] = [""]
    result = run(check_dns_security("example.com", make_lookup(records)))
    assert result["mx"] == {"exists": False, "records": []}
    assert [f["category"] for f in result["findings"]] == ["Email Configuration"]


@pytest.mark.parametrize(
    "record, expected_key, severity",
    [
        ("v=spf1 mx -all", None, None),
        ("v=spf1 mx ~all", None, None),
        ("v=spf1 redirect=_spf.example.com", None, None),
        ("v=spf1 mx +all", "dns_security.weak_spf", "HIGH"),
        ("v=spf1 mx all", "dns_security.weak_spf", "HIGH"),
        ("v=spf1 mx ?all", "dns_security.weak_spf", "MEDIUM"),
        ("v=spf1 mx", "dns_security.weak_spf", "MEDIUM"),
        ("V=SPF1 MX -ALL", None, None),
    ],
)
def test_analyze_spf(record, expected_key, severity):
    result = analyze_spf([record])
    assert result["exists"]
    if expected_key is None:
        assert result["findings"] == []
    else:
        assert keys(result["findings"]) == [expected_key]
        assert result["findings"][0]["severity"] == severity


def test_spf_substring_elsewhere_is_not_an_spf_record():
    result = analyze_spf(["note: we publish v=spf1 soon"])
    assert not result["exists"]
    assert keys(result["findings"]) == ["dns_security.no_spf"]


def test_overall_qualifier_is_not_confused_by_mechanism_names():
    # "-all" must be a whole term: "include:firewall.example" contains "all".
    assert analyze_spf(["v=spf1 include:firewall.example.com"])["findings"][0]["risk_key"] == "dns_security.weak_spf"


def test_multiple_spf_records():
    result = analyze_spf(["v=spf1 -all", "v=spf1 mx -all"])
    assert keys(result["findings"]) == ["dns_security.weak_spf"]


@pytest.mark.parametrize(
    "record, policy, expected_key",
    [
        ("v=DMARC1; p=reject", "reject", None),
        ("v=DMARC1;p=quarantine;pct=100", "quarantine", None),
        ("v=DMARC1; p=none; rua=mailto:a@b.c", "none", "dns_security.weak_dmarc"),
        ("v=DMARC1; P = NONE", "none", "dns_security.weak_dmarc"),
        ("v=DMARC1; sp=none; p=reject", "reject", None),   # sp= must not be read as p=
        ("v=DMARC1; rua=mailto:a@b.c", None, "dns_security.weak_dmarc"),
    ],
)
def test_analyze_dmarc(record, policy, expected_key):
    result = analyze_dmarc([record])
    assert result["exists"] and result["policy"] == policy
    assert keys(result["findings"]) == ([expected_key] if expected_key else [])


def test_analyze_dmarc_missing():
    result = analyze_dmarc(["some other txt"])
    assert not result["exists"]
    assert keys(result["findings"]) == ["dns_security.no_dmarc"]


def _rdata(rdtype, text):
    return dns.rdata.from_text(dns.rdataclass.IN, rdtype, text)


def test_record_to_text_joins_split_txt_strings_and_strips_dots():
    txt = _rdata(dns.rdatatype.TXT, '"v=spf1 include:a.example " "include:b.example -all"')
    assert dns_checks._record_to_text(txt, "TXT") == "v=spf1 include:a.example include:b.example -all"
    assert dns_checks._record_to_text(_rdata(dns.rdatatype.MX, "10 mail.example.com."), "MX") == "mail.example.com"
    assert dns_checks._record_to_text(_rdata(dns.rdatatype.MX, "0 ."), "MX") == ""
    assert dns_checks._record_to_text(_rdata(dns.rdatatype.NS, "ns1.example.com."), "NS") == "ns1.example.com"


class _Resolver:
    error = None
    answer = []

    async def resolve(self, name, rdtype):
        if self.error:
            raise self.error
        return self.answer


def test_dns_lookup_maps_missing_records_to_empty_and_other_errors_to_failure(monkeypatch):
    monkeypatch.setattr(dns_checks.dns.asyncresolver, "Resolver", _Resolver)

    _Resolver.error = dns.resolver.NXDOMAIN()
    assert run(dns_checks.dns_lookup("nope.example", "TXT")) == []
    _Resolver.error = dns.resolver.NoAnswer()
    assert run(dns_checks.dns_lookup("example.com", "MX")) == []
    _Resolver.error = dns.resolver.LifetimeTimeout()
    with pytest.raises(LookupFailed):
        run(dns_checks.dns_lookup("example.com", "TXT"))
    _Resolver.error = dns.resolver.NoNameservers()
    with pytest.raises(LookupFailed):
        run(dns_checks.dns_lookup("example.com", "TXT"))

    _Resolver.error = None
    _Resolver.answer = [_rdata(dns.rdatatype.NS, "ns1.example.com.")]
    assert run(dns_checks.dns_lookup("example.com", "NS")) == ["ns1.example.com"]


def test_dns_lookup_retries_a_dropped_query(monkeypatch):
    attempts = []

    class Flaky:
        async def resolve(self, name, rdtype):
            attempts.append(name)
            if len(attempts) == 1:
                raise dns.resolver.LifetimeTimeout()
            return [_rdata(dns.rdatatype.NS, "ns1.example.com.")]

    monkeypatch.setattr(dns_checks.dns.asyncresolver, "Resolver", Flaky)
    assert run(dns_checks.dns_lookup("example.com", "NS")) == ["ns1.example.com"]
    assert len(attempts) == 2


def test_subdomain_inherits_parent_dmarc_and_nameservers():
    records = {("app.example.com", "TXT"): ["v=spf1 -all"],
               ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=reject"],
               ("example.com", "NS"): ["ns1.example.net", "ns2.example.net"]}
    result = run(check_dns_security("app.example.com", make_lookup(records)))
    assert result["dmarc"]["exists"] and result["dmarc"]["inherited_from"] == "example.com"
    assert result["ns"] == ["ns1.example.net", "ns2.example.net"]
    assert keys(result["findings"]) == [None]          # only the informational "no MX" note


def test_inherited_dmarc_uses_the_subdomain_policy():
    records = {("_dmarc.example.com", "TXT"): ["v=DMARC1; p=reject; sp=none"]}
    result = run(check_dns_security("app.example.com", make_lookup(records)))
    assert result["dmarc"]["policy"] == "none"
    assert "dns_security.weak_dmarc" in keys(result["findings"])
    own = {("_dmarc.app.example.com", "TXT"): ["v=DMARC1; p=quarantine; sp=none"], **records}
    assert run(check_dns_security("app.example.com", make_lookup(own)))["dmarc"]["policy"] == "quarantine"


def test_subdomain_with_no_dmarc_anywhere_is_still_reported():
    result = run(check_dns_security("app.example.com", make_lookup({})))
    assert "dns_security.no_dmarc" in keys(result["findings"])
