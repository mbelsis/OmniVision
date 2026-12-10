import pytest

from omnivision.config import RISK_WEIGHTS, Settings, get_weight
from omnivision.findings import calculate_risk_score, group_by_severity, make_finding, risk_level


def test_config_module_imports_and_has_no_placeholder_keys():
    settings = Settings.from_env({})
    assert settings.shodan_api_key == ""
    assert settings.abuseipdb_api_key == ""
    assert settings.otx_api_key == ""


def test_settings_read_environment():
    settings = Settings.from_env({"SHODAN_API_KEY": "s", "CENSYS_API_ID": "id", "CENSYS_API_SECRET": "sec"})
    assert (settings.shodan_api_key, settings.censys_api_id, settings.censys_api_secret) == ("s", "id", "sec")


def test_overrides_beat_environment_but_empty_overrides_do_not():
    env = {"SHODAN_API_KEY": "from-env", "OTX_API_KEY": "otx-env"}
    settings = Settings.from_env(env, shodan_api_key="from-cli", otx_api_key="")
    assert settings.shodan_api_key == "from-cli"
    assert settings.otx_api_key == "otx-env"


def test_settings_do_not_share_nmap_args():
    first, second = Settings(), Settings()
    first.nmap_args.append("-p-")
    assert "-p-" not in second.nmap_args


@pytest.mark.parametrize(
    "key, expected",
    [
        ("ssl_expired", 25),
        ("exposed_services", 20),
        ("dns_security.no_spf", 20),
        ("dns_security.single_nameserver", 10),
        ("cloud_exposure.public_storage", 25),
        ("dns_security", 0),          # a group, not a weight
        ("dns_security.nope", 0),
        ("critical_services", 0),     # the key the old code used by mistake
        ("ssl_expired.child", 0),
        ("", 0),
    ],
)
def test_get_weight(key, expected):
    assert get_weight(key) == expected


def test_every_weight_is_a_positive_number():
    def walk(node):
        for value in node.values():
            if isinstance(value, dict):
                yield from walk(value)
            else:
                yield value

    weights = list(walk(RISK_WEIGHTS))
    assert weights and all(isinstance(w, (int, float)) and w > 0 for w in weights)


def test_make_finding_normalizes_and_validates_severity():
    finding = make_finding("high", "Cat", "text", "ssl_expired")
    assert finding == {"severity": "HIGH", "category": "Cat", "finding": "text", "risk_key": "ssl_expired"}
    assert "risk_key" not in make_finding("INFO", "Cat", "text")
    with pytest.raises(ValueError):
        make_finding("SEVERE", "Cat", "text")


def test_risk_score_sums_weights_and_ignores_unscored_findings():
    findings = [
        make_finding("HIGH", "Email Security", "No SPF", "dns_security.no_spf"),
        make_finding("HIGH", "Email Security", "No DMARC", "dns_security.no_dmarc"),
        make_finding("MEDIUM", "Exposed Services", "SSH", "exposed_services"),
        make_finding("INFO", "Other", "note"),
        {"severity": "LOW", "category": "x", "finding": "unknown key", "risk_key": "does.not.exist"},
    ]
    assert calculate_risk_score(findings) == 60
    assert calculate_risk_score([]) == 0


def test_risk_score_accepts_custom_weights():
    findings = [make_finding("LOW", "c", "f", "a.b")]
    assert calculate_risk_score(findings, {"a": {"b": 7.5}}) == 7.5


@pytest.mark.parametrize(
    "score, level",
    [(0, "INFO"), (10, "INFO"), (11, "LOW"), (40, "LOW"), (41, "MEDIUM"),
     (70, "MEDIUM"), (71, "HIGH"), (100, "HIGH"), (101, "CRITICAL"), (5000, "CRITICAL")],
)
def test_risk_level_thresholds(score, level):
    assert risk_level(score) == level


def test_group_by_severity_handles_unknown_and_critical():
    groups = group_by_severity(
        [{"severity": "CRITICAL"}, {"severity": "weird"}, {"severity": "low"}, {}]
    )
    assert list(groups) == ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    assert len(groups["CRITICAL"]) == 1
    assert len(groups["LOW"]) == 1
    assert len(groups["INFO"]) == 2
