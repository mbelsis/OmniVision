import pytest

from omnivision.config import RISK_WEIGHTS, Settings, get_weight
from omnivision.findings import calculate_risk_score, group_by_severity, make_finding, risk_level


def test_config_module_imports_and_has_no_placeholder_keys():
    settings = Settings.from_env({})
    assert settings.shodan_api_key == ""
    assert settings.abuseipdb_api_key == ""
    assert settings.otx_api_key == ""


def test_settings_read_environment():
    settings = Settings.from_env({"SHODAN_API_KEY": "s", "CENSYS_API_TOKEN": "tok"})
    assert (settings.shodan_api_key, settings.censys_api_token) == ("s", "tok")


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


# --- overall level and duplicate scanner alerts -------------------------------

def test_level_is_held_to_one_step_above_the_worst_scored_finding():
    from omnivision.findings import overall_risk_level

    def findings(*severities):
        return [make_finding(sev, "X", "f", "dns_security.no_spf") for sev in severities]

    assert overall_risk_level(127, findings("MEDIUM", "LOW")) == "HIGH"       # was CRITICAL
    assert overall_risk_level(127, findings("LOW", "LOW")) == "MEDIUM"
    assert overall_risk_level(127, findings("HIGH")) == "CRITICAL"
    assert overall_risk_level(127, findings("CRITICAL")) == "CRITICAL"
    assert overall_risk_level(50, findings("CRITICAL")) == "MEDIUM"           # a cap, never a boost
    assert overall_risk_level(5, findings("MEDIUM")) == "INFO"
    # Unscored findings do not raise the ceiling.
    assert overall_risk_level(127, findings("LOW") + [make_finding("CRITICAL", "X", "note")]) == "MEDIUM"
    assert overall_risk_level(127, []) == "CRITICAL" and overall_risk_level(0, []) == "INFO"


def test_scanner_alerts_that_repeat_a_builtin_finding_are_not_scored():
    from omnivision.findings import DUPLICATE_NOTE, unscore_duplicate_tool_findings

    zap = "Web Vulnerability (OWASP ZAP)"
    findings = [
        make_finding("MEDIUM", "HTTP Security Headers", "HSTS not enabled", "http_headers.no_hsts"),
        make_finding("LOW", "Web Security", "No Content-Security-Policy header", "web_security.no_csp"),
        make_finding("LOW", zap, "Strict-Transport-Security Header Not Set (4 instances)", "external_tools.low"),
        make_finding("MEDIUM", zap, "Content Security Policy (CSP) Header Not Set", "external_tools.medium"),
        make_finding("MEDIUM", zap, "CSP: script-src unsafe-eval (4 instances)", "external_tools.medium"),
        make_finding("LOW", zap, "X-Content-Type-Options Header Missing", "external_tools.low"),
        make_finding("INFO", zap, "Modern Web Application"),
    ]
    result = unscore_duplicate_tool_findings(findings)
    scored = [f["finding"] for f in result if "risk_key" in f]
    assert scored == ["HSTS not enabled", "No Content-Security-Policy header",
                      "CSP: script-src unsafe-eval (4 instances)",       # a different problem: still counted
                      "X-Content-Type-Options Header Missing"]           # no built-in finding for it here
    assert result[2]["finding"].endswith(DUPLICATE_NOTE) and result[3]["finding"].endswith(DUPLICATE_NOTE)
    assert len(result) == len(findings) and "risk_key" in findings[2]      # input is not modified
