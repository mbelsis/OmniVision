import json

import pytest

from omnivision import __version__, cli
from omnivision.config import Settings
from omnivision.findings import make_finding
from omnivision.targets import InvalidTarget

RESULTS = {
    "target": "example.com", "target_type": "domain", "scan_time": "2026-06-15 10:00:00", "notes": [],
    "ips": [], "ip_results": {}, "risk_score": 20, "risk_level": "LOW",
    "findings": [make_finding("HIGH", "Email Security", "No SPF record found", "dns_security.no_spf")],
}


@pytest.fixture
def fake_scan(monkeypatch):
    seen = {}

    def install(result=RESULTS):
        async def fake(target, settings):
            seen["target"], seen["settings"] = target, settings
            if isinstance(result, BaseException):
                raise result
            return result

        monkeypatch.setattr(cli, "analyze_target", fake)
        return seen

    return install


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    for name in ("SHODAN_API_KEY", "ABUSEIPDB_API_KEY", "OTX_API_KEY", "CENSYS_API_TOKEN"):
        monkeypatch.delenv(name, raising=False)


def test_parser_defaults():
    args = cli.build_parser().parse_args(["example.com"])
    assert (args.days, args.max_hosts, args.output, args.parallel, args.verbose) == (30, 256, "text", 1, 0)
    assert args.no_progress is False and args.output_dir == "."


def test_parser_rejects_unknown_output_and_missing_target(capsys):
    with pytest.raises(SystemExit) as error:
        cli.build_parser().parse_args(["example.com", "--output", "pdf"])
    assert error.value.code == 2
    with pytest.raises(SystemExit):
        cli.build_parser().parse_args([])


def test_version_flag(capsys):
    with pytest.raises(SystemExit) as error:
        cli.main(["--version"])
    assert error.value.code == 0 and __version__ in capsys.readouterr().out


def test_build_settings_precedence_and_clamping():
    parser = cli.build_parser()
    env = {"SHODAN_API_KEY": "env-shodan", "OTX_API_KEY": "env-otx"}
    args = parser.parse_args(["example.com", "--shodan-key", "cli-shodan", "--parallel", "9",
                              "--days", "60", "--max-hosts", "10", "--no-progress", "--nmap-timeout", "30"])
    settings = cli.build_settings(args, env)
    assert settings.shodan_api_key == "cli-shodan"      # CLI beats environment
    assert settings.otx_api_key == "env-otx"            # environment used when no flag
    assert settings.abuseipdb_api_key == ""
    assert settings.parallel_factor == 5
    assert (settings.typosquat_days, settings.max_hosts, settings.show_progress, settings.nmap_timeout) == (60, 10, False, 30)

    assert cli.build_settings(parser.parse_args(["x.com", "--parallel", "-3"]), {}).parallel_factor == 1


def test_prompt_only_asks_for_missing_keys():
    asked = []

    def ask(prompt):
        asked.append(prompt)
        return "  typed  "

    settings = Settings(shodan_api_key="have", censys_api_token="tok")
    cli.prompt_for_api_keys(settings, ask)
    assert len(asked) == 9 and "AbuseIPDB" in asked[0] and "OTX" in asked[1] and "VirusTotal" in asked[2]
    assert settings.shodan_api_key == "have" and settings.abuseipdb_api_key == "typed"


def test_prompt_asks_for_every_missing_key_once():
    asked = []
    settings = Settings()
    cli.prompt_for_api_keys(settings, lambda prompt: asked.append(prompt) or "")
    assert len(asked) == 11 and any("Censys personal access token" in prompt for prompt in asked)


def test_legacy_censys_credentials_trigger_a_warning(caplog):
    args = cli.build_parser().parse_args(["example.com"])
    with caplog.at_level("WARNING"):
        settings = cli.build_settings(args, {"CENSYS_API_ID": "id", "CENSYS_API_SECRET": "secret"})
    assert settings.censys_api_token == "" and "no longer work" in caplog.text
    caplog.clear()
    with caplog.at_level("WARNING"):
        assert cli.build_settings(args, {"CENSYS_API_TOKEN": "censys_x"}).censys_api_token == "censys_x"
    assert caplog.text == ""


def test_main_text_output(fake_scan, tmp_path, capsys):
    seen = fake_scan()
    code = cli.main(["example.com", "--no-progress", "--output-dir", str(tmp_path), "--shodan-key", "K"])
    out = capsys.readouterr().out
    assert code == 0
    assert seen["target"] == "example.com" and seen["settings"].shodan_api_key == "K"
    assert "EXTERNAL RECONNAISSANCE REPORT FOR example.com" in out and "Results saved to:" in out
    files = sorted(p.name for p in tmp_path.iterdir())
    assert len(files) == 2 and files[0].endswith(".json") and files[1].endswith(".txt")
    assert json.loads((tmp_path / files[0]).read_text())["risk_level"] == "LOW"


def test_main_all_formats_prints_summary_not_report(fake_scan, tmp_path, capsys):
    fake_scan()
    assert cli.main(["example.com", "-o", "all", "--output-dir", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert "Analysis complete. Risk level: LOW" in out and "Found 1 findings." in out
    assert "EXTERNAL RECONNAISSANCE REPORT" not in out
    assert len(list(tmp_path.iterdir())) == 4


def test_main_invalid_target_exit_code(fake_scan, tmp_path, capsys):
    fake_scan(InvalidTarget("Not a valid domain, IP address or subnet: !!"))
    assert cli.main(["!!", "--output-dir", str(tmp_path)]) == 2
    assert "Not a valid domain" in capsys.readouterr().err
    assert list(tmp_path.iterdir()) == []


def test_main_scan_failure_exit_code(fake_scan, tmp_path, capsys):
    # A failed scan used to exit 0.
    fake_scan(RuntimeError("network is down"))
    assert cli.main(["example.com", "--output-dir", str(tmp_path)]) == 1
    assert "network is down" in capsys.readouterr().err


def test_main_keyboard_interrupt(fake_scan, tmp_path, capsys):
    fake_scan(KeyboardInterrupt())
    assert cli.main(["example.com", "--output-dir", str(tmp_path)]) == 130
    assert "cancelled" in capsys.readouterr().err


def test_main_unwritable_output_dir(fake_scan, tmp_path, capsys):
    fake_scan()
    blocker = tmp_path / "file"
    blocker.write_text("x")
    assert cli.main(["example.com", "--output-dir", str(blocker / "sub")]) == 1
    assert "Error saving report" in capsys.readouterr().err


@pytest.mark.parametrize("flags", [["--max-hosts", "0"], ["--days", "0"], ["--nmap-timeout", "0"]])
def test_main_rejects_out_of_range_values(fake_scan, flags):
    seen = fake_scan()
    with pytest.raises(SystemExit) as error:
        cli.main(["example.com", *flags])
    assert error.value.code == 2 and seen == {}


def test_main_end_to_end_invalid_target_without_stubbing(tmp_path, capsys):
    assert cli.main(["exa$mple.com", "--no-progress", "--output-dir", str(tmp_path)]) == 2
    assert list(tmp_path.iterdir()) == []


def test_company_and_hibp_key_reach_the_settings():
    args = cli.build_parser().parse_args(["example.com", "--company", " Example Ltd "])
    settings = cli.build_settings(args, {"HIBP_API_KEY": "abc"})
    assert (settings.company, settings.hibp_api_key) == ("Example Ltd", "abc")
    args = cli.build_parser().parse_args(["example.com", "--hibp-key", "flag"])
    assert cli.build_settings(args, {"HIBP_API_KEY": "abc"}).hibp_api_key == "flag"


def test_scan_subdomains_flag():
    args = cli.build_parser().parse_args(["example.com", "--scan-subdomains"])
    assert cli.build_settings(args, {}).scan_subdomain_hosts is True
    assert cli.build_settings(cli.build_parser().parse_args(["example.com"]), {}).scan_subdomain_hosts is False
