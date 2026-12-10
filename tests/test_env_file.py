import os

import pytest

from omnivision import cli
from omnivision.config import ENV_KEYS, env_file_is_exposed, read_env_file


def write(tmp_path, text, name=".env", mode=0o600):
    path = tmp_path / name
    path.write_text(text)
    path.chmod(mode)
    return str(path)


def args_for(*argv):
    return cli.build_parser().parse_args(["example.com", *argv])


@pytest.fixture
def clean_env(monkeypatch):
    for name in ENV_KEYS:
        monkeypatch.delenv(name, raising=False)


def test_read_env_file_formats(tmp_path):
    path = write(tmp_path, """
# comment
SHODAN_API_KEY=abc123
export VIRUSTOTAL_API_KEY = "quoted value"
OTX_API_KEY='single'
ABUSEIPDB_API_KEY=key # trailing comment
CENSYS_API_TOKEN=
not a setting
PATH=/should/be/ignored
UNKNOWN_KEY=ignored
""")
    assert read_env_file(path) == {"SHODAN_API_KEY": "abc123", "VIRUSTOTAL_API_KEY": "quoted value",
                                   "OTX_API_KEY": "single", "ABUSEIPDB_API_KEY": "key"}


def test_reading_a_key_file_does_not_touch_the_process_environment(tmp_path, clean_env):
    path = write(tmp_path, "SHODAN_API_KEY=abc\n")
    cli.build_settings(args_for("--env-file", path))
    assert "SHODAN_API_KEY" not in os.environ


def test_precedence_is_file_then_environment_then_flag(tmp_path, clean_env, monkeypatch):
    path = write(tmp_path, "SHODAN_API_KEY=from-file\nOTX_API_KEY=from-file\nVIRUSTOTAL_API_KEY=from-file\n")
    monkeypatch.setenv("OTX_API_KEY", "from-env")
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "from-env")
    settings = cli.build_settings(args_for("--env-file", path, "--virustotal-key", "from-flag"))
    assert (settings.shodan_api_key, settings.otx_api_key, settings.virustotal_api_key) == (
        "from-file", "from-env", "from-flag")


def test_default_locations_first_existing_file_wins(tmp_path, clean_env):
    local = write(tmp_path, "SHODAN_API_KEY=local\n", "local.env")
    home = write(tmp_path, "SHODAN_API_KEY=home\nOTX_API_KEY=home\n", "home.env")
    missing = str(tmp_path / "missing.env")
    assert cli.build_settings(args_for(), key_file_candidates=[local, home]).shodan_api_key == "local"
    settings = cli.build_settings(args_for(), key_file_candidates=[missing, home])
    assert (settings.shodan_api_key, settings.otx_api_key) == ("home", "home")
    assert cli.build_settings(args_for(), key_file_candidates=[missing]).shodan_api_key == ""


def test_explicit_env_dict_never_reads_a_file(tmp_path):
    path = write(tmp_path, "SHODAN_API_KEY=from-file\n")
    assert cli.build_settings(args_for("--env-file", path), {}).shodan_api_key == ""


def test_missing_explicit_file_is_a_usage_error(tmp_path, clean_env):
    with pytest.raises(SystemExit) as error:
        cli.main(["example.com", "--env-file", str(tmp_path / "nope.env")])
    assert error.value.code == 2


@pytest.mark.skipif(os.name != "posix", reason="POSIX file permissions")
def test_world_readable_key_file_triggers_a_warning(tmp_path, clean_env, caplog):
    path = write(tmp_path, "SHODAN_API_KEY=abc\n", mode=0o644)
    assert env_file_is_exposed(path)
    with caplog.at_level("WARNING"):
        cli.load_key_file(path)
    assert "chmod 600" in caplog.text and "abc" not in caplog.text
    private = write(tmp_path, "SHODAN_API_KEY=abc\n", "private.env", mode=0o600)
    assert not env_file_is_exposed(private)


def test_key_values_are_never_logged(tmp_path, clean_env, caplog):
    path = write(tmp_path, "SHODAN_API_KEY=supersecretvalue\n")
    with caplog.at_level("DEBUG"):
        cli.load_key_file(path)
    assert "supersecretvalue" not in caplog.text and "Loaded 1 API key" in caplog.text


def test_prompt_covers_every_key():
    from omnivision.config import Settings

    asked = []
    settings = Settings(show_progress=False)
    cli.prompt_for_api_keys(settings, ask=lambda prompt: asked.append(prompt) or "x")
    assert len(asked) == 11 and settings.virustotal_api_key == "x" and settings.safebrowsing_api_key == "x"


def test_example_file_lists_every_key_and_is_empty():
    example = os.path.join(os.path.dirname(os.path.dirname(__file__)), ".env.example")
    assert read_env_file(example) == {}
    text = open(example).read()
    for name in ENV_KEYS:
        assert f"{name}=" in text
