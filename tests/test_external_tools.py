import json
import os

import pytest

from conftest import run
from omnivision.checks import external_tools as tools

NUCLEI = "\n".join([
    json.dumps({"template-id": "git-config", "info": {"name": "Git Config Exposure", "severity": "medium"},
                "matched-at": "https://example.com/.git/config"}),
    "[INF] not json",
    json.dumps({"template-id": "cve-2021-41773", "info": {"name": "Apache Path Traversal", "severity": "critical"},
                "matched-at": "https://example.com/cgi-bin/"}),
    json.dumps({"template-id": "tech-detect", "info": {"name": "Tech Detect", "severity": "info"}, "host": "example.com"}),
    "{broken json",
])
NIKTO = json.dumps([{"host": "example.com", "port": "443", "vulnerabilities": [
    {"id": "999103", "method": "GET", "url": "/", "msg": "The X-Content-Type-Options header is not set."},
    {"id": "000001", "method": "GET", "url": "/admin/", "msg": "Admin login page found."},
    {"id": "000002", "msg": "  "},
]}])
ZAP = json.dumps({"site": [{"@name": "https://example.com", "alerts": [
    {"pluginid": "40012", "name": "Cross Site Scripting (Reflected)", "riskcode": "3", "count": "2"},
    {"pluginid": "10038", "name": "Content Security Policy (CSP) Header Not Set", "riskcode": "2", "count": "5"},
    {"pluginid": "10096", "name": "Timestamp Disclosure", "riskcode": "0", "count": "1"},
]}]})
TESTSSL = json.dumps([
    {"id": "TLS1", "severity": "LOW", "finding": "offered (deprecated)"},
    {"id": "heartbleed", "severity": "OK", "finding": "not vulnerable"},
    {"id": "BEAST", "severity": "MEDIUM", "finding": "VULNERABLE"},
    {"id": "cert_chain", "severity": "CRITICAL", "finding": "expired"},
    {"id": "scanTime", "severity": "INFO", "finding": "42"},
])


def keys(findings):
    return [f.get("risk_key") for f in findings]


def test_parse_nuclei():
    issues = tools.parse_nuclei(NUCLEI)
    assert [(i["id"], i["severity"]) for i in issues] == [
        ("git-config", "medium"), ("cve-2021-41773", "critical"), ("tech-detect", "info")]
    assert issues[2]["location"] == "example.com"
    assert tools.parse_nuclei("") == []


def test_parse_nikto():
    issues = tools.parse_nikto(NIKTO)
    assert [i["id"] for i in issues] == ["999103", "000001"] and all(i["severity"] == "low" for i in issues)
    assert tools.parse_nikto("not json") == [] and tools.parse_nikto(json.dumps({"vulnerabilities": []})) == []


def test_parse_zap():
    assert [(i["title"], i["severity"]) for i in tools.parse_zap(ZAP)] == [
        ("Cross Site Scripting (Reflected)", "high"),
        ("Content Security Policy (CSP) Header Not Set", "medium"),
        ("Timestamp Disclosure", "info")]
    assert tools.parse_zap("{}") == [] and tools.parse_zap("garbage") == []


def test_parse_testssl_flat_and_pretty_layouts():
    assert [(i["id"], i["severity"]) for i in tools.parse_testssl(TESTSSL)] == [
        ("TLS1", "low"), ("BEAST", "medium"), ("cert_chain", "critical")]
    pretty = json.dumps({"scanResult": [{"targetHost": "example.com", "protocols": [
        {"id": "SSLv3", "severity": "HIGH", "finding": "offered"}], "ciphers": []}]})
    assert [(i["id"], i["severity"]) for i in tools.parse_testssl(pretty)] == [("SSLv3", "high")]
    assert tools.parse_testssl("nope") == []


def test_findings_are_sorted_deduplicated_scored_and_capped():
    issues = tools.parse_nuclei(NUCLEI) * 2
    findings = tools.issues_to_findings("nuclei", issues)
    assert [f["severity"] for f in findings] == ["CRITICAL", "MEDIUM", "INFO"]
    assert keys(findings) == ["external_tools.critical", "external_tools.medium", None]
    assert findings[0]["category"] == "Web Vulnerability (Nuclei)"

    many = [{"id": i, "title": f"issue {i}", "severity": "low", "location": None} for i in range(100)]
    assert len(tools.issues_to_findings("nikto", many)) == tools.MAX_FINDINGS_PER_TOOL
    assert tools.issues_to_findings("testssl", tools.parse_testssl(TESTSSL))[0]["category"] == "SSL Configuration"


def fake_runner(code=0, stdout="", stderr="", write=None):
    calls = []

    async def runner(command, timeout):
        calls.append((list(command), timeout))
        if write is not None:
            name, content = write
            mount = next(arg for arg in command if arg.endswith((":/out", ":/zap/wrk:rw")))
            with open(os.path.join(mount.split(":")[0], name), "w") as handle:
                handle.write(content)
        return code, stdout, stderr

    runner.calls = calls
    return runner


def test_unknown_tool_and_missing_docker(monkeypatch):
    assert "unknown tool" in run(tools.run_tool("nessus", "https://example.com"))["error"]
    monkeypatch.setattr(tools, "find_docker", lambda: None)
    result = run(tools.run_tool("nuclei", "https://example.com"))
    assert result["error"] == "nuclei: Docker is not installed" and result["findings"] == []


def test_run_nuclei_builds_command_and_parses_stdout():
    runner = fake_runner(stdout=NUCLEI)
    result = run(tools.run_tool("nuclei", "https://example.com", 120, docker="/usr/bin/docker", runner=runner))
    command, timeout = runner.calls[0]
    assert command[:3] == ["/usr/bin/docker", "run", "--rm"] and timeout == 120
    assert tools.IMAGES["nuclei"] in command and command[command.index("-u") + 1] == "https://example.com"
    assert len(result["issues"]) == 3 and "1 critical" in result["report"]["lines"][0]


def test_target_is_passed_as_one_argument_never_through_a_shell():
    hostile = "https://example.com/;rm -rf /"
    runner = fake_runner(stdout="")
    run(tools.run_tool("nuclei", hostile, docker="docker", runner=runner))
    assert hostile in runner.calls[0][0]


@pytest.mark.parametrize(
    "tool, filename, content, code, expected",
    [("nikto", "nikto.json", NIKTO, 1, 2), ("zap", "zap.json", ZAP, 2, 3), ("testssl", "testssl.json", TESTSSL, 3, 3)],
)
def test_file_based_tools_read_their_report_and_clean_up(tool, filename, content, code, expected):
    runner = fake_runner(code=code, write=(filename, content))
    result = run(tools.run_tool(tool, "https://example.com", docker="docker", runner=runner))
    assert "error" not in result and len(result["issues"]) == expected
    mount = next(arg for arg in runner.calls[0][0] if ":/" in arg and arg.startswith("/"))
    assert not os.path.exists(mount.split(":")[0])


def test_tool_failures_are_reported():
    timed_out = fake_runner(code=None, stderr="timed out after 5 seconds")
    assert "timed out" in run(tools.run_tool("nuclei", "u", docker="docker", runner=timed_out))["error"]
    no_report = fake_runner(code=125, stderr="Unable to find image")
    result = run(tools.run_tool("zap", "u", docker="docker", runner=no_report))
    assert "Unable to find image" in result["error"] and result["findings"] == []
    crashed = fake_runner(code=2, stdout="", stderr="fatal: bad flag")
    assert "bad flag" in run(tools.run_tool("nuclei", "u", docker="docker", runner=crashed))["error"]


def test_run_command_real_process_and_timeout():
    import sys

    code, out, _ = run(tools.run_command([sys.executable, "-c", "print('hi')"], 20))
    assert code == 0 and out.strip() == "hi"
    code, _, err = run(tools.run_command([sys.executable, "-c", "import time; time.sleep(30)"], 0.2))
    assert code is None and "timed out" in err
    code, _, err = run(tools.run_command(["/nonexistent/binary"], 5))
    assert code is None and "could not start" in err


def test_testssl_per_cipher_rows_are_dropped():
    rows = json.dumps([{"id": "cipherlist_aNULL", "severity": "CRITICAL", "finding": "offered"},
                       {"id": "cipher-tls1_xc019", "severity": "CRITICAL", "finding": "TLSv1 xc019 AECDH-AES256-SHA"}])
    assert [i["id"] for i in tools.parse_testssl(rows)] == ["cipherlist_aNULL"]


def test_nuclei_keeps_templates_in_a_named_volume():
    runner = fake_runner(stdout="")
    run(tools.run_tool("nuclei", "https://example.com", docker="docker", runner=runner))
    command = runner.calls[0][0]
    assert f"{tools.NUCLEI_VOLUME}:/root" in command and "-disable-update-check" not in command
