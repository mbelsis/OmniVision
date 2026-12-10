import asyncio

import pytest

from conftest import run
from omnivision.checks import nmap
from omnivision.checks.nmap import parse_nmap_xml, run_nmap

XML = """<?xml version="1.0"?>
<nmaprun scanner="nmap">
 <host>
  <address addr="203.0.113.10" addrtype="ipv4"/>
  <ports>
   <port protocol="tcp" portid="443">
    <state state="open" reason="syn-ack"/>
    <service name="http" product="nginx" version="1.18.0" tunnel="ssl"/>
    <script id="ssl-enum-ciphers" output="...">
     <table key="TLSv1.0"/><table key="TLSv1.2"/>
     <elem key="least strength">C</elem>
    </script>
   </port>
   <port protocol="tcp" portid="22">
    <state state="open" reason="syn-ack"/>
    <service name="ssh" product="OpenSSH" version="8.2p1" extrainfo="protocol 2.0"/>
   </port>
   <port protocol="tcp" portid="3389"><state state="filtered" reason="no-response"/><service name="ms-wbt-server"/></port>
   <port protocol="tcp" portid="445"><state state="closed" reason="reset"/><service name="microsoft-ds"/></port>
   <port protocol="tcp" portid="8080"><state state="open" reason="syn-ack"/></port>
  </ports>
 </host>
</nmaprun>"""


def test_only_open_ports_are_returned_sorted():
    # Filtered and closed ports used to be reported as exposed services.
    services = parse_nmap_xml(XML)
    assert [s["port"] for s in services] == [22, 443, 8080]
    assert all(isinstance(s["port"], int) and s["state"] == "open" for s in services)


def test_service_descriptions():
    by_port = {s["port"]: s for s in parse_nmap_xml(XML)}
    assert by_port[22]["service"] == "ssh OpenSSH 8.2p1 protocol 2.0"
    assert by_port[443]["service"] == "ssl/http nginx 1.18.0"
    assert by_port[8080]["service"] == "unknown"
    assert by_port[22]["protocol"] == "tcp"


def test_ssl_enum_ciphers_details():
    by_port = {s["port"]: s for s in parse_nmap_xml(XML)}
    assert by_port[443]["tls_least_strength"] == "C"
    assert by_port[443]["tls_protocols"] == ["TLSv1.0", "TLSv1.2"]
    assert "tls_least_strength" not in by_port[22]


def test_empty_scan_and_bad_xml():
    assert parse_nmap_xml("<nmaprun><host><ports/></host></nmaprun>") == []
    with pytest.raises(ValueError):
        parse_nmap_xml("Starting Nmap 7.94 ... not xml")


def test_run_nmap_not_installed(monkeypatch):
    monkeypatch.setattr(nmap, "find_nmap", lambda: None)
    result = run(run_nmap("203.0.113.10"))
    assert result == {"error": "Nmap not installed", "services": []}


class FakeProcess:
    def __init__(self, stdout=b"", stderr=b"", returncode=0, hang=False):
        self._stdout, self._stderr, self.returncode, self._hang = stdout, stderr, returncode, hang
        self.killed = self.waited = False

    async def communicate(self):
        if self._hang:
            await asyncio.sleep(60)
        return self._stdout, self._stderr

    def kill(self):
        self.killed = True

    async def wait(self):
        self.waited = True
        return -9


def patch_exec(monkeypatch, process):
    captured = {}

    async def fake_exec(*command, **kwargs):
        captured["command"] = list(command)
        return process

    monkeypatch.setattr(nmap.asyncio, "create_subprocess_exec", fake_exec)
    return captured


def test_run_nmap_success_requests_xml_and_passes_target_last(monkeypatch):
    captured = patch_exec(monkeypatch, FakeProcess(stdout=XML.encode()))
    result = run(run_nmap("203.0.113.10", ["-Pn", "-sV"], executable="/usr/bin/nmap"))
    assert captured["command"] == ["/usr/bin/nmap", "-Pn", "-sV", "-oX", "-", "203.0.113.10"]
    assert [s["port"] for s in result["services"]] == [22, 443, 8080]
    assert "error" not in result


def test_run_nmap_timeout_kills_and_reaps_the_process(monkeypatch):
    process = FakeProcess(hang=True)
    patch_exec(monkeypatch, process)
    result = run(run_nmap("203.0.113.10", timeout=0.01, executable="/usr/bin/nmap"))
    assert "timed out" in result["error"] and result["services"] == []
    assert process.killed and process.waited


def test_run_nmap_nonzero_exit(monkeypatch):
    patch_exec(monkeypatch, FakeProcess(stderr=b"You requested a scan type which requires root", returncode=1))
    result = run(run_nmap("203.0.113.10", executable="/usr/bin/nmap"))
    assert "requires root" in result["error"]


def test_run_nmap_unparseable_output(monkeypatch):
    patch_exec(monkeypatch, FakeProcess(stdout=b"garbage"))
    assert "Could not parse" in run(run_nmap("203.0.113.10", executable="/usr/bin/nmap"))["error"]


def test_run_nmap_cannot_start(monkeypatch):
    async def fake_exec(*command, **kwargs):
        raise PermissionError("denied")

    monkeypatch.setattr(nmap.asyncio, "create_subprocess_exec", fake_exec)
    assert "Could not start nmap" in run(run_nmap("203.0.113.10", executable="/usr/bin/nmap"))["error"]


def test_run_nmap_retries_without_scripts_when_the_script_engine_fails(monkeypatch):
    commands = []
    processes = [FakeProcess(stderr=b"Unexpected error in NSE_TYPE_READ callback.", returncode=1),
                 FakeProcess(stdout=XML.encode())]

    async def fake_exec(*command, **kwargs):
        commands.append(list(command))
        return processes[len(commands) - 1]

    monkeypatch.setattr(nmap.asyncio, "create_subprocess_exec", fake_exec)
    result = run(run_nmap("203.0.113.10", ["-Pn", "-sV", "--script=ssl-enum-ciphers"], executable="/usr/bin/nmap"))
    assert commands[1] == ["/usr/bin/nmap", "-Pn", "-sV", "-oX", "-", "203.0.113.10"]
    assert "error" not in result and len(result["services"]) == 3 and "scripts failed" in result["note"]


def test_run_nmap_falls_back_to_a_plain_port_scan_when_service_detection_also_fails(monkeypatch):
    commands = []
    failure = FakeProcess(stderr=b"Unexpected error in NSE_TYPE_READ callback.", returncode=1)
    processes = [failure, FakeProcess(stderr=b"Unexpected error in NSE_TYPE_READ callback.", returncode=1),
                 FakeProcess(stdout=XML.encode())]

    async def fake_exec(*command, **kwargs):
        commands.append(list(command))
        return processes[len(commands) - 1]

    monkeypatch.setattr(nmap.asyncio, "create_subprocess_exec", fake_exec)
    result = run(run_nmap("203.0.113.10", ["-Pn", "-sV", "--script=ssl-enum-ciphers"], executable="/usr/bin/nmap"))
    assert commands[2] == ["/usr/bin/nmap", "-Pn", "-oX", "-", "203.0.113.10"]
    assert "error" not in result and len(result["services"]) == 3 and "only open ports" in result["note"]
