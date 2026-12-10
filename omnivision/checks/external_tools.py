"""Optional scanners run in Docker: Nuclei, Nikto, OWASP ZAP and testssl.sh.

These tools send many requests to the target and are only run when asked for.
Each runner returns ``{"tool", "issues": [...], "findings": [...]}``.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import shutil
import tempfile
from typing import Any, Awaitable, Callable, Dict, List, Optional, Sequence, Tuple

from ..findings import make_finding

logger = logging.getLogger(__name__)

IMAGES = {
    "nuclei": "projectdiscovery/nuclei:latest",
    "nikto": "ghcr.io/sullo/nikto:latest",
    "zap": "ghcr.io/zaproxy/zaproxy:stable",
    "testssl": "ghcr.io/testssl/testssl.sh:latest",
}
AVAILABLE_TOOLS = tuple(IMAGES)
NUCLEI_VOLUME = "omnivision-nuclei"
SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
MAX_FINDINGS_PER_TOOL = 40

Runner = Callable[[Sequence[str], float], Awaitable[Tuple[Optional[int], str, str]]]


def find_docker() -> Optional[str]:
    return shutil.which("docker")


async def run_command(command: Sequence[str], timeout: float) -> Tuple[Optional[int], str, str]:
    """Run a command. Returns (exit code, stdout, stderr); exit code None on timeout or failure."""
    try:
        process = await asyncio.create_subprocess_exec(
            *command, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
    except OSError as exc:
        return None, "", f"could not start {command[0]}: {exc}"
    try:
        stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        process.kill()
        await process.wait()
        return None, "", f"timed out after {int(timeout)} seconds"
    return process.returncode, stdout.decode(errors="replace"), stderr.decode(errors="replace")


def _normalize(severity: Any) -> str:
    severity = str(severity or "info").lower()
    return {"informational": "info", "warn": "low", "ok": "info", "debug": "info",
            "fatal": "high"}.get(severity, severity if severity in SEVERITY_RANK else "info")


def issues_to_findings(tool: str, issues: List[Dict]) -> List[Dict]:
    """Turn tool issues into findings, most severe first, one per distinct issue."""
    label = {"nuclei": "Nuclei", "nikto": "Nikto", "zap": "OWASP ZAP", "testssl": "testssl.sh"}[tool]
    unique: Dict[str, Dict] = {}
    for issue in issues:
        key = f"{issue.get('id')}|{issue.get('title')}"
        if key not in unique:
            unique[key] = issue
    ordered = sorted(unique.values(), key=lambda i: -SEVERITY_RANK[i["severity"]])
    findings = []
    for issue in ordered[:MAX_FINDINGS_PER_TOOL]:
        severity = issue["severity"]
        location = f" ({issue['location']})" if issue.get("location") else ""
        findings.append(make_finding(
            severity.upper(), f"Web Vulnerability ({label})" if tool != "testssl" else "SSL Configuration",
            f"{issue['title']}{location}",
            f"external_tools.{severity}" if severity != "info" else None))
    return findings


# --- parsers ----------------------------------------------------------------

def parse_nuclei(output: str) -> List[Dict]:
    issues = []
    for line in output.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            item = json.loads(line)
        except ValueError:
            continue
        info = item.get("info") or {}
        issues.append({
            "id": item.get("template-id") or item.get("templateID"),
            "title": info.get("name") or item.get("template-id") or "Nuclei match",
            "severity": _normalize(info.get("severity")),
            "location": item.get("matched-at") or item.get("host"),
        })
    return issues


def parse_nikto(text: str) -> List[Dict]:
    try:
        data = json.loads(text)
    except ValueError:
        return []
    hosts = data if isinstance(data, list) else [data]
    issues = []
    for host in hosts:
        if not isinstance(host, dict):
            continue
        for vuln in host.get("vulnerabilities") or []:
            message = str(vuln.get("msg") or "").strip()
            if not message:
                continue
            issues.append({
                "id": vuln.get("id"),
                "title": message,
                # Nikto does not rate its findings; treat them as low until reviewed.
                "severity": "low",
                "location": vuln.get("url"),
            })
    return issues


_ZAP_RISK = {"3": "high", "2": "medium", "1": "low", "0": "info"}


def parse_zap(text: str) -> List[Dict]:
    try:
        data = json.loads(text)
    except ValueError:
        return []
    issues = []
    for site in data.get("site") or []:
        for alert in site.get("alerts") or []:
            issues.append({
                "id": alert.get("pluginid") or alert.get("alertRef"),
                "title": alert.get("name") or alert.get("alert") or "ZAP alert",
                "severity": _ZAP_RISK.get(str(alert.get("riskcode")), "info"),
                "location": f"{alert.get('count', '?')} instances",
            })
    return issues


def parse_testssl(text: str) -> List[Dict]:
    try:
        data = json.loads(text)
    except ValueError:
        return []
    if isinstance(data, dict):          # --jsonfile-pretty layout
        entries = []
        for result in data.get("scanResult") or []:
            for value in result.values():
                if isinstance(value, list):
                    entries.extend(v for v in value if isinstance(v, dict))
    else:
        entries = [e for e in data if isinstance(e, dict)]
    issues = []
    for entry in entries:
        severity = _normalize(entry.get("severity"))
        identifier = str(entry.get("id") or "")
        # Per-cipher rows repeat what the cipherlist_* summaries already say.
        if severity == "info" or identifier.startswith("cipher-"):
            continue
        issues.append({"id": entry.get("id"),
                       "title": f"{entry.get('id')}: {entry.get('finding')}",
                       "severity": severity, "location": None})
    return issues


# --- runners ----------------------------------------------------------------

def _result(tool: str, issues: List[Dict]) -> Dict:
    counts: Dict[str, int] = {}
    for issue in issues:
        counts[issue["severity"]] = counts.get(issue["severity"], 0) + 1
    summary = ", ".join(f"{counts[s]} {s}" for s in SEVERITY_RANK if counts.get(s)) or "no issues"
    return {"tool": tool, "issues": issues, "findings": issues_to_findings(tool, issues),
            "report": {"title": f"EXTERNAL SCANNER: {tool.upper()}", "lines": [f"Result: {summary}"]}}


def _error(tool: str, message: str) -> Dict:
    return {"tool": tool, "error": f"{tool}: {message.strip()[:300] or 'failed'}", "issues": [], "findings": []}


def _docker_base(docker: str, extra: Sequence[str] = ()) -> List[str]:
    return [docker, "run", "--rm", "--add-host", "host.docker.internal:host-gateway", *extra]


async def run_nuclei(url: str, docker: str, timeout: float, runner: Runner = run_command) -> Dict:
    # Templates are downloaded on first use; a named volume keeps them between runs.
    command = _docker_base(docker, ["-v", f"{NUCLEI_VOLUME}:/root"]) + [
        IMAGES["nuclei"], "-u", url, "-jsonl", "-silent", "-no-color",
        "-severity", "low,medium,high,critical", "-rate-limit", "50", "-timeout", "8"]
    code, stdout, stderr = await runner(command, timeout)
    if code is None or (code != 0 and not stdout.strip()):
        return _error("nuclei", stderr)
    return _result("nuclei", parse_nuclei(stdout))


async def _run_with_workdir(tool: str, build: Callable[[str], List[str]], output_name: str,
                            parser: Callable[[str], List[Dict]], timeout: float, runner: Runner,
                            ok_codes: Sequence[int] = (0,)) -> Dict:
    workdir = tempfile.mkdtemp(prefix=f"omnivision-{tool}-")
    try:
        os.chmod(workdir, 0o777)        # tool containers run as their own user
        code, _stdout, stderr = await runner(build(workdir), timeout)
        path = os.path.join(workdir, output_name)
        if code is None:
            return _error(tool, stderr)
        if not os.path.isfile(path):
            return _error(tool, stderr or f"exit code {code}, no report produced")
        with open(path, encoding="utf-8", errors="replace") as handle:
            text = handle.read()
        if code not in ok_codes and not text.strip():
            return _error(tool, stderr or f"exit code {code}")
        return _result(tool, parser(text))
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


async def run_nikto(url: str, docker: str, timeout: float, runner: Runner = run_command) -> Dict:
    max_time = max(60, int(timeout) - 30)

    def build(workdir: str) -> List[str]:
        return _docker_base(docker, ["-v", f"{workdir}:/out"]) + [
            IMAGES["nikto"], "-h", url, "-Format", "json", "-o", "/out/nikto.json",
            "-maxtime", f"{max_time}s", "-nointeractive"]

    return await _run_with_workdir("nikto", build, "nikto.json", parse_nikto, timeout, runner,
                                   ok_codes=(0, 1))


async def run_zap(url: str, docker: str, timeout: float, runner: Runner = run_command) -> Dict:
    def build(workdir: str) -> List[str]:
        return _docker_base(docker, ["-v", f"{workdir}:/zap/wrk:rw"]) + [
            IMAGES["zap"], "zap-baseline.py", "-t", url, "-J", "zap.json", "-m", "1", "-I"]

    # zap-baseline exits 1 or 2 when it has warnings or failures to report.
    return await _run_with_workdir("zap", build, "zap.json", parse_zap, timeout, runner,
                                   ok_codes=(0, 1, 2))


async def run_testssl(url: str, docker: str, timeout: float, runner: Runner = run_command) -> Dict:
    def build(workdir: str) -> List[str]:
        return _docker_base(docker, ["-v", f"{workdir}:/out"]) + [
            IMAGES["testssl"], "--quiet", "--color", "0", "--fast", "--jsonfile", "/out/testssl.json", url]

    return await _run_with_workdir("testssl", build, "testssl.json", parse_testssl, timeout, runner,
                                   ok_codes=tuple(range(0, 256)))


RUNNERS = {"nuclei": run_nuclei, "nikto": run_nikto, "zap": run_zap, "testssl": run_testssl}


async def run_tool(tool: str, url: str, timeout: float = 900.0, docker: Optional[str] = None,
                   runner: Runner = run_command) -> Dict:
    """Run one external scanner against a URL."""
    if tool not in RUNNERS:
        return _error(tool, f"unknown tool (choose from {', '.join(AVAILABLE_TOOLS)})")
    docker = docker or find_docker()
    if not docker:
        return _error(tool, "Docker is not installed")
    return await RUNNERS[tool](url, docker, timeout, runner)
