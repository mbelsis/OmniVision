"""Port and service scanning with nmap."""
from __future__ import annotations

import asyncio
import logging
import shutil
import xml.etree.ElementTree as ET
from typing import Dict, List, Optional, Sequence

logger = logging.getLogger(__name__)

# ssl-enum-ciphers grades cipher suites A (best) to F.
WEAK_CIPHER_GRADES = frozenset({"C", "D", "E", "F"})


def find_nmap() -> Optional[str]:
    """Path of the nmap executable, or None when it is not installed."""
    return shutil.which("nmap")


def parse_nmap_xml(xml_text: str) -> List[Dict]:
    """Extract open ports and their services from nmap XML output."""
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise ValueError(f"Could not parse nmap output: {exc}") from exc

    services: List[Dict] = []
    for port in root.iter("port"):
        state = port.find("state")
        if state is None or state.get("state") != "open":
            continue
        try:
            number = int(port.get("portid", ""))
        except ValueError:
            continue

        service = port.find("service")
        name = product = version = ""
        if service is not None:
            name = service.get("name", "")
            if service.get("tunnel") == "ssl" and name:
                name = f"ssl/{name}"
            product = service.get("product", "")
            version = " ".join(
                part for part in (service.get("version", ""), service.get("extrainfo", "")) if part
            )

        entry: Dict = {
            "port": number,
            "protocol": port.get("protocol", "tcp"),
            "state": "open",
            "name": name,
            "product": product,
            "version": version,
            "service": " ".join(part for part in (name, product, version) if part) or "unknown",
        }

        for script in port.findall("script"):
            if script.get("id") != "ssl-enum-ciphers":
                continue
            for elem in script.findall("elem"):
                if elem.get("key") == "least strength" and elem.text:
                    entry["tls_least_strength"] = elem.text.strip()
            protocols = [table.get("key") for table in script.findall("table") if table.get("key")]
            if protocols:
                entry["tls_protocols"] = protocols

        services.append(entry)

    services.sort(key=lambda s: (s["port"], s["protocol"]))
    return services


async def run_nmap(
    ip: str,
    args: Sequence[str] = ("-Pn", "-sV", "--script=ssl-enum-ciphers"),
    timeout: float = 300.0,
    executable: Optional[str] = None,
) -> Dict:
    """Scan one address and return its open services."""
    executable = executable or find_nmap()
    if not executable:
        logger.warning("Nmap is not installed. Skipping port scan.")
        return {"error": "Nmap not installed", "services": []}

    result = await _execute(executable, args, ip, timeout)
    plain = [arg for arg in args if not arg.startswith("--script")]
    if "NSE" in result.get("error", "") and len(plain) != len(args):
        logger.warning("Nmap script engine failed for %s; retrying without scripts", ip)
        result = await _execute(executable, plain, ip, timeout)
        result["note"] = "Nmap scripts failed; TLS cipher grading was skipped"
    # Some gateways break nmap's service probes too; a plain scan still shows which ports are open.
    basic = [arg for arg in plain if arg != "-sV"]
    if "NSE" in result.get("error", "") and len(basic) != len(plain):
        logger.warning("Nmap service detection failed for %s; retrying with a plain port scan", ip)
        result = await _execute(executable, basic, ip, timeout)
        result["note"] = "Nmap service detection failed; only open ports are listed, without versions"
    return result


async def _execute(executable: str, args: Sequence[str], ip: str, timeout: float) -> Dict:
    command = [executable, *args, "-oX", "-", ip]
    try:
        process = await asyncio.create_subprocess_exec(
            *command,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
    except OSError as exc:
        logger.error("Could not start nmap: %s", exc)
        return {"error": f"Could not start nmap: {exc}", "services": []}

    try:
        stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        process.kill()
        await process.wait()
        logger.warning("Nmap scan timed out for %s", ip)
        return {"error": f"Nmap scan timed out after {int(timeout)} seconds", "services": []}

    if process.returncode != 0:
        message = stderr.decode(errors="replace").strip() or f"exit code {process.returncode}"
        logger.error("Nmap failed for %s: %s", ip, message)
        return {"error": f"Nmap failed: {message}", "services": []}

    try:
        services = parse_nmap_xml(stdout.decode(errors="replace"))
    except ValueError as exc:
        return {"error": str(exc), "services": []}
    return {"services": services}
