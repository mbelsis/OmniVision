"""Shodan InternetDB: free, keyless lookup of open ports, CPEs, tags and CVEs."""
from __future__ import annotations

from typing import Any, Dict, List

from ..findings import make_finding
from ..http import get_json

API_URL = "https://internetdb.shodan.io/{ip}"

# Tags that describe the state of the host itself.
COMPROMISE_TAGS = {
    "compromised": "host is flagged as compromised",
    "malware": "host is flagged as serving malware",
    "c2": "host is flagged as a command-and-control server",
}
EOL_TAGS = {"eol-os": "an end-of-life operating system", "eol-product": "an end-of-life product"}


async def internetdb_lookup(session: Any, ip: str, *, timeout: float = 15.0, attempts: int = 2,
                            delay: float = 3.0) -> Dict:
    """Look up an IP address in Shodan InternetDB."""
    status, data = await get_json(
        session, API_URL.format(ip=ip), timeout=timeout, attempts=attempts, delay=delay
    )
    if status is None:
        return {"error": f"InternetDB request failed: {data}"}
    if status == 404:
        return {"ip": ip, "found": False, "ports": [], "vulns": [], "cpes": [], "tags": [], "hostnames": []}
    if status != 200 or not isinstance(data, dict):
        return {"error": f"InternetDB error: HTTP {status}"}
    return {
        "ip": ip,
        "found": True,
        "ports": sorted(set(data.get("ports") or [])),
        "vulns": sorted(set(data.get("vulns") or [])),
        "cpes": list(data.get("cpes") or []),
        "tags": list(data.get("tags") or []),
        "hostnames": list(data.get("hostnames") or []),
    }


def internetdb_findings(ip: str, result: Dict) -> List[Dict]:
    """Findings from host tags (ports and CVEs are handled with the other sources)."""
    findings: List[Dict] = []
    tags = set(result.get("tags") or [])
    for tag, text in COMPROMISE_TAGS.items():
        if tag in tags:
            findings.append(
                make_finding("CRITICAL", "Compromise Indicators",
                             f"Shodan reports that {ip} {text.split(' ', 1)[1]}",
                             "blacklists.compromised_host")
            )
    for tag, text in EOL_TAGS.items():
        if tag in tags:
            findings.append(
                make_finding("HIGH", "Vulnerabilities", f"{ip} runs {text} (Shodan tag '{tag}')",
                             "vulnerabilities.end_of_life")
            )
    return findings
