"""CVE prioritization with the CISA KEV catalog and FIRST EPSS scores."""
from __future__ import annotations

import json
import logging
from typing import Any, Dict, Iterable, List, Optional

from ..feeds import FeedCache
from ..findings import make_finding
from ..http import get_json

logger = logging.getLogger(__name__)

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
EPSS_HIGH = 0.5
_EPSS_BATCH = 80
_MAX_LISTED = 8


def parse_kev(text: Optional[str]) -> Dict[str, Dict]:
    """Index the KEV catalog by CVE id."""
    if not text:
        return {}
    try:
        catalog = json.loads(text)
    except ValueError:
        return {}
    index: Dict[str, Dict] = {}
    for item in catalog.get("vulnerabilities", []) if isinstance(catalog, dict) else []:
        cve = item.get("cveID")
        if cve:
            index[cve.upper()] = {
                "name": item.get("vulnerabilityName"),
                "due_date": item.get("dueDate"),
                "ransomware": str(item.get("knownRansomwareCampaignUse", "")).lower() == "known",
            }
    return index


async def fetch_epss(session: Any, cves: List[str], timeout: float = 15.0) -> Dict[str, float]:
    """Return {cve: probability of exploitation in the next 30 days}."""
    scores: Dict[str, float] = {}
    for start in range(0, len(cves), _EPSS_BATCH):
        batch = cves[start:start + _EPSS_BATCH]
        status, data = await get_json(
            session, EPSS_URL, params={"cve": ",".join(batch)}, timeout=timeout, attempts=2, delay=1.0
        )
        if status != 200 or not isinstance(data, dict):
            logger.warning("EPSS lookup failed: %s", data if status is None else f"HTTP {status}")
            continue
        for row in data.get("data") or []:
            try:
                scores[str(row["cve"]).upper()] = float(row["epss"])
            except (KeyError, TypeError, ValueError):
                continue
    return scores


async def enrich_cves(session: Any, cves: Iterable[str], feeds: FeedCache, timeout: float = 15.0) -> Dict[str, Dict]:
    """Annotate CVE ids with KEV membership and EPSS score."""
    wanted = sorted({str(c).upper() for c in cves if str(c).upper().startswith("CVE-")})
    if not wanted:
        return {}
    kev = parse_kev(await feeds.get("cisa_kev", KEV_URL))
    epss = await fetch_epss(session, wanted, timeout)
    return {
        cve: {
            "kev": cve in kev,
            "kev_name": kev.get(cve, {}).get("name"),
            "ransomware": kev.get(cve, {}).get("ransomware", False),
            "epss": epss.get(cve),
        }
        for cve in wanted
    }


def _listing(cves: List[str]) -> str:
    shown = ", ".join(cves[:_MAX_LISTED])
    return shown + (f" and {len(cves) - _MAX_LISTED} more" if len(cves) > _MAX_LISTED else "")


def cve_findings(ip: str, cves: Iterable[str], enrichment: Dict[str, Dict]) -> List[Dict]:
    """Prioritized findings for the CVEs reported on one host."""
    present = sorted({str(c).upper() for c in cves})
    exploited = [c for c in present if enrichment.get(c, {}).get("kev")]
    ransomware = [c for c in exploited if enrichment[c].get("ransomware")]
    likely = [c for c in present if c not in exploited and (enrichment.get(c, {}).get("epss") or 0) >= EPSS_HIGH]

    findings: List[Dict] = []
    if exploited:
        suffix = f"; {len(ransomware)} used in ransomware campaigns" if ransomware else ""
        findings.append(
            make_finding(
                "CRITICAL", "Vulnerabilities",
                f"{ip} has {len(exploited)} vulnerabilities that are being actively exploited "
                f"(CISA KEV): {_listing(exploited)}{suffix}",
                "vulnerabilities.known_exploited",
            )
        )
    if likely:
        findings.append(
            make_finding(
                "HIGH", "Vulnerabilities",
                f"{ip} has {len(likely)} vulnerabilities with a high probability of exploitation "
                f"(EPSS >= {EPSS_HIGH:.0%}): {_listing(likely)}",
                "vulnerabilities.high_epss",
            )
        )
    return findings
