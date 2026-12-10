"""Ransomware leak-site listings that name the organization (ransomware.live).

Ransomware groups publish their victims on sites inside the Tor network.
ransomware.live reads those sites continuously and offers the result as a
public index, so this check learns what the dark web says about a company
without visiting any hidden service itself.
"""
from __future__ import annotations

import asyncio
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import quote

from ..findings import make_finding
from ..http import get_json
from ..targets import registrable_domain

SEARCH_URL = "https://api.ransomware.live/v2/searchvictims/{keyword}"
# The keyed API (free key from ransomware.live/my) adds stolen-credential counts and victim details.
KEYED_SEARCH_URL = "https://api-pro.ransomware.live/victims/search"
# The keyed API sometimes answers a valid key with "Invalid API key"; asking again succeeds.
KEYED_ATTEMPTS = 5
REPORT_TITLE = "RANSOMWARE LEAK SITES (RANSOMWARE.LIVE)"
RECENT_DAYS = 365
# Shorter words match too many unrelated companies to be worth searching for.
MIN_KEYWORD = 4


def _words(text: str) -> str:
    return " ".join(re.findall(r"[a-z0-9]+", str(text or "").lower()))


def classify(victim: Dict, domain: str, company: str = "") -> Optional[str]:
    """Return "confirmed", "possible" or None for one leak-site listing."""
    listed = str(victim.get("domain") or "").strip().lower().rstrip(".")
    name = str(victim.get("victim") or "").strip().lower()
    for value in (listed, name):
        value = re.sub(r"^https?://", "", value).split("/")[0]
        if value and "." in value and " " not in value and registrable_domain(value) == domain:
            return "confirmed"
    label = domain.split(".")[0]
    name_words = f" {_words(name)} "
    for keyword in (_words(company), label):
        if len(keyword) >= MIN_KEYWORD and f" {keyword} " in name_words:
            return "possible"
    return None


def _text(value: Any) -> Optional[str]:
    """The keyed API writes missing values as the text "None"."""
    return None if value in (None, "", "None") else str(value)


def _from_keyed(victim: Dict) -> Dict:
    """Rename the keyed API's fields to the public API's names."""
    return {
        "victim": victim.get("post_title"), "group": victim.get("group_name"),
        "attackdate": victim.get("published"), "discovered": victim.get("discovered"),
        "domain": victim.get("website"), "country": victim.get("country"), "url": victim.get("permalink"),
        "activity": victim.get("activity"), "ransom": victim.get("ransom"),
        "data_size": victim.get("data_size"), "infostealer": victim.get("infostealer"),
    }


def _summary(victim: Dict) -> Dict:
    summary = {
        "victim": victim.get("victim"),
        "group": victim.get("group"),
        "date": str(victim.get("attackdate") or victim.get("discovered") or "")[:10],
        "country": victim.get("country"),
        "domain": victim.get("domain"),
        "details": victim.get("url"),
    }
    for field in ("data_size", "ransom"):
        if _text(victim.get(field)):
            summary[field] = _text(victim.get(field))
    stolen = victim.get("infostealer")
    if isinstance(stolen, dict):
        counts = {name: int(stolen.get(name) or 0) for name in ("employees", "users", "thirdparties")}
        if any(counts.values()):
            summary["stolen_credentials"] = {
                **counts, "last_employee_compromised": str(stolen.get("last_employee_compromised") or "")[:10]}
    return summary


async def _keyed_search(session: Any, keyword: str, api_key: str, timeout: float, retry_delay: float) -> Dict:
    status, data = None, None
    for attempt in range(KEYED_ATTEMPTS):
        status, data = await get_json(session, KEYED_SEARCH_URL, params={"q": keyword},
                                      headers={"X-API-KEY": api_key}, timeout=timeout, attempts=1)
        if status != 403:
            break
        if attempt + 1 < KEYED_ATTEMPTS:
            await asyncio.sleep(retry_delay)
    if status == 200 and isinstance(data, dict) and isinstance(data.get("victims"), list):
        return {"victims": [_from_keyed(v) for v in data["victims"] if isinstance(v, dict)]}
    if status in (401, 403):
        return {"error": "the API key was rejected"}
    if status == 429:
        return {"error": "rate limit reached"}
    return {"error": str(data) if status is None else f"HTTP {status}"}


async def _search(session: Any, keyword: str, timeout: float) -> Dict:
    status, data = await get_json(
        session, SEARCH_URL.format(keyword=quote(keyword, safe="")), timeout=timeout, attempts=2, delay=2.0)
    if status == 404:
        return {"victims": []}
    if status != 200 or not isinstance(data, list):
        return {"error": str(data) if status is None else f"HTTP {status}"}
    return {"victims": [v for v in data if isinstance(v, dict)]}


def leak_site_findings(domain: str, confirmed: List[Dict], possible: List[Dict],
                       now: Optional[datetime] = None) -> List[Dict]:
    now = now or datetime.now(timezone.utc)
    cutoff = (now - timedelta(days=RECENT_DAYS)).strftime("%Y-%m-%d")
    findings = []
    for entry in confirmed:
        recent = entry["date"] >= cutoff
        when = f" on {entry['date']}" if entry["date"] else ""
        findings.append(make_finding(
            "CRITICAL" if recent else "HIGH", "Dark Web Exposure",
            f"{domain} was listed as a victim on the leak site of the {entry['group'] or 'unknown'} "
            f"ransomware group{when}. Stolen data may have been published",
            "dark_web.ransomware_victim" if recent else "dark_web.past_ransomware_victim"))
    if possible:
        names = "; ".join(f"{e['victim']} ({e['group']}, {e['date'] or 'undated'})" for e in possible[:3])
        more = f" and {len(possible) - 3} more" if len(possible) > 3 else ""
        findings.append(make_finding(
            "LOW", "Dark Web Exposure",
            f"{len(possible)} ransomware leak-site listing{'s' if len(possible) != 1 else ''} carry a name "
            f"like yours: {names}{more}. Confirm whether any is your organization",
            "dark_web.possible_mention"))
    return findings


async def check_leak_sites(session: Any, domain: str, company: str = "", timeout: float = 15.0,
                           now: Optional[datetime] = None, api_key: str = "",
                           retry_delay: float = 1.5) -> Dict:
    """Search ransomware leak-site listings for the domain and the company name.

    With an API key the keyed service is asked first; the public index is the fallback.
    """
    name = registrable_domain(domain)
    label = name.split(".")[0]
    keywords = [name]
    for keyword in (company.strip(), label):
        if len(_words(keyword)) >= MIN_KEYWORD and keyword.lower() not in (k.lower() for k in keywords):
            keywords.append(keyword)

    seen: Dict[str, Dict] = {}
    errors = []
    notes = []
    for keyword in keywords:                      # one after another, to be gentle with a free service
        result = {"error": "no key"}
        if api_key:
            result = await _keyed_search(session, keyword, api_key, timeout, retry_delay)
            if "error" in result:
                note = f"Keyed search unavailable ({result['error']}); used the public index"
                if note not in notes:
                    notes.append(note)
                if "rejected" in result["error"]:
                    api_key = ""                  # do not keep retrying a key that does not work
        if "error" in result:
            result = await _search(session, keyword, timeout)
        if "error" in result:
            errors.append(result["error"])
            continue
        for victim in result["victims"]:
            seen.setdefault(f"{victim.get('victim')}|{victim.get('group')}|{victim.get('attackdate')}", victim)
    if errors and len(errors) == len(keywords):
        return {"error": f"ransomware.live lookup failed: {errors[0]}", "findings": []}

    confirmed, possible = [], []
    for victim in seen.values():
        kind = classify(victim, name, company)
        if kind:
            (confirmed if kind == "confirmed" else possible).append(_summary(victim))
    for group in (confirmed, possible):
        group.sort(key=lambda entry: entry["date"], reverse=True)

    searched = ", ".join(f'"{k}"' for k in keywords)
    lines = [f"Searched for: {searched}"] + notes
    if not confirmed and not possible:
        lines.append("No leak-site listing names this organization")
    for title, group in (("Listings for this domain", confirmed), ("Listings with a similar name", possible)):
        if group:
            lines.append(f"{title}: {len(group)}")
            for entry in group[:10]:
                lines.append(f"  {entry['date'] or 'undated'} - {entry['victim']} - group {entry['group']}"
                             + (f" - {entry['country']}" if entry.get("country") else ""))
                if entry.get("details"):
                    lines.append(f"    {entry['details']}")
                extras = [f"{label}: {entry[key]}" for key, label in (("data_size", "data claimed"),
                                                                      ("ransom", "ransom")) if entry.get(key)]
                if extras:
                    lines.append(f"    {', '.join(extras)}")
                stolen = entry.get("stolen_credentials")
                if stolen:
                    last = f", most recent {stolen['last_employee_compromised']}" \
                        if stolen.get("last_employee_compromised") else ""
                    lines.append(f"    Passwords captured by malware (Hudson Rock): {stolen['employees']} staff, "
                                 f"{stolen['users']} customers, {stolen['thirdparties']} third parties{last}")
    return {"keywords": keywords, "confirmed": confirmed, "possible": possible[:25],
            "findings": leak_site_findings(name, confirmed, possible, now),
            "report": {"title": REPORT_TITLE, "lines": lines}}
