"""Public data breaches recorded for the organization's own domain (Have I Been Pwned)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from ..findings import make_finding
from ..http import get_json
from ..targets import registrable_domain

API_URL = "https://haveibeenpwned.com/api/v3/breaches"
RECENT_DAYS = 2 * 365


def breach_findings(domain: str, breaches: List[Dict], now: Optional[datetime] = None) -> List[Dict]:
    now = now or datetime.now(timezone.utc)
    if not breaches:
        return []
    cutoff = (now - timedelta(days=RECENT_DAYS)).strftime("%Y-%m-%d")
    recent = [b for b in breaches if str(b.get("date") or "") >= cutoff]
    total = sum(int(b.get("accounts") or 0) for b in breaches)
    names = ", ".join(f"{b['name']} ({b.get('date')})" for b in breaches[:5])
    if recent:
        return [make_finding("HIGH", "Data Breaches",
                             f"{domain} appears in {len(breaches)} public breaches, {len(recent)} in the "
                             f"last two years ({total:,} accounts): {names}", "breaches.recent_breach")]
    return [make_finding("MEDIUM", "Data Breaches",
                         f"{domain} appears in {len(breaches)} public breaches "
                         f"({total:,} accounts): {names}", "breaches.past_breach")]


DOMAIN_URL = "https://haveibeenpwned.com/api/v3/breachedDomain/{domain}"
STEALER_URL = "https://haveibeenpwned.com/api/v3/stealerLogsByEmailDomain/{domain}"
DASHBOARD_HINT = ("add and verify the domain in your Have I Been Pwned dashboard "
                  "(haveibeenpwned.com/DomainSearch) to see its exposed accounts")


async def _keyed(session: Any, url: str, api_key: str, timeout: float):
    return await get_json(session, url, headers={"hibp-api-key": api_key, "User-Agent": "omnivision-scanner"},
                          timeout=timeout, attempts=2, delay=3.0)


async def exposed_accounts(session: Any, domain: str, api_key: str, timeout: float = 15.0) -> Dict:
    """Email addresses of the domain found in breaches and in infostealer logs (needs an API key).

    Have I Been Pwned only answers for domains the key's owner has verified.
    """
    result: Dict[str, Any] = {"findings": [], "lines": []}
    status, data = await _keyed(session, DOMAIN_URL.format(domain=domain), api_key, timeout)
    if status == 401:
        return {"findings": [], "lines": ["Exposed accounts: the Have I Been Pwned API key was rejected"],
                "error": "HIBP API key rejected"}
    if status == 403:
        result["lines"].append(f"Exposed accounts: not available; {DASHBOARD_HINT}")
        return result
    if status == 404:
        data, status = {}, 200
    if status != 200 or not isinstance(data, dict):
        result["lines"].append(f"Exposed accounts: lookup failed ({data if status is None else f'HTTP {status}'})")
        return result

    accounts = {alias: [str(b) for b in names] for alias, names in data.items() if isinstance(names, list)}
    per_breach: Dict[str, int] = {}
    for names in accounts.values():
        for breach in names:
            per_breach[breach] = per_breach.get(breach, 0) + 1
    top = sorted(per_breach.items(), key=lambda item: (-item[1], item[0]))
    result["exposed_accounts"] = len(accounts)
    result["accounts_by_breach"] = dict(top)
    result["lines"].append(f"Email addresses at {domain} found in breaches: {len(accounts)}")
    result["lines"].extend(f"  {name}: {count}" for name, count in top[:10])
    if accounts:
        shown = ", ".join(f"{name} ({count})" for name, count in top[:3])
        result["findings"].append(make_finding(
            "MEDIUM", "Data Breaches",
            f"{len(accounts)} email address{'es' if len(accounts) != 1 else ''} at {domain} appear in "
            f"third-party breaches, most often {shown}. Their passwords may be known to attackers",
            "breaches.exposed_accounts"))

    status, data = await _keyed(session, STEALER_URL.format(domain=domain), api_key, timeout)
    if status == 200 and isinstance(data, dict) and data:
        aliases = sorted(data)
        sites = sorted({str(site) for found in data.values() if isinstance(found, list) for site in found})
        result["stealer_log_accounts"] = aliases
        result["stealer_log_sites"] = sites
        result["lines"].append(f"Accounts captured by password-stealing malware: {len(aliases)}")
        result["lines"].append(f"  Accounts: {', '.join(aliases[:20])}"
                               + (f" and {len(aliases) - 20} more" if len(aliases) > 20 else ""))
        result["lines"].append(f"  Sites they logged in to: {', '.join(sites[:10])}"
                               + (f" and {len(sites) - 10} more" if len(sites) > 10 else ""))
        result["findings"].append(make_finding(
            "HIGH", "Data Breaches",
            f"{len(aliases)} account{'s' if len(aliases) != 1 else ''} at {domain} appear in infostealer "
            f"logs: malware on a device captured their passwords. Reset them and check those devices",
            "breaches.stealer_logs"))
    elif status in (200, 404):
        result["lines"].append("Accounts captured by password-stealing malware: none")
    elif status == 403:
        result["lines"].append("Infostealer logs: not included in this Have I Been Pwned subscription")
    else:
        result["lines"].append(f"Infostealer logs: lookup failed ({data if status is None else f'HTTP {status}'})")
    return result


async def check_breaches(session: Any, domain: str, timeout: float = 15.0,
                         now: Optional[datetime] = None, api_key: str = "") -> Dict:
    name = registrable_domain(domain)
    status, data = await get_json(
        session, API_URL, params={"Domain": name}, headers={"User-Agent": "omnivision-scanner"},
        timeout=timeout, attempts=2, delay=2.0,
    )
    if status != 200 or not isinstance(data, list):
        return {"error": f"HIBP lookup failed: {data if status is None else f'HTTP {status}'}",
                "findings": []}
    breaches = sorted(
        ({"name": b.get("Name"), "date": b.get("BreachDate"), "accounts": b.get("PwnCount"),
          "data": b.get("DataClasses") or []} for b in data if isinstance(b, dict)),
        key=lambda b: str(b["date"]), reverse=True,
    )
    lines = [f"{b['name']} - {b['date']} - {int(b['accounts'] or 0):,} accounts" for b in breaches[:10]]
    result = {"breaches": breaches, "findings": breach_findings(name, breaches, now),
              "report": {"title": "DATA BREACHES (HAVE I BEEN PWNED)",
                         "lines": lines or [f"No breach of {name} itself is recorded"]}}
    if api_key:
        extra = await exposed_accounts(session, name, api_key, timeout)
        result["findings"] = result["findings"] + extra.pop("findings")
        result["report"]["lines"].extend(extra.pop("lines"))
        extra.pop("error", None)
        result.update(extra)
    return result
