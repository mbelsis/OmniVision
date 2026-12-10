"""Leaked credentials for the organization's email domain (LeakCheck, paid API).

LeakCheck returns the leaked records themselves, passwords included. This
check keeps only counts, account names and breach names: passwords and other
personal data are discarded as soon as the response is read.
"""
from __future__ import annotations

from typing import Any, Dict, List

from ..findings import make_finding
from ..http import get_json
from ..targets import registrable_domain

API_URL = "https://leakcheck.io/api/v2/query/{domain}"
REPORT_TITLE = "LEAKED CREDENTIALS (LEAKCHECK)"
PAGE_SIZE = 1000


def summarize(rows: List[Dict]) -> Dict:
    """Reduce leaked records to counts. Nothing secret survives this function."""
    accounts, with_password, stolen = set(), set(), set()
    sources: Dict[str, Dict] = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        account = str(row.get("email") or row.get("username") or "").lower()
        if not account:
            continue
        accounts.add(account)
        if row.get("password"):
            with_password.add(account)
        source = row.get("source") if isinstance(row.get("source"), dict) else {}
        name = str(source.get("name") or "Unknown")
        # Records taken by password-stealing malware carry a collection date instead of a breach date.
        if "collected" in row or "stealer" in name.lower():
            stolen.add(account)
        entry = sources.setdefault(name, {"name": name, "date": str(source.get("breach_date") or ""), "accounts": 0})
        entry["accounts"] += 1
    ranked = sorted(sources.values(), key=lambda entry: (-entry["accounts"], entry["name"]))
    return {"accounts": len(accounts), "accounts_with_password": len(with_password),
            "stealer_log_accounts": sorted(stolen), "sources": ranked}


async def leakcheck_lookup(session: Any, domain: str, api_key: str, timeout: float = 20.0) -> Dict:
    """Count the leaked records for every address at the domain."""
    if not api_key:
        return {"error": "LeakCheck API key not configured", "skipped": True}
    name = registrable_domain(domain)
    status, data = await get_json(
        session, API_URL.format(domain=name), params={"type": "domain", "limit": str(PAGE_SIZE)},
        headers={"X-API-Key": api_key, "Accept": "application/json"}, timeout=timeout, attempts=2, delay=2.0)
    message = data.get("error") if isinstance(data, dict) else None
    if status is None:
        return {"error": f"LeakCheck request failed: {data}", "findings": []}
    if status in (400, 401) and message and "key" in str(message).lower():
        return {"error": "LeakCheck API error: the API key was rejected", "findings": []}
    if status == 403:
        return {"error": f"LeakCheck API error: {message or 'a paid plan with API access is required'}",
                "findings": []}
    if status == 429:
        return {"error": "LeakCheck API error: too many requests", "findings": []}
    if status != 200 or not isinstance(data, dict) or not data.get("success"):
        return {"error": f"LeakCheck API error: {message or f'HTTP {status}'}", "findings": []}

    rows = data.get("result") if isinstance(data.get("result"), list) else []
    summary = summarize(rows)
    truncated = len(rows) >= PAGE_SIZE
    count, stolen = summary["accounts"], summary["stealer_log_accounts"]
    at_least = "at least " if truncated else ""
    findings = []
    lines = [f"Accounts at {name} found in leaked data: {at_least}{count}"]
    if count:
        top = ", ".join(f"{s['name']} ({s['accounts']})" for s in summary["sources"][:3])
        lines.append(f"  With a leaked password: {summary['accounts_with_password']}")
        lines.extend(f"  {s['name']}{' - ' + s['date'] if s['date'] else ''}: {s['accounts']}"
                     for s in summary["sources"][:10])
        findings.append(make_finding(
            "MEDIUM", "Data Breaches",
            f"{at_least}{count} account{'s' if count != 1 else ''} at {name} appear in leaked data "
            f"({summary['accounts_with_password']} with a password), most often in {top}",
            "breaches.exposed_accounts"))
    if stolen:
        lines.append(f"Accounts captured by password-stealing malware: {len(stolen)}")
        lines.append(f"  {', '.join(stolen[:20])}" + (f" and {len(stolen) - 20} more" if len(stolen) > 20 else ""))
        findings.append(make_finding(
            "HIGH", "Data Breaches",
            f"{len(stolen)} account{'s' if len(stolen) != 1 else ''} at {name} appear in infostealer logs: "
            f"malware on a device captured their passwords. Reset them and check those devices",
            "breaches.stealer_logs"))
    if isinstance(data.get("quota"), int):
        lines.append(f"LeakCheck queries left on this key: {data['quota']}")
    return {**summary, "truncated": truncated, "findings": findings,
            "report": {"title": REPORT_TITLE, "lines": lines}}
