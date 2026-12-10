"""Breached accounts for the organization's domain and for named addresses.

Sources: XposedOrNot (free; the domain search needs a free key and a verified
domain) and LeakCheck's free public lookup. Neither returns passwords.
Data from XposedOrNot is shown with attribution, as its terms require.
"""
from __future__ import annotations

import asyncio
import re
from typing import Any, Dict, List, Optional, Sequence

from ..findings import make_finding
from ..http import get_json, post_json
from ..targets import registrable_domain

DOMAIN_URL = "https://api.xposedornot.com/v1/domain-breaches/"
EMAIL_URL = "https://api.xposedornot.com/v1/check-email/{email}"
LEAKCHECK_PUBLIC_URL = "https://leakcheck.io/api/public"
DOMAIN_TITLE = "EXPOSED ACCOUNTS (XPOSEDORNOT)"
EMAIL_TITLE = "EMAIL ADDRESS EXPOSURE (XPOSEDORNOT, LEAKCHECK)"
VERIFY_HINT = "verify the domain at xposedornot.com/domain and use the key from its dashboard"
# XposedOrNot allows 25 keyless lookups an hour from one address, LeakCheck one a second.
MAX_EMAILS = 25
EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


# --- whole domain, with a key --------------------------------------------------

async def xposedornot_domain(session: Any, domain: str, api_key: str, timeout: float = 20.0) -> Dict:
    """Count the breached addresses of a verified domain. The key decides which domains are covered."""
    if not api_key:
        return {"error": "XposedOrNot API key not configured", "skipped": True}
    name = registrable_domain(domain)
    status, data = await post_json(
        session, DOMAIN_URL, headers={"x-api-key": api_key, "Content-Length": "0"}, timeout=timeout)
    if status is None:
        return {"error": f"XposedOrNot request failed: {data}", "findings": []}
    if status == 401:
        return {"error": f"XposedOrNot API error: the API key was rejected; {VERIFY_HINT}", "findings": []}
    if status == 429:
        return {"error": "XposedOrNot API error: rate limit reached, try again later", "findings": []}
    metrics = data.get("metrics") if isinstance(data, dict) else None
    if status != 200 or not isinstance(metrics, dict):
        return {"error": f"XposedOrNot API error: HTTP {status}", "findings": []}

    covered = sorted(str(d).lower() for d in (metrics.get("Domain_Summary") or {}))
    accounts: Dict[str, set] = {}
    for entry in metrics.get("Breaches_Details") or []:
        if not isinstance(entry, dict):
            continue
        email = str(entry.get("email") or "").strip().lower()
        entry_domain = str(entry.get("domain") or email.split("@")[-1]).lower()
        if email and (entry_domain == name or entry_domain.endswith("." + name)):
            accounts.setdefault(email, set()).add(str(entry.get("breach") or "Unknown"))
    per_breach: Dict[str, int] = {}
    for breaches in accounts.values():
        for breach in breaches:
            per_breach[breach] = per_breach.get(breach, 0) + 1
    top = sorted(per_breach.items(), key=lambda item: (-item[1], item[0]))
    details = metrics.get("Detailed_Breach_Info") if isinstance(metrics.get("Detailed_Breach_Info"), dict) else {}

    lines = [f"Email addresses at {name} found in breaches: {len(accounts)}"]
    for breach, count in top[:10]:
        info = details.get(breach) if isinstance(details.get(breach), dict) else {}
        date = str(info.get("breached_date") or "")[:10]
        risk = f", passwords {info['password_risk']}" if info.get("password_risk") else ""
        lines.append(f"  {breach}{' - ' + date if date else ''}: {count}{risk}")
    if not accounts and covered and name not in covered:
        lines.append(f"This key covers {', '.join(covered[:5])}, not {name}; {VERIFY_HINT}")
    findings = []
    if accounts:
        shown = ", ".join(f"{breach} ({count})" for breach, count in top[:3])
        findings.append(make_finding(
            "MEDIUM", "Data Breaches",
            f"{len(accounts)} email address{'es' if len(accounts) != 1 else ''} at {name} appear in "
            f"third-party breaches, most often {shown}. Their passwords may be known to attackers",
            "breaches.exposed_accounts"))
    return {"exposed_accounts": len(accounts), "accounts_by_breach": dict(top), "domains_covered": covered,
            "findings": findings, "report": {"title": DOMAIN_TITLE, "lines": lines}}


# --- named addresses, no key ---------------------------------------------------

def clean_emails(values: Sequence[str]) -> List[str]:
    """Valid, distinct, lower-cased addresses in their original order. Lines starting with # are comments."""
    seen: List[str] = []
    for value in values:
        email = str(value).strip().lower()
        if email and not email.startswith("#") and EMAIL_PATTERN.match(email) and email not in seen:
            seen.append(email)
    return seen


async def _xposedornot_email(session: Any, email: str, timeout: float) -> Dict:
    status, data = await get_json(session, EMAIL_URL.format(email=email), timeout=timeout, attempts=1)
    if status == 429:
        return {"limited": True}
    if status == 404 or (isinstance(data, dict) and data.get("Error")):
        return {"breaches": []}
    if status != 200 or not isinstance(data, dict):
        return {"error": str(data) if status is None else f"HTTP {status}"}
    names = [str(name) for group in data.get("breaches") or [] if isinstance(group, list) for name in group]
    return {"breaches": names}


async def _leakcheck_email(session: Any, email: str, timeout: float) -> Dict:
    status, data = await get_json(session, LEAKCHECK_PUBLIC_URL, params={"check": email},
                                  timeout=timeout, attempts=1)
    if status == 429:
        return {"limited": True}
    if status != 200 or not isinstance(data, dict):
        return {"error": str(data) if status is None else f"HTTP {status}"}
    if not data.get("success"):
        return {"breaches": [], "password": False, "stealer": False}
    names = [str(s.get("name")) for s in data.get("sources") or [] if isinstance(s, dict) and s.get("name")]
    return {"breaches": names, "password": "password" in (data.get("fields") or []),
            "stealer": any("stealer" in name.lower() for name in names)}


async def check_email_exposure(session: Any, emails: Sequence[str], timeout: float = 15.0,
                               pause: float = 1.1) -> Dict:
    """Look up each address in the two free sources, slowly enough to stay inside their limits."""
    addresses = clean_emails(emails)
    skipped = max(0, len(addresses) - MAX_EMAILS)
    addresses = addresses[:MAX_EMAILS]
    if not addresses:
        return {"error": "No valid email addresses to check", "skipped": True}

    results, notes = [], []
    use = {"XposedOrNot": True, "LeakCheck": True}
    for index, email in enumerate(addresses):
        if index:
            await asyncio.sleep(pause)
        names: List[str] = []
        entry = {"email": email, "password_exposed": False, "stealer_logs": False, "checked": []}
        for source, lookup in (("XposedOrNot", _xposedornot_email), ("LeakCheck", _leakcheck_email)):
            if not use[source]:
                continue
            answer = await lookup(session, email, timeout)
            if answer.get("limited"):
                use[source] = False
                notes.append(f"{source} stopped answering at address {index + 1} (rate limit); "
                             f"later addresses were checked without it")
                continue
            if "error" in answer:
                notes.append(f"{source} failed for {email}: {answer['error']}")
                continue
            entry["checked"].append(source)
            names.extend(name for name in answer["breaches"] if name not in names)
            entry["password_exposed"] = entry["password_exposed"] or bool(answer.get("password"))
            entry["stealer_logs"] = entry["stealer_logs"] or bool(answer.get("stealer"))
        entry["breaches"] = names
        results.append(entry)
    if skipped:
        notes.append(f"{skipped} more address{'es were' if skipped != 1 else ' was'} not checked: "
                     f"the free services allow about {MAX_EMAILS} lookups an hour")

    checked = [r for r in results if r["checked"]]
    exposed = [r for r in checked if r["breaches"]]
    with_password = [r for r in exposed if r["password_exposed"]]
    stolen = [r for r in exposed if r["stealer_logs"]]
    lines = [f"Addresses checked: {len(checked)} of {len(results)}; found in breaches: {len(exposed)}"]
    for r in results:
        if not r["checked"]:
            lines.append(f"  {r['email']}: not checked")
            continue
        flags = "".join(f" [{label}]" for label, on in (("password exposed", r["password_exposed"]),
                                                       ("infostealer logs", r["stealer_logs"])) if on)
        shown = ", ".join(r["breaches"][:5]) + (f" and {len(r['breaches']) - 5} more" if len(r["breaches"]) > 5 else "")
        lines.append(f"  {r['email']}: {len(r['breaches'])} breach{'es' if len(r['breaches']) != 1 else ''}"
                     + (f" ({shown})" if shown else "") + flags)
    lines.extend(notes)
    lines.append("Breach data from XposedOrNot (xposedornot.com) and LeakCheck (leakcheck.io)")

    findings = []
    if exposed:
        detail = f", {len(with_password)} with a leaked password" if with_password else ""
        findings.append(make_finding(
            "MEDIUM", "Data Breaches",
            f"{len(exposed)} of {len(checked)} email addresses checked appear in breaches{detail}. "
            f"Change those passwords wherever they were reused and turn on multi-factor authentication",
            "breaches.exposed_accounts"))
    if stolen:
        findings.append(make_finding(
            "HIGH", "Data Breaches",
            f"{len(stolen)} address{'es appear' if len(stolen) != 1 else ' appears'} in infostealer logs "
            f"({', '.join(r['email'] for r in stolen[:5])}): malware on a device captured their passwords. "
            f"Reset them and check those devices", "breaches.stealer_logs"))
    return {"addresses": results, "exposed": len(exposed), "findings": findings,
            "report": {"title": EMAIL_TITLE, "lines": lines}}
