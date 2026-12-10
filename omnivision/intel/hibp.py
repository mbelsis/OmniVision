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


async def check_breaches(session: Any, domain: str, timeout: float = 15.0,
                         now: Optional[datetime] = None) -> Dict:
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
    return {"breaches": breaches, "findings": breach_findings(name, breaches, now),
            "report": {"title": "PUBLIC DATA BREACHES",
                       "lines": lines or [f"No public breaches recorded for {name}"]}}
