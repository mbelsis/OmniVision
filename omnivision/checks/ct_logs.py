"""Certificate Transparency log monitoring via crt.sh."""
from __future__ import annotations

import asyncio
import logging
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

import aiohttp

from ..findings import make_finding
from ..http import get_json, make_session

logger = logging.getLogger(__name__)

CRT_SH_URL = "https://crt.sh/"
RECENT_DAYS = 30
CRT_SH_ATTEMPTS = 3
CRT_SH_RETRY_DELAY = 3.0
NON_PRODUCTION_LABELS = frozenset(
    {"test", "testing", "dev", "devel", "development", "stage", "staging", "stg", "uat", "qa", "sandbox", "preprod",
     "old", "legacy"}
)
_MAX_NAMES_IN_FINDING = 5


def parse_timestamp(value: Optional[str]) -> Optional[datetime]:
    """Parse a crt.sh timestamp (ISO 8601, UTC) into an aware datetime."""
    if not value:
        return None
    text = value.strip().replace(" UTC", "").replace("Z", "+00:00")
    # Python < 3.11 only accepts 0, 3 or 6 fractional digits.
    text = re.sub(r"\.(\d+)", lambda m: "." + m.group(1)[:6].ljust(6, "0"), text)
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def is_non_production_name(name: str) -> bool:
    """True when a hostname contains a label part such as 'dev' or 'staging'."""
    for label in name.lower().split("."):
        if any(part in NON_PRODUCTION_LABELS for part in re.split(r"[-_]", label)):
            return True
    return False


def analyze_certificates(entries: List[Dict[str, Any]], now: Optional[datetime] = None) -> Dict:
    """Turn raw crt.sh entries into a certificate list and findings."""
    now = now or datetime.now(timezone.utc)
    cutoff = now - timedelta(days=RECENT_DAYS)

    certificates: List[Dict] = []
    seen = set()
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        cert_id = entry.get("id")
        if cert_id is not None:
            if cert_id in seen:
                continue
            seen.add(cert_id)
        # Older responses carry entry_timestamp; current ones only the validity dates.
        raw_date = entry.get("entry_timestamp") or entry.get("not_before")
        logged = parse_timestamp(raw_date)
        certificates.append(
            {
                "issuer": entry.get("issuer_name"),
                "name": entry.get("name_value"),
                "date": logged.isoformat() if logged else raw_date,
                "_logged": logged,
            }
        )

    certificates.sort(
        key=lambda c: c["_logged"] or datetime.min.replace(tzinfo=timezone.utc), reverse=True
    )
    recent = [c for c in certificates if c["_logged"] and c["_logged"] >= cutoff]

    findings = []
    if recent:
        findings.append(
            make_finding(
                "INFO",
                "Certificate Monitoring",
                f"Found {len(recent)} certificates issued in the last {RECENT_DAYS} days",
            )
        )
        names = set()
        for cert in recent:
            for name in str(cert.get("name") or "").splitlines():
                name = name.strip().lower()
                if name and is_non_production_name(name):
                    names.add(name)
        if names:
            shown = sorted(names)[:_MAX_NAMES_IN_FINDING]
            extra = len(names) - len(shown)
            listing = ", ".join(shown) + (f" and {extra} more" if extra > 0 else "")
            findings.append(
                make_finding(
                    "MEDIUM",
                    "Certificate Monitoring",
                    f"Found recent certificates for potentially non-production hosts: {listing}",
                    "certificate_issues.non_production_cert",
                )
            )

    for cert in certificates:
        del cert["_logged"]
    return {"certificates": certificates, "recent_count": len(recent), "findings": findings}


async def check_certificate_logs(
    domain: str,
    session: Any = None,
    timeout: float = 30.0,
    now: Optional[datetime] = None,
) -> Dict:
    """Query crt.sh for certificates issued for a domain and its subdomains."""
    own_session = session is None
    if own_session:
        session = make_session()
    try:
        # crt.sh is often overloaded and answers with assorted errors; ask more than once.
        for attempt in range(CRT_SH_ATTEMPTS):
            status, data = await get_json(
                session,
                CRT_SH_URL,
                params={"q": f"%.{domain}", "output": "json"},
                timeout=timeout,
                attempts=1,
            )
            if status == 200 and isinstance(data, list):
                break
            if attempt < CRT_SH_ATTEMPTS - 1:
                await asyncio.sleep(CRT_SH_RETRY_DELAY)
    finally:
        if own_session:
            await session.close()

    if status is None:
        logger.warning("crt.sh lookup failed for %s: %s", domain, data)
        return {"certificates": [], "findings": [], "error": f"crt.sh lookup failed: {data}"}
    if status != 200:
        return {"certificates": [], "findings": [], "error": f"crt.sh returned HTTP {status}"}
    if not isinstance(data, list):
        return {"certificates": [], "findings": [], "error": "crt.sh returned an unexpected response"}

    return analyze_certificates(data, now=now)
