"""HTTP security header checks and CDN detection from response headers."""
from __future__ import annotations

import asyncio
import logging
from typing import Any, Dict, List, Mapping, Optional

import aiohttp

from ..findings import make_finding
from ..http import make_session

logger = logging.getLogger(__name__)

REPORT_TITLE = "HTTP SECURITY HEADERS"
SECURITY_HEADERS = (
    "strict-transport-security", "content-security-policy", "x-frame-options",
    "x-content-type-options", "referrer-policy", "permissions-policy",
)

USER_AGENT = "Mozilla/5.0 (compatible; OmniVision security scanner)"


def detect_cdn(headers: Mapping[str, str]) -> Optional[str]:
    """Name the CDN in front of a site, judging by its response headers."""
    lowered = {key.lower(): str(value).lower() for key, value in headers.items()}
    server = lowered.get("server", "")
    via = lowered.get("via", "")

    if "cf-ray" in lowered or "cloudflare" in server:
        return "Cloudflare"
    if "x-amz-cf-id" in lowered or "cloudfront" in via or "cloudfront" in server:
        return "Amazon CloudFront"
    if "akamai" in server or any(key.startswith("x-akamai") for key in lowered):
        return "Akamai"
    served_by = lowered.get("x-served-by", "")
    if "x-fastly-request-id" in lowered or "fastly" in served_by or "fastly" in via:
        return "Fastly"
    # Fastly cache nodes identify themselves as "cache-<pop>-..." behind Varnish.
    if served_by.startswith("cache-") and ("varnish" in via or "x-timer" in lowered):
        return "Fastly"
    if "x-azure-ref" in lowered:
        return "Azure Front Door"
    return None


def analyze_headers(headers: Mapping[str, str]) -> List[Dict]:
    """Report missing security headers."""
    lowered = {key.lower(): str(value) for key, value in headers.items()}
    findings = []

    if "strict-transport-security" not in lowered:
        findings.append(
            make_finding(
                "MEDIUM",
                "HTTP Security Headers",
                "HSTS not enabled, potential SSL/TLS downgrade risk",
                "http_headers.no_hsts",
            )
        )

    csp = lowered.get("content-security-policy", "").lower()
    if "x-frame-options" not in lowered and "frame-ancestors" not in csp:
        findings.append(
            make_finding(
                "LOW",
                "HTTP Security Headers",
                "No X-Frame-Options header or CSP frame-ancestors directive, potential clickjacking risk",
                "http_headers.no_clickjacking_protection",
            )
        )

    if lowered.get("x-content-type-options", "").strip().lower() != "nosniff":
        findings.append(
            make_finding(
                "LOW",
                "HTTP Security Headers",
                "X-Content-Type-Options is not set to nosniff",
                "http_headers.no_content_type_options",
            )
        )
    return findings


async def check_http_headers(domain: str, session: Any = None, timeout: float = 10.0) -> Dict:
    """Fetch https://<domain>/ and evaluate its response headers."""
    results: Dict = {"url": f"https://{domain}/", "status": None, "cdn": None, "findings": []}

    own_session = session is None
    if own_session:
        session = make_session()
    try:
        async with session.get(
            results["url"],
            headers={"User-Agent": USER_AGENT},
            allow_redirects=True,
            timeout=aiohttp.ClientTimeout(total=timeout),
        ) as response:
            headers = dict(response.headers)
            results["status"] = response.status
            results["final_url"] = str(response.url)
    except (aiohttp.ClientError, asyncio.TimeoutError) as exc:
        logger.info("HTTP header check failed for %s: %s", domain, exc)
        results["error"] = f"Could not fetch {results['url']}: {type(exc).__name__}"
        results["report"] = {"title": REPORT_TITLE, "lines": []}
        return results
    finally:
        if own_session:
            await session.close()

    results["cdn"] = detect_cdn(headers)
    results["findings"] = analyze_headers(headers)
    lowered = {key.lower() for key in headers}
    results["present"] = [name for name in SECURITY_HEADERS if name in lowered]
    results["missing"] = [name for name in SECURITY_HEADERS if name not in lowered]
    results["report"] = {"title": REPORT_TITLE, "lines": [
        f"URL: {results.get('final_url') or results['url']} (status {results['status']})",
        f"Present: {', '.join(results['present']) or 'none'}",
        f"Missing: {', '.join(results['missing']) or 'none'}",
    ]}
    return results
