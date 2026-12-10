"""Web application exposure: redirects, cookies, disclosure and sensitive files."""
from __future__ import annotations

import asyncio
import logging
import re
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

from ..findings import make_finding
from ..http import get_text

logger = logging.getLogger(__name__)

USER_AGENT = "Mozilla/5.0 (compatible; OmniVision security scanner)"
_VERSION_RE = re.compile(r"\d+\.\d+")

# path -> (description, validator(status, body, content type))
def _git(body: str, ctype: str) -> bool:
    return body.lstrip().startswith("ref:") or bool(re.match(r"^[0-9a-f]{40}\s*$", body.strip()))


def _env(body: str, ctype: str) -> bool:
    if "html" in ctype or "<html" in body[:500].lower():
        return False
    return bool(re.search(r"^[A-Z][A-Z0-9_]{2,}\s*=", body, re.MULTILINE))


def _contains(*needles: str) -> Callable[[str, str], bool]:
    return lambda body, ctype: any(needle.lower() in body.lower() for needle in needles)


def _svn(body: str, ctype: str) -> bool:
    # An entries file starts with its format number; newer working copies say "svn:".
    return bool(re.match(r"^\d{1,2}\s*\n", body)) or "svn:wc:" in body


SENSITIVE_PATHS: Dict[str, Tuple[str, Callable[[str, str], bool]]] = {
    "/.git/HEAD": ("Git repository", _git),
    "/.git/config": ("Git repository configuration", _contains("[core]")),
    "/.env": ("environment file with secrets", _env),
    "/.svn/entries": ("Subversion metadata", _svn),
    "/.DS_Store": ("macOS directory listing file", _contains("Bud1")),
    "/server-status": ("Apache server-status page", _contains("Apache Server Status")),
    "/phpinfo.php": ("phpinfo() output", _contains("phpinfo()", "PHP Version")),
    "/.aws/credentials": ("AWS credentials file", _contains("aws_access_key_id")),
    "/wp-config.php.bak": ("WordPress configuration backup", _contains("DB_PASSWORD")),
    "/config.php.bak": ("PHP configuration backup", _contains("<?php")),
    "/backup.sql": ("database dump", _contains("INSERT INTO", "CREATE TABLE")),
    "/actuator/env": ("Spring Boot actuator environment", _contains("propertySources")),
    "/.htpasswd": ("password file", lambda body, ctype: bool(re.search(r"^[^:\s<]+:\$?[^\s<]+$", body, re.MULTILINE))
                   and "html" not in ctype),
    "/debug/pprof/": ("Go profiling endpoint", _contains("Types of profiles available")),
    "/telescope/requests": ("Laravel Telescope", _contains("Telescope")),
}


def get_all(headers: Any, name: str) -> List[str]:
    """Every value of a header that may repeat (Set-Cookie)."""
    getall = getattr(headers, "getall", None)
    if getall is not None:
        return list(getall(name, []))
    values = []
    for key, value in dict(headers).items():
        if key.lower() == name.lower():
            values.extend(value if isinstance(value, (list, tuple)) else [value])
    return values


def analyze_cookies(set_cookie_headers: List[str], https: bool = True) -> List[str]:
    """Describe cookies that lack Secure, HttpOnly or SameSite."""
    problems = []
    for header in set_cookie_headers:
        parts = [part.strip() for part in header.split(";")]
        name = parts[0].split("=", 1)[0]
        attributes = {part.split("=", 1)[0].lower() for part in parts[1:]}
        missing = []
        if https and "secure" not in attributes:
            missing.append("Secure")
        if "httponly" not in attributes:
            missing.append("HttpOnly")
        if "samesite" not in attributes:
            missing.append("SameSite")
        if missing:
            problems.append(f"{name} (missing {', '.join(missing)})")
    return problems


def analyze_disclosure(headers: Mapping[str, str]) -> List[str]:
    """Headers that reveal software versions."""
    lowered = {key.lower(): str(value) for key, value in dict(headers).items()}
    leaks = []
    server = lowered.get("server", "")
    if _VERSION_RE.search(server):
        leaks.append(f"Server: {server}")
    for name in ("x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator"):
        if lowered.get(name):
            leaks.append(f"{name}: {lowered[name]}")
    return leaks


async def probe_sensitive_paths(session: Any, base_url: str, timeout: float = 8.0,
                                concurrency: int = 5) -> List[Dict]:
    """Request well-known sensitive paths and keep the ones whose content confirms a leak."""
    semaphore = asyncio.Semaphore(concurrency)

    async def probe(path: str) -> Optional[Dict]:
        description, validator = SENSITIVE_PATHS[path]
        async with semaphore:
            status, body, headers = await get_text(
                session, base_url.rstrip("/") + path, headers={"User-Agent": USER_AGENT},
                timeout=timeout, max_bytes=100_000, allow_redirects=False)
        if status != 200:
            return None
        content_type = str(dict(headers).get("Content-Type", dict(headers).get("content-type", ""))).lower()
        try:
            if not validator(body, content_type):
                return None
        except Exception:
            return None
        return {"path": path, "description": description}

    hits = await asyncio.gather(*(probe(path) for path in SENSITIVE_PATHS))
    return [hit for hit in hits if hit]


async def check_web_security(domain: str, session: Any, *, timeout: float = 10.0,
                             probe_paths: bool = True, base_url: Optional[str] = None) -> Dict:
    """Check the web front door of a domain. ``probe_paths=False`` is the passive variant."""
    findings: List[Dict] = []
    lines: List[str] = []
    result: Dict[str, Any] = {}
    https_url = base_url or f"https://{domain}"
    request_headers = {"User-Agent": USER_AGENT}

    status, body, headers = await get_text(session, https_url + "/", headers=request_headers,
                                           timeout=timeout, max_bytes=500_000)
    if status is None:
        result["error"] = f"Could not fetch {https_url}/: {body}"
        result["findings"] = []
        return result
    result["status"] = status

    # Plain HTTP must redirect to HTTPS.
    if base_url is None:
        http_status, _, http_headers = await get_text(
            session, f"http://{domain}/", headers=request_headers, timeout=timeout,
            max_bytes=10_000, allow_redirects=False)
        location = str(dict(http_headers).get("Location", dict(http_headers).get("location", "")))
        if http_status is None:
            lines.append("HTTP (port 80): not reachable")
        elif http_status in (301, 302, 303, 307, 308) and location.lower().startswith("https://"):
            lines.append("HTTP (port 80): redirects to HTTPS")
        else:
            lines.append(f"HTTP (port 80): served without redirect to HTTPS (status {http_status})")
            findings.append(make_finding(
                "MEDIUM", "Web Security",
                f"http://{domain}/ does not redirect to HTTPS (status {http_status})",
                "web_security.no_https_redirect"))

    lowered = {key.lower(): str(value) for key, value in dict(headers).items()}

    cookies = analyze_cookies(get_all(headers, "Set-Cookie"), https=https_url.startswith("https"))
    result["cookie_problems"] = cookies
    if cookies:
        findings.append(make_finding("LOW", "Web Security",
                                     "Cookies set without security attributes: " + "; ".join(cookies[:5]),
                                     "web_security.insecure_cookies"))

    leaks = analyze_disclosure(headers)
    result["disclosure"] = leaks
    if leaks:
        lines.append("Software disclosed: " + "; ".join(leaks))
        findings.append(make_finding("LOW", "Web Security",
                                     "Response headers disclose software versions: " + "; ".join(leaks),
                                     "web_security.version_disclosure"))

    if "content-security-policy" not in lowered:
        findings.append(make_finding("LOW", "Web Security", "No Content-Security-Policy header",
                                     "web_security.no_csp"))
    missing_minor = [name for name in ("referrer-policy", "permissions-policy") if name not in lowered]
    if missing_minor:
        findings.append(make_finding("INFO", "Web Security",
                                     "Optional hardening headers not set: " + ", ".join(missing_minor)))

    # security.txt (RFC 9116)
    sec_status, sec_body, _ = await get_text(session, https_url + "/.well-known/security.txt",
                                             headers=request_headers, timeout=timeout, max_bytes=20_000)
    result["security_txt"] = sec_status == 200 and "contact:" in sec_body.lower()
    lines.append(f"security.txt: {'present' if result['security_txt'] else 'missing'}")
    if not result["security_txt"]:
        findings.append(make_finding(
            "INFO", "Web Security",
            "No security.txt file; researchers have no published way to report vulnerabilities"))

    if probe_paths:
        exposed = await probe_sensitive_paths(session, https_url, timeout)
        result["exposed_files"] = exposed
        lines.append(f"Sensitive files exposed: {len(exposed)} of {len(SENSITIVE_PATHS)} paths checked")
        for hit in exposed:
            findings.append(make_finding(
                "CRITICAL" if hit["path"] in ("/.env", "/.aws/credentials", "/.git/HEAD", "/.git/config",
                                               "/backup.sql", "/.htpasswd") else "HIGH",
                "Web Security",
                f"Exposed {hit['description']}: {https_url}{hit['path']}",
                "web_security.exposed_sensitive_file"))

    result["findings"] = findings
    result["report"] = {"title": "WEB SECURITY", "lines": lines}
    return result
