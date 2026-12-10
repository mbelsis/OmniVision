"""Cloud asset discovery: storage buckets and a GitHub organization.

Bucket and account names are guessed from the domain, so a hit means "an
asset with this name exists", not proof that it belongs to the target.
"""
from __future__ import annotations

import asyncio
import logging
import re
from typing import Any, Dict, List, Optional, Tuple

import aiohttp

from ..findings import make_finding
from ..http import get_json, make_session
from ..targets import split_domain

logger = logging.getLogger(__name__)

_LABELS = {
    "s3_buckets": "Amazon S3 bucket",
    "azure_blobs": "Azure storage account",
    "gcp_storage": "Google Cloud Storage bucket",
}


def candidate_names(domain: str) -> List[str]:
    """Names an organization would plausibly use for its cloud assets."""
    name, _suffix = split_domain(domain)
    registrable = ".".join(split_domain(domain))
    candidates = [name, registrable.replace(".", "-"), registrable]
    unique: List[str] = []
    for candidate in candidates:
        if candidate not in unique:
            unique.append(candidate)
    return unique


def storage_urls(domain: str) -> List[Tuple[str, str, str]]:
    """Return (storage type, asset name, URL) for every candidate to probe."""
    urls: List[Tuple[str, str, str]] = []
    for name in candidate_names(domain):
        # Path-style URLs keep TLS valid for bucket names that contain dots.
        urls.append(("s3_buckets", name, f"https://s3.amazonaws.com/{name}"))
        urls.append(("gcp_storage", name, f"https://storage.googleapis.com/{name}"))
        # Azure account names are 3-24 lower-case letters and digits.
        account = re.sub(r"[^a-z0-9]", "", name)
        if 3 <= len(account) <= 24:
            url = f"https://{account}.blob.core.windows.net"
            if all(existing[2] != url for existing in urls):
                urls.append(("azure_blobs", account, url))
    return urls


def classify_status(storage_type: str, status: Optional[int]) -> Optional[str]:
    """Classify a probe result as 'public', 'private' or None (not found)."""
    if status is None:
        return None
    if storage_type == "azure_blobs":
        # The hostname only resolves when the account exists. Public access is
        # per container, so it cannot be judged from the account root.
        return "private"
    if status == 200:
        return "public"
    if status in (301, 307, 401, 403):
        return "private"
    return None


async def _probe(session: Any, url: str, timeout: float) -> Optional[int]:
    try:
        async with session.head(
            url, allow_redirects=False, timeout=aiohttp.ClientTimeout(total=timeout)
        ) as response:
            return response.status
    except (aiohttp.ClientError, asyncio.TimeoutError) as exc:
        logger.debug("Probe failed for %s: %s", url, exc)
        return None


async def _check_github(session: Any, domain: str, timeout: float) -> Optional[Dict]:
    org = split_domain(domain)[0]
    status, data = await get_json(
        session,
        f"https://api.github.com/orgs/{org}",
        headers={"Accept": "application/vnd.github+json", "User-Agent": "omnivision"},
        timeout=timeout,
        attempts=1,
    )
    if status != 200 or not isinstance(data, dict):
        return None
    return {
        "type": "organization",
        "name": org,
        "url": data.get("html_url"),
        "public_repos": data.get("public_repos", 0) or 0,
    }


async def check_cloud_exposure(domain: str, session: Any = None, timeout: float = 10.0) -> Dict:
    """Check for cloud assets named after the domain."""
    results: Dict = {
        "cloud_assets": {"github": [], "s3_buckets": [], "azure_blobs": [], "gcp_storage": []},
        "findings": [],
    }

    own_session = session is None
    if own_session:
        session = make_session()
    try:
        github = await _check_github(session, domain, timeout)
        probes = storage_urls(domain)
        statuses = await asyncio.gather(*(_probe(session, url, timeout) for _, _, url in probes))
    finally:
        if own_session:
            await session.close()

    if github:
        results["cloud_assets"]["github"].append(github)
        if github["public_repos"] > 0:
            results["findings"].append(
                make_finding(
                    "INFO",
                    "Source Code Exposure",
                    f"GitHub organization '{github['name']}' has {github['public_repos']} public repositories",
                )
            )

    for (storage_type, name, url), status in zip(probes, statuses):
        access = classify_status(storage_type, status)
        if access is None:
            continue
        results["cloud_assets"][storage_type].append({"name": name, "url": url, "access": access})
        label = _LABELS[storage_type]
        if access == "public":
            results["findings"].append(
                make_finding(
                    "MEDIUM",
                    "Cloud Storage",
                    f"A publicly listable {label} named '{name}' exists; confirm whether it is yours: {url}",
                    "cloud_exposure.public_storage",
                )
            )
        else:
            results["findings"].append(
                make_finding(
                    "INFO",
                    "Cloud Storage",
                    f"{label} named '{name}' exists (not publicly listable): {url}",
                )
            )

    return results
