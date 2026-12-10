"""Download and cache public threat feeds.

A feed is fetched at most once per scan, and at most once per ``ttl`` across
scans when a cache directory is configured.
"""
from __future__ import annotations

import asyncio
import logging
import re
import time
from pathlib import Path
from typing import Any, Dict, Optional

from .http import get_text

logger = logging.getLogger(__name__)

USER_AGENT = "omnivision-scanner"


class FeedCache:
    def __init__(self, session: Any, cache_dir: Optional[str] = None, ttl: float = 6 * 3600.0,
                 timeout: float = 30.0):
        self.session = session
        self.cache_dir = Path(cache_dir) if cache_dir else None
        self.ttl = ttl
        self.timeout = timeout
        self._pending: Dict[str, "asyncio.Future[Optional[str]]"] = {}

    def _path(self, name: str) -> Optional[Path]:
        if self.cache_dir is None:
            return None
        return self.cache_dir / (re.sub(r"[^A-Za-z0-9_.-]", "_", name) + ".cache")

    def _read_disk(self, name: str, allow_stale: bool = False) -> Optional[str]:
        path = self._path(name)
        try:
            if path is None or not path.is_file():
                return None
            if not allow_stale and time.time() - path.stat().st_mtime > self.ttl:
                return None
            return path.read_text(encoding="utf-8")
        except OSError:
            return None

    def _write_disk(self, name: str, text: str) -> None:
        path = self._path(name)
        if path is None:
            return
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        except OSError as exc:
            logger.debug("Could not cache feed %s: %s", name, exc)

    async def _fetch(self, name: str, url: str, headers: Optional[Dict[str, str]]) -> Optional[str]:
        cached = self._read_disk(name)
        if cached is not None:
            return cached
        request_headers = {"User-Agent": USER_AGENT, **(headers or {})}
        status, body, _ = await get_text(
            self.session, url, headers=request_headers, timeout=self.timeout, max_bytes=50_000_000
        )
        if status == 200:
            self._write_disk(name, body)
            return body
        logger.warning("Could not download feed %s: %s", name, f"HTTP {status}" if status else body)
        # An out-of-date copy is better than no data.
        return self._read_disk(name, allow_stale=True)

    async def get(self, name: str, url: str, headers: Optional[Dict[str, str]] = None) -> Optional[str]:
        """Return the feed text, or None when it cannot be obtained."""
        if name not in self._pending:
            self._pending[name] = asyncio.ensure_future(self._fetch(name, url, headers))
        return await self._pending[name]
