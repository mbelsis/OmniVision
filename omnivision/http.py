"""Small HTTP helper shared by the API lookups."""
from __future__ import annotations

import asyncio
import logging
import ssl
from typing import Any, Mapping, Optional, Tuple

import aiohttp

logger = logging.getLogger(__name__)

USER_AGENT = "omnivision-scanner"


def make_ssl_context() -> ssl.SSLContext:
    """A verifying TLS context that uses the certifi CA bundle when available.

    Operating system trust stores are often out of date, which makes valid
    certificates look untrusted.
    """
    try:
        import certifi
        return ssl.create_default_context(cafile=certifi.where())
    except (ImportError, OSError, ssl.SSLError):
        return ssl.create_default_context()


def make_session() -> aiohttp.ClientSession:
    """An HTTP session with the shared TLS context and an identifying User-Agent."""
    return aiohttp.ClientSession(
        connector=aiohttp.TCPConnector(ssl=make_ssl_context()),
        headers={"User-Agent": USER_AGENT},
    )

_RETRY_STATUSES = frozenset({429, 500, 502, 503, 504})


async def get_json(
    session: Any,
    url: str,
    *,
    headers: Optional[Mapping[str, str]] = None,
    params: Optional[Mapping[str, str]] = None,
    timeout: float = 15.0,
    attempts: int = 2,
    delay: float = 3.0,
) -> Tuple[Optional[int], Any]:
    """GET a URL and decode a JSON body.

    Returns ``(status, data)``. ``data`` is None when the body is not JSON.
    On a network failure after all attempts, returns ``(None, error message)``.
    Timeouts and 429/5xx responses are retried.
    """
    attempts = max(1, attempts)
    last_error = "request failed"
    for attempt in range(1, attempts + 1):
        try:
            async with session.get(
                url,
                headers=headers,
                params=params,
                timeout=aiohttp.ClientTimeout(total=timeout),
            ) as response:
                status = response.status
                if status in _RETRY_STATUSES and attempt < attempts:
                    logger.debug("HTTP %s from %s, retrying", status, url)
                    await asyncio.sleep(delay)
                    continue
                try:
                    data = await response.json(content_type=None)
                except ValueError:
                    data = None
                return status, data
        except asyncio.TimeoutError:
            last_error = "request timed out"
        except aiohttp.ClientError as exc:
            last_error = f"{type(exc).__name__}: {exc}"
        if attempt < attempts:
            await asyncio.sleep(delay)
    return None, last_error


async def post_json(
    session: Any,
    url: str,
    *,
    headers: Optional[Mapping[str, str]] = None,
    params: Optional[Mapping[str, str]] = None,
    data: Any = None,
    json_body: Any = None,
    timeout: float = 15.0,
) -> Tuple[Optional[int], Any]:
    """POST form data or JSON and decode a JSON reply. Same return shape as get_json."""
    try:
        async with session.post(
            url,
            headers=headers,
            params=params,
            data=data,
            json=json_body,
            timeout=aiohttp.ClientTimeout(total=timeout),
        ) as response:
            try:
                body = await response.json(content_type=None)
            except ValueError:
                body = None
            return response.status, body
    except asyncio.TimeoutError:
        return None, "request timed out"
    except aiohttp.ClientError as exc:
        return None, f"{type(exc).__name__}: {exc}"


async def get_text(
    session: Any,
    url: str,
    *,
    headers: Optional[Mapping[str, str]] = None,
    timeout: float = 15.0,
    max_bytes: int = 5_000_000,
    allow_redirects: bool = True,
) -> Tuple[Optional[int], str, Mapping[str, str]]:
    """GET a URL as text. Returns (status, body, headers); status None on failure."""
    try:
        async with session.get(
            url,
            headers=headers,
            allow_redirects=allow_redirects,
            timeout=aiohttp.ClientTimeout(total=timeout),
        ) as response:
            raw = await response.content.read(max_bytes)
            return response.status, raw.decode("utf-8", "replace"), response.headers
    except asyncio.TimeoutError:
        return None, "request timed out", {}
    except (aiohttp.ClientError, UnicodeError, ValueError) as exc:
        return None, f"{type(exc).__name__}: {exc}", {}
