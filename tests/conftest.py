"""Shared test helpers. No test touches the network."""
import asyncio
from typing import Any, Callable, Dict, List, Optional

import pytest


def run(coro):
    """Run a coroutine to completion."""
    return asyncio.run(coro)


class FakeResponse:
    def __init__(self, status: int = 200, json_data: Any = None, headers: Optional[Dict[str, str]] = None,
                 url: str = "", bad_json: bool = False, text: Any = ""):
        self.status = status
        self._json = json_data
        self.headers = headers or {}
        self.url = url
        self._bad_json = bad_json
        self._body = text

    @property
    def content(self):
        return self

    async def read(self, n=-1):
        data = self._body if isinstance(self._body, bytes) else str(self._body).encode()
        return data if n < 0 else data[:n]

    async def json(self, content_type=None):
        if self._bad_json:
            raise ValueError("not json")
        return self._json

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


class _Raise:
    def __init__(self, exc: BaseException):
        self.exc = exc

    async def __aenter__(self):
        raise self.exc

    async def __aexit__(self, *exc):
        return False


class FakeSession:
    """Stands in for aiohttp.ClientSession.

    ``routes`` maps a URL prefix to a FakeResponse, an exception, a list of
    those (returned in order, the last one repeating) or a callable taking
    (method, url, kwargs). Unmatched URLs return 404.
    """

    def __init__(self, routes: Optional[Dict[str, Any]] = None):
        self.routes = dict(routes or {})
        self.calls: List[Dict[str, Any]] = []
        self.closed = False

    def _resolve(self, method: str, url: str, kwargs: Dict[str, Any]):
        self.calls.append({"method": method, "url": url, **kwargs})
        match = None
        for prefix in sorted(self.routes, key=len, reverse=True):
            if url.startswith(prefix):
                match = self.routes[prefix]
                break
        if match is None:
            return FakeResponse(404, url=url)
        if isinstance(match, list):
            match = match.pop(0) if len(match) > 1 else match[0]
        if callable(match) and not isinstance(match, (FakeResponse, BaseException)):
            match = match(method, url, kwargs)
        if isinstance(match, BaseException):
            return _Raise(match)
        if not match.url:
            match.url = url
        return match

    def get(self, url: str, **kwargs):
        return self._resolve("GET", url, kwargs)

    def post(self, url: str, **kwargs):
        return self._resolve("POST", url, kwargs)

    def head(self, url: str, **kwargs):
        return self._resolve("HEAD", url, kwargs)

    async def close(self):
        self.closed = True

    def urls(self, method: Optional[str] = None) -> List[str]:
        return [c["url"] for c in self.calls if method is None or c["method"] == method]


class NetworkAccessInTest(RuntimeError):
    pass


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    """Fail loudly if a test tries to reach the network."""
    import socket

    def blocked(*args, **kwargs):
        raise NetworkAccessInTest("tests must not open network connections")

    for name in ("connect", "connect_ex", "sendto"):
        monkeypatch.setattr(socket.socket, name, blocked)
    monkeypatch.setattr(socket, "getaddrinfo", blocked)


@pytest.fixture
def fake_session():
    return FakeSession


@pytest.fixture
def response():
    return FakeResponse


def make_lookup(records: Dict[tuple, Any]) -> Callable:
    """Build a DNS lookup from {(name, rdtype): [values] or Exception}."""

    async def lookup(name: str, rdtype: str):
        value = records.get((name, rdtype), [])
        if isinstance(value, Exception):
            raise value
        return list(value)

    return lookup
