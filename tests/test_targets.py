import socket

import pytest

from conftest import run
from omnivision import targets
from omnivision.targets import (
    InvalidTarget,
    get_ips_from_subnet,
    is_public_ip,
    is_valid_hostname,
    is_valid_ip_or_cidr,
    normalize_domain,
    parse_target,
    registrable_domain,
    resolve_domain,
    split_domain,
)


@pytest.mark.parametrize("value", ["1.2.3.4", "10.0.0.0/8", "192.168.1.5/24", "::1", "2001:db8::/32"])
def test_valid_ip_or_cidr(value):
    assert is_valid_ip_or_cidr(value)


@pytest.mark.parametrize("value", ["example.com", "1.2.3", "999.1.1.1", "1.2.3.4/33", ""])
def test_invalid_ip_or_cidr(value):
    assert not is_valid_ip_or_cidr(value)


@pytest.mark.parametrize("name", ["example.com", "a.b.c.example.co.uk", "xn--bcher-kva.de", "EXAMPLE.COM", "example.com."])
def test_valid_hostnames(name):
    assert is_valid_hostname(name)


@pytest.mark.parametrize(
    "name",
    ["localhost", "-bad.com", "bad-.com", "ex ample.com", "exa$mple.com", "a..com", "", "a" * 64 + ".com",
     "exam(ple.com", "ex@mple.com", "ex|mple.com"],
)
def test_invalid_hostnames(name):
    assert not is_valid_hostname(name)


@pytest.mark.parametrize(
    "raw, expected",
    [
        ("Example.COM", "example.com"),
        ("https://www.example.com/path?q=1", "www.example.com"),
        ("http://example.com:8080/", "example.com"),
        ("example.com/path", "example.com"),
        ("example.com:443", "example.com"),
        ("example.com.", "example.com"),
        ("  example.com  ", "example.com"),
    ],
)
def test_normalize_domain(raw, expected):
    assert normalize_domain(raw) == expected


@pytest.mark.parametrize(
    "domain, expected",
    [
        ("example.com", ("example", "com")),
        ("www.example.com", ("example", "com")),
        ("example.co.uk", ("example", "co.uk")),
        ("shop.example.co.uk", ("example", "co.uk")),
        ("example.com.au", ("example", "com.au")),
        ("co.uk", ("co", "uk")),
    ],
)
def test_split_domain(domain, expected):
    assert split_domain(domain) == expected


def test_split_domain_rejects_single_label():
    with pytest.raises(InvalidTarget):
        split_domain("localhost")


def test_registrable_domain():
    assert registrable_domain("a.b.example.co.uk") == "example.co.uk"


def test_subnet_hosts_and_limit():
    ips, truncated = get_ips_from_subnet("192.168.1.0/30")
    assert ips == ["192.168.1.1", "192.168.1.2"] and not truncated

    ips, truncated = get_ips_from_subnet("10.0.0.0/24", max_hosts=5)
    assert ips == ["10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5"] and truncated


def test_subnet_exactly_at_limit_is_not_truncated():
    ips, truncated = get_ips_from_subnet("10.0.0.0/29", max_hosts=6)
    assert len(ips) == 6 and not truncated


def test_huge_subnet_does_not_materialize_every_host():
    ips, truncated = get_ips_from_subnet("10.0.0.0/8", max_hosts=3)
    assert len(ips) == 3 and truncated


def test_subnet_with_host_bits_set():
    ips, _ = get_ips_from_subnet("192.168.1.77/30")
    assert ips == ["192.168.1.77", "192.168.1.78"]


@pytest.mark.parametrize("ip, public", [("8.8.8.8", True), ("10.1.2.3", False), ("192.168.0.1", False),
                                        ("127.0.0.1", False), ("169.254.1.1", False), ("garbage", False)])
def test_is_public_ip(ip, public):
    assert is_public_ip(ip) is public


def test_parse_target_domain():
    target = parse_target("https://WWW.Example.com/login")
    assert (target.type, target.value, target.ips) == ("domain", "www.example.com", [])


def test_parse_target_ip():
    target = parse_target(" 8.8.8.8 ")
    assert (target.type, target.value, target.ips) == ("ip", "8.8.8.8", ["8.8.8.8"])


def test_parse_target_subnet():
    target = parse_target("192.168.1.0/24", max_hosts=10)
    assert target.type == "subnet" and len(target.ips) == 10 and target.truncated


@pytest.mark.parametrize("raw", ["", "   ", "not a domain", "exa$mple.com", "localhost", "http://"])
def test_parse_target_rejects_garbage(raw):
    with pytest.raises(InvalidTarget):
        parse_target(raw)


class _Loop:
    def __init__(self, result=None, error=None):
        self.result, self.error = result, error

    async def getaddrinfo(self, host, port, **kwargs):
        if self.error:
            raise self.error
        return self.result


def _info(ip):
    return (socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 0))


def test_resolve_domain_returns_unique_addresses(monkeypatch):
    loop = _Loop([_info("1.1.1.1"), _info("1.1.1.1"), _info("2.2.2.2")])
    monkeypatch.setattr(targets.asyncio, "get_running_loop", lambda: loop)
    assert run(resolve_domain("example.com")) == ["1.1.1.1", "2.2.2.2"]


def test_resolve_domain_failure_returns_empty(monkeypatch):
    loop = _Loop(error=socket.gaierror("nope"))
    monkeypatch.setattr(targets.asyncio, "get_running_loop", lambda: loop)
    assert run(resolve_domain("nope.invalid")) == []
