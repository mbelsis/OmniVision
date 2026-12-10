import aiohttp
import pytest

from conftest import FakeResponse, FakeSession, run
from omnivision.checks.http_headers import analyze_headers, check_http_headers, detect_cdn

SECURE = {
    "Strict-Transport-Security": "max-age=31536000",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
}


def keys(findings):
    return sorted(f["risk_key"] for f in findings)


def test_secure_headers_produce_no_findings():
    assert analyze_headers(SECURE) == []


def test_all_headers_missing():
    assert keys(analyze_headers({})) == [
        "http_headers.no_clickjacking_protection",
        "http_headers.no_content_type_options",
        "http_headers.no_hsts",
    ]


def test_header_names_are_case_insensitive():
    assert analyze_headers({k.lower(): v for k, v in SECURE.items()}) == []
    assert analyze_headers({k.upper(): v for k, v in SECURE.items()}) == []


def test_csp_frame_ancestors_counts_as_clickjacking_protection():
    headers = dict(SECURE)
    del headers["X-Frame-Options"]
    headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'"
    assert analyze_headers(headers) == []


def test_wrong_content_type_options_value_is_flagged():
    headers = dict(SECURE, **{"X-Content-Type-Options": "sniff"})
    assert keys(analyze_headers(headers)) == ["http_headers.no_content_type_options"]


@pytest.mark.parametrize(
    "headers, expected",
    [
        ({"CF-RAY": "8a1b2c3d4e5f-ATH", "Server": "cloudflare"}, "Cloudflare"),
        ({"Server": "cloudflare"}, "Cloudflare"),
        ({"X-Amz-Cf-Id": "abc"}, "Amazon CloudFront"),
        ({"Via": "1.1 abc.cloudfront.net (CloudFront)"}, "Amazon CloudFront"),
        ({"Server": "AkamaiGHost"}, "Akamai"),
        ({"X-Served-By": "cache-fra-eddf8230060-FRA", "Via": "1.1 varnish"}, "Fastly"),
        ({"X-Served-By": "cache-01"}, None),
        ({"X-Served-By": "cache-fastly-1"}, "Fastly"),
        ({"X-Azure-Ref": "abc"}, "Azure Front Door"),
        ({"Server": "nginx"}, None),
        ({}, None),
    ],
)
def test_detect_cdn(headers, expected):
    assert detect_cdn(headers) == expected


def test_check_http_headers_success():
    headers = dict(SECURE, **{"CF-RAY": "abc-ATH"})
    session = FakeSession({"https://example.com/": FakeResponse(200, headers=headers)})
    result = run(check_http_headers("example.com", session))
    assert result["status"] == 200
    assert result["cdn"] == "Cloudflare"
    assert result["findings"] == []
    assert "error" not in result
    assert session.calls[0]["headers"]["User-Agent"]


def test_check_http_headers_reports_missing_headers_without_cloudflare():
    # The old check only ran when the site was behind Cloudflare.
    session = FakeSession({"https://example.com/": FakeResponse(200, headers={"Server": "nginx"})})
    result = run(check_http_headers("example.com", session))
    assert result["cdn"] is None
    assert len(result["findings"]) == 3


def test_check_http_headers_connection_failure():
    session = FakeSession({"https://example.com/": aiohttp.ClientConnectionError("refused")})
    result = run(check_http_headers("example.com", session))
    assert "Could not fetch" in result["error"]
    assert result["findings"] == []
