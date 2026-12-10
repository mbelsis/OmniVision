import aiohttp
import pytest

from conftest import FakeResponse, FakeSession, run
from omnivision.checks.cloud import candidate_names, check_cloud_exposure, classify_status, storage_urls


def test_candidate_names():
    assert candidate_names("www.example.com") == ["example", "example-com", "example.com"]
    assert candidate_names("shop.example.co.uk") == ["example", "example-co-uk", "example.co.uk"]


def test_storage_urls_use_valid_names():
    urls = storage_urls("example.com")
    by_type = {}
    for storage_type, name, url in urls:
        by_type.setdefault(storage_type, []).append(url)
    assert by_type["s3_buckets"] == [
        "https://s3.amazonaws.com/example",
        "https://s3.amazonaws.com/example-com",
        "https://s3.amazonaws.com/example.com",
    ]
    # Azure account names cannot contain dots or hyphens.
    assert by_type["azure_blobs"] == [
        "https://example.blob.core.windows.net",
        "https://examplecom.blob.core.windows.net",
    ]
    assert len(set(u for _, _, u in urls)) == len(urls)


def test_azure_names_outside_length_limits_are_skipped():
    assert not [u for t, _, u in storage_urls("ab.com") if t == "azure_blobs" and "//ab." in u]
    long_name = "a" * 30 + ".com"
    assert not [u for t, _, u in storage_urls(long_name) if t == "azure_blobs"]


@pytest.mark.parametrize(
    "storage_type, status, expected",
    [
        ("s3_buckets", 200, "public"),
        ("s3_buckets", 403, "private"),
        ("s3_buckets", 301, "private"),
        ("s3_buckets", 404, None),
        ("s3_buckets", None, None),
        ("gcp_storage", 200, "public"),
        ("gcp_storage", 401, "private"),
        ("gcp_storage", 404, None),
        ("azure_blobs", 400, "private"),
        ("azure_blobs", None, None),
    ],
)
def test_classify_status(storage_type, status, expected):
    assert classify_status(storage_type, status) == expected


def test_nothing_found():
    session = FakeSession({"https://example.blob.core.windows.net": aiohttp.ClientConnectionError("dns"),
                           "https://examplecom.blob.core.windows.net": aiohttp.ClientConnectionError("dns")})
    result = run(check_cloud_exposure("example.com", session))
    assert result["findings"] == []
    assert not any(result["cloud_assets"].values())
    assert all(call["method"] == "HEAD" for call in session.calls if "github" not in call["url"])


def test_private_bucket_is_informational_and_public_bucket_is_scored():
    session = FakeSession({
        "https://s3.amazonaws.com/example-com": FakeResponse(403),
        "https://storage.googleapis.com/example": FakeResponse(200),
        "https://example.blob.core.windows.net": aiohttp.ClientConnectionError("dns"),
        "https://examplecom.blob.core.windows.net": aiohttp.ClientConnectionError("dns"),
    })
    result = run(check_cloud_exposure("example.com", session))

    assert result["cloud_assets"]["s3_buckets"] == [
        {"name": "example-com", "url": "https://s3.amazonaws.com/example-com", "access": "private"}
    ]
    assert result["cloud_assets"]["gcp_storage"][0]["access"] == "public"

    by_severity = {f["severity"]: f for f in result["findings"]}
    assert set(by_severity) == {"INFO", "MEDIUM"}
    assert by_severity["MEDIUM"]["risk_key"] == "cloud_exposure.public_storage"
    assert "confirm whether it is yours" in by_severity["MEDIUM"]["finding"]
    assert "risk_key" not in by_severity["INFO"]   # a 403 used to be scored as exposure


def test_prefix_routes_do_not_bleed_between_candidates():
    # "example" must not match the route for "example-com".
    session = FakeSession({"https://s3.amazonaws.com/example-com": FakeResponse(200)})
    urls = [u for u in (c["url"] for c in session.calls)]
    result = run(check_cloud_exposure("example.com", session))
    names = [a["name"] for a in result["cloud_assets"]["s3_buckets"]]
    assert names == ["example-com"], urls


def test_github_org_lookup_uses_the_name_not_the_domain():
    session = FakeSession({
        "https://api.github.com/orgs/example": FakeResponse(
            200, {"html_url": "https://github.com/example", "public_repos": 12}
        ),
    })
    result = run(check_cloud_exposure("example.com", session))
    assert "https://api.github.com/orgs/example" in session.urls("GET")
    assert result["cloud_assets"]["github"] == [
        {"type": "organization", "name": "example", "url": "https://github.com/example", "public_repos": 12}
    ]
    github_findings = [f for f in result["findings"] if f["category"] == "Source Code Exposure"]
    assert len(github_findings) == 1 and "risk_key" not in github_findings[0]


def test_github_org_without_public_repos_has_no_finding():
    session = FakeSession({
        "https://api.github.com/orgs/example": FakeResponse(200, {"html_url": "u", "public_repos": 0}),
    })
    result = run(check_cloud_exposure("example.com", session))
    assert not [f for f in result["findings"] if f["category"] == "Source Code Exposure"]
