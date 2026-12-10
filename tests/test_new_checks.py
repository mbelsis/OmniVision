"""Tests for email hardening, DNS hardening, subdomains, web exposure and TLS depth."""
import base64
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from conftest import FakeResponse, FakeSession, make_lookup, run
from omnivision.checks import dns_hardening, email_security, subdomains, tls, web_security
from omnivision.checks.dns import LookupFailed

NOW = datetime(2026, 6, 15, tzinfo=timezone.utc)


def keys(findings):
    return [f.get("risk_key") for f in findings if f.get("risk_key")]


def dkim_record(bits):
    if bits < 1024:
        # The library refuses to generate keys this weak, so build the public key from numbers.
        public_key = rsa.RSAPublicNumbers(65537, (1 << (bits - 1)) | 0x1234567).public_key()
    else:
        public_key = rsa.generate_private_key(public_exponent=65537, key_size=bits).public_key()
    der = public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return "v=DKIM1; k=rsa; p=" + base64.b64encode(der).decode()


# --- email hardening --------------------------------------------------------

def test_parse_tags():
    assert email_security.parse_tags("v=DMARC1; p=reject; sp = none ;pct=50") == {
        "v": "DMARC1", "p": "reject", "sp": "none", "pct": "50"}


def test_spf_lookup_count_follows_includes_and_survives_loops():
    lookup = make_lookup({
        ("example.com", "TXT"): ["v=spf1 include:a.test include:b.test a mx ip4:1.2.3.4 exists:%{i}.x.test -all"],
        ("a.test", "TXT"): ["v=spf1 include:c.test mx:mail.a.test ~all"],
        ("b.test", "TXT"): ["v=spf1 redirect=example.com"],       # loop back to the start
        ("c.test", "TXT"): ["v=spf1 ip4:10.0.0.0/8 -all"],
    })
    # example: 2 includes + a + mx + exists = 5; a.test: include + mx = 2; b.test: redirect = 1
    assert run(email_security.count_spf_lookups("example.com", lookup)) == 8
    assert run(email_security.count_spf_lookups("nospf.test", lookup)) == 0


def test_dkim_key_bits():
    assert email_security.dkim_key_bits(dkim_record(1024)) == 1024
    assert email_security.dkim_key_bits("v=DKIM1; p=") == 0               # revoked key
    assert email_security.dkim_key_bits("v=DKIM1; p=!!!notbase64") is None
    ed = "v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="
    assert email_security.dkim_key_bits(ed) is None


def test_parse_mta_sts_policy():
    policy = email_security.parse_mta_sts_policy("version: STSv1\nmode: enforce\nmx: a.test\nmx: *.b.test\nmax_age: 86400\n")
    assert policy == {"version": "STSv1", "mode": "enforce", "mx": ["a.test", "*.b.test"], "max_age": "86400"}


HARDENED = {
    ("example.com", "MX"): ["mx1.example.com", "mx2.example.com"],
    ("example.com", "TXT"): ["v=spf1 include:_spf.example.com -all"],
    ("_spf.example.com", "TXT"): ["v=spf1 ip4:192.0.2.0/24 -all"],
    ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=reject; rua=mailto:d@example.com"],
    ("_mta-sts.example.com", "TXT"): ["v=STSv1; id=20260101"],
    ("_smtp._tls.example.com", "TXT"): ["v=TLSRPTv1; rua=mailto:t@example.com"],
    ("default._bimi.example.com", "TXT"): ["v=BIMI1; l=https://example.com/logo.svg"],
}
STS_URL = "https://mta-sts.example.com/.well-known/mta-sts.txt"


def email_check(records, session=None, probe="default", selectors=("default", "s1")):
    async def offers_starttls(host):
        return True

    session = session or FakeSession({STS_URL: FakeResponse(200, text="version: STSv1\nmode: enforce\nmx: mx1.example.com\n")})
    return run(email_security.check_email_security(
        "example.com", session, make_lookup(records),
        smtp_probe=offers_starttls if probe == "default" else probe, selectors=list(selectors)))


def test_hardened_domain_has_no_scored_findings():
    records = dict(HARDENED)
    records[("default._domainkey.example.com", "TXT")] = [dkim_record(2048)]
    result = email_check(records)
    assert keys(result["findings"]) == []
    assert result["dkim"] == [{"selector": "default", "bits": 2048}]
    assert result["mta_sts"] == {"record": True, "mode": "enforce"} and result["tls_rpt"] and result["bimi"]
    assert result["starttls"] == {"mx1.example.com": True, "mx2.example.com": True}
    assert "MTA-STS: enforced" in result["report"]["lines"]


def test_weak_and_short_dkim_keys():
    records = dict(HARDENED)
    records[("default._domainkey.example.com", "TXT")] = [dkim_record(512)]
    records[("s1._domainkey.example.com", "TXT")] = [dkim_record(1024)]
    result = email_check(records)
    assert keys(result["findings"]) == ["email_security.weak_dkim_key"]
    texts = " ".join(f["finding"] for f in result["findings"])
    assert "default (512 bit)" in texts and "s1 (1024 bit)" in texts


def test_missing_mta_sts_dmarc_gaps_and_no_starttls():
    async def no_starttls(host):
        return False if host == "mx1.example.com" else None

    records = dict(HARDENED)
    del records[("_mta-sts.example.com", "TXT")]
    records[("_dmarc.example.com", "TXT")] = ["v=DMARC1; p=quarantine; pct=25; sp=none"]
    result = email_check(records, probe=no_starttls)
    assert sorted(keys(result["findings"])) == ["email_security.dmarc_partial", "email_security.no_mta_sts",
                                                "email_security.no_starttls"]
    gaps = result["dmarc_gaps"]
    assert len(gaps) == 3 and "25%" in gaps[0]
    assert any("could not reach mx2.example.com" in line for line in result["report"]["lines"])


def test_mta_sts_in_testing_mode_is_flagged():
    session = FakeSession({STS_URL: FakeResponse(200, text="version: STSv1\nmode: testing\n")})
    assert "email_security.no_mta_sts" in keys(email_check(dict(HARDENED), session)["findings"])


def test_too_many_spf_lookups():
    records = dict(HARDENED)
    records[("example.com", "TXT")] = ["v=spf1 " + " ".join(f"include:i{i}.test" for i in range(11)) + " -all"]
    result = email_check(records)
    assert result["spf_lookups"] == 11
    assert "email_security.spf_too_many_lookups" in keys(result["findings"])


def test_domain_without_mail_skips_mail_server_checks():
    called = []

    async def probe(host):
        called.append(host)
        return True

    result = email_check({("example.com", "TXT"): ["v=spf1 -all"]}, probe=probe)
    assert called == [] and "mta_sts" not in result and keys(result["findings"]) == []


def test_passive_mode_does_not_connect_to_mail_servers():
    result = email_check(dict(HARDENED), probe=None)
    assert "starttls" not in result


# --- DNS hardening ----------------------------------------------------------

SECURE_DNS = {
    ("example.com", "DS"): ["12345 13 2 ABCDEF"],
    ("example.com", "DNSKEY"): ["257 3 13 KEY"],
    ("example.com", "CAA"): ['0 issue "letsencrypt.org"'],
    ("example.com", "NS"): ["ns1.example.net", "ns2.example.org"],
    ("ns1.example.net", "A"): ["192.0.2.53"],
    ("ns2.example.org", "A"): ["198.51.100.53"],
}


def hardening(records, axfr=None, recursion=None, domain="www.example.com"):
    async def refuse(ip, zone):
        return None

    async def closed(ip):
        return False

    return run(dns_hardening.check_dns_hardening(
        domain, make_lookup(records), axfr_probe=axfr or refuse, recursion_probe=recursion or closed))


def test_hardened_zone_has_no_findings():
    result = hardening(SECURE_DNS)
    assert result["findings"] == [] and result["zone"] == "example.com" and result["dnssec"] is True
    lines = result["report"]["lines"]
    assert "DNSSEC: enabled" in lines and "Zone transfer: refused by all nameservers" in lines


def test_unsigned_zone_without_caa():
    records = dict(SECURE_DNS)
    records[("example.com", "DS")] = []
    records[("example.com", "DNSKEY")] = []
    records[("example.com", "CAA")] = []
    assert keys(hardening(records)["findings"]) == ["dns_hardening.no_dnssec", "dns_hardening.no_caa"]


def test_dnskey_without_ds_is_a_broken_chain():
    records = dict(SECURE_DNS)
    records[("example.com", "DS")] = []
    findings = hardening(records)["findings"]
    assert keys(findings) == ["dns_hardening.no_dnssec"] and findings[0]["severity"] == "MEDIUM"


def test_lookup_failures_do_not_become_findings():
    records = dict(SECURE_DNS)
    for rdtype in ("DS", "DNSKEY", "CAA"):
        records[("example.com", rdtype)] = LookupFailed("timeout")
    result = hardening(records)
    assert result["findings"] == [] and "DNSSEC: could not be determined" in result["report"]["lines"]


def test_zone_transfer_and_open_resolver():
    async def axfr(ip, zone):
        assert zone == "example.com"
        return 42 if ip == "192.0.2.53" else None

    async def recursion(ip):
        return ip == "198.51.100.53"

    result = hardening(SECURE_DNS, axfr, recursion)
    assert keys(result["findings"]) == ["dns_hardening.zone_transfer", "dns_hardening.open_resolver"]
    assert "ns1.example.net (42 names)" in result["findings"][0]["finding"]
    assert result["open_resolvers"] == ["ns2.example.org"]


def test_nameservers_in_one_network():
    records = dict(SECURE_DNS)
    records[("ns2.example.org", "A")] = ["192.0.2.54"]
    assert keys(hardening(records)["findings"]) == ["dns_hardening.ns_same_network"]


def test_passive_mode_skips_probes():
    result = run(dns_hardening.check_dns_hardening("example.com", make_lookup(SECURE_DNS),
                                                   axfr_probe=None, recursion_probe=None))
    assert "zone_transfer" not in result and "open_resolvers" not in result


def test_wildcard_dns_is_reported():
    async def lookup(name, rdtype):
        if name.startswith("omnivision-") and rdtype == "A":
            return ["203.0.113.1"]
        return list(SECURE_DNS.get((name, rdtype), []))

    result = run(dns_hardening.check_dns_hardening("example.com", lookup, axfr_probe=None, recursion_probe=None))
    assert result["wildcard"] is True and result["findings"][-1]["severity"] == "INFO"


# --- subdomains -------------------------------------------------------------

@pytest.mark.parametrize(
    "cname, service",
    [("org.github.io", "GitHub Pages"), ("app-1.herokuapp.com", "Heroku"),
     ("bucket.s3.amazonaws.com", "Amazon S3"), ("site.s3-website-eu-west-1.amazonaws.com", "Amazon S3 website"),
     ("x.azurewebsites.net.", "Azure App Service"), ("cdn.example.net", None), ("notgithub.io.evil.test", None)],
)
def test_match_service(cname, service):
    matched = subdomains.match_service(cname)
    assert (matched[0] if matched else None) == service


def test_names_from_certificates():
    certs = [{"name": "*.example.com\nwww.example.com"}, {"name": "API.example.com"}, {"name": "example.com"},
             {"name": "other.test\nbad name.example.com"}, {"name": None}]
    assert subdomains.names_from_certificates(certs, "www.example.com") == ["api.example.com", "www.example.com"]


SUB_DNS = {
    ("www.example.com", "A"): ["93.184.216.34"],
    ("old.example.com", "CNAME"): ["gone-project.herokuapp.com"],          # service, target gone
    ("legacy.example.com", "CNAME"): ["decommissioned.partner.test"],      # dangling, unknown service
    ("blog.example.com", "CNAME"): ["myorg.github.io"],
    ("blog.example.com", "A"): ["185.199.108.153"],
    ("shop.example.com", "CNAME"): ["shops.myshopify.com"],
    ("shop.example.com", "A"): ["23.227.38.65"],
}


def sub_check(records=SUB_DNS, certs=(), session=None, wordlist=("www", "old", "legacy", "blog", "shop", "nothere")):
    return run(subdomains.check_subdomains("example.com", list(certs), session, make_lookup(records),
                                           wordlist=list(wordlist)))


def test_takeover_and_dangling_detection():
    session = FakeSession({
        "https://blog.example.com/": FakeResponse(404, text="<p>There isn't a GitHub Pages site here.</p>"),
        "https://shop.example.com/": FakeResponse(200, text="<html>Welcome to our shop</html>"),
    })
    result = sub_check(session=session)
    status = {e["name"]: e["status"] for e in result["subdomains"]}
    assert status == {"www.example.com": "ok", "old.example.com": "takeover", "legacy.example.com": "dangling",
                      "blog.example.com": "takeover", "shop.example.com": "ok"}
    assert sorted(keys(result["findings"])) == ["subdomains.dangling_cname", "subdomains.takeover",
                                                "subdomains.takeover"]
    assert any("[TAKEOVER]" in line for line in result["report"]["lines"])


def test_certificate_names_are_included_and_unresolved_names_dropped():
    result = sub_check(certs=[{"name": "vpn.example.com\nwww.example.com"}],
                       records={**SUB_DNS, ("vpn.example.com", "A"): ["198.51.100.7"]}, wordlist=("nothere",))
    assert [e["name"] for e in result["subdomains"]] == ["vpn.example.com", "www.example.com"]


def test_wildcard_dns_disables_guessing():
    async def lookup(name, rdtype):
        return ["203.0.113.9"] if rdtype == "A" else []

    result = run(subdomains.check_subdomains("example.com", [{"name": "real.example.com"}], None, lookup,
                                             wordlist=["a", "b", "c"]))
    assert result["wildcard"] is True
    assert [e["name"] for e in result["subdomains"]] == ["real.example.com"]


def test_candidate_limit():
    result = run(subdomains.check_subdomains("example.com", [], None, make_lookup({}),
                                             wordlist=[f"h{i}" for i in range(50)], max_names=10))
    assert any("first 10 candidate names" in line for line in result["report"]["lines"])


# --- web security -----------------------------------------------------------

def test_cookie_analysis():
    cookies = ["sid=abc; Path=/; Secure; HttpOnly; SameSite=Lax", "track=1; Path=/", "pref=x; secure; samesite=strict"]
    assert web_security.analyze_cookies(cookies) == ["track (missing Secure, HttpOnly, SameSite)",
                                                     "pref (missing HttpOnly)"]
    assert web_security.analyze_cookies(["a=1; HttpOnly; SameSite=Lax"], https=False) == []


def test_disclosure_analysis():
    assert web_security.analyze_disclosure({"Server": "nginx"}) == []
    assert web_security.analyze_disclosure({"Server": "Apache/2.4.49 (Unix)", "X-Powered-By": "PHP/7.2.1"}) == [
        "Server: Apache/2.4.49 (Unix)", "x-powered-by: PHP/7.2.1"]


def test_get_all_with_plain_dict_and_multidict():
    assert web_security.get_all({"Set-Cookie": ["a=1", "b=2"], "X": "y"}, "set-cookie") == ["a=1", "b=2"]

    class Multi(dict):
        def getall(self, name, default):
            return ["c=3"]

    assert web_security.get_all(Multi(), "Set-Cookie") == ["c=3"]


GOOD_HEADERS = {"Content-Security-Policy": "default-src 'self'", "Referrer-Policy": "no-referrer",
                "Permissions-Policy": "geolocation=()", "Server": "nginx", "Content-Type": "text/html"}
SOFT_404 = FakeResponse(200, text="<html><body>Page not found</body></html>", headers={"Content-Type": "text/html"})


def web_session(**routes):
    base = {
        "https://example.com/": FakeResponse(200, text="<html>home</html>", headers=GOOD_HEADERS),
        "https://example.com/.well-known/security.txt": FakeResponse(200, text="Contact: mailto:sec@example.com\n"),
        "http://example.com/": FakeResponse(301, headers={"Location": "https://example.com/"}),
    }
    base.update(routes)
    return FakeSession(base)


def web_check(session, **kwargs):
    return run(web_security.check_web_security("example.com", session, **kwargs))


def test_hardened_site():
    session = web_session()
    result = web_check(session)
    assert result["findings"] == [] and result["security_txt"] is True and result["exposed_files"] == []
    assert "HTTP (port 80): redirects to HTTPS" in result["report"]["lines"]
    assert len(session.calls) == 3 + len(web_security.SENSITIVE_PATHS)


def test_exposed_files_are_confirmed_by_content_not_status():
    session = web_session(**{
        "https://example.com/.git/HEAD": FakeResponse(200, text="ref: refs/heads/main\n", headers={"Content-Type": "text/plain"}),
        "https://example.com/.env": FakeResponse(200, text="DB_PASSWORD=hunter2\nAPP_KEY=abc\n", headers={"Content-Type": "text/plain"}),
        "https://example.com/phpinfo.php": FakeResponse(200, text="<html><title>phpinfo()</title>PHP Version 7.2</html>"),
        # soft-404 pages answer 200 for everything and must not count
        "https://example.com/.aws/credentials": SOFT_404,
        "https://example.com/backup.sql": SOFT_404,
        "https://example.com/.htpasswd": SOFT_404,
        "https://example.com/.svn/entries": FakeResponse(200, text="plain text catch-all page"),
        "https://example.com/.git/config": FakeResponse(403),
    })
    result = web_check(session)
    assert sorted(hit["path"] for hit in result["exposed_files"]) == ["/.env", "/.git/HEAD", "/phpinfo.php"]
    exposed = [f for f in result["findings"] if f.get("risk_key") == "web_security.exposed_sensitive_file"]
    assert sorted(f["severity"] for f in exposed) == ["CRITICAL", "CRITICAL", "HIGH"]


def test_env_validator_rejects_html_even_with_equals_signs():
    session = web_session(**{"https://example.com/.env": FakeResponse(
        200, text="<html><body>A=1\nNOT_FOUND=true</body></html>", headers={"Content-Type": "text/html"})})
    assert web_check(session)["exposed_files"] == []


def test_weak_site():
    session = web_session(**{
        "https://example.com/": FakeResponse(200, text="x", headers={
            "Server": "Apache/2.4.49", "X-Powered-By": "PHP/5.6", "Set-Cookie": ["PHPSESSID=abc; path=/"]}),
        "https://example.com/.well-known/security.txt": FakeResponse(404),
        "http://example.com/": FakeResponse(200, text="plain http site"),
    })
    result = web_check(session)
    assert sorted(keys(result["findings"])) == ["web_security.insecure_cookies", "web_security.no_csp",
                                                "web_security.no_https_redirect", "web_security.version_disclosure"]
    assert result["security_txt"] is False


def test_redirect_to_http_location_is_not_accepted_and_closed_port_80_is_fine():
    session = web_session(**{"http://example.com/": FakeResponse(302, headers={"Location": "http://example.com/home"})})
    assert "web_security.no_https_redirect" in keys(web_check(session)["findings"])

    import aiohttp
    session = web_session(**{"http://example.com/": aiohttp.ClientConnectionError("refused")})
    result = web_check(session)
    assert "web_security.no_https_redirect" not in keys(result["findings"])
    assert "HTTP (port 80): not reachable" in result["report"]["lines"]


def test_passive_mode_does_not_probe_paths():
    session = web_session()
    result = web_check(session, probe_paths=False)
    assert "exposed_files" not in result and len(session.calls) == 3


def test_unreachable_site():
    import aiohttp
    session = web_session(**{"https://example.com/": aiohttp.ClientConnectionError("refused")})
    result = web_check(session)
    assert "Could not fetch" in result["error"] and result["findings"] == []


# --- TLS depth --------------------------------------------------------------

def make_cert(key, algorithm=hashes.SHA256()):
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "example.com")])
    builder = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
               .serial_number(1).not_valid_before(NOW - timedelta(days=1)).not_valid_after(NOW + timedelta(days=300)))
    return builder.sign(key, algorithm).public_bytes(serialization.Encoding.DER)


def test_certificate_key_details():
    info = tls.parse_certificate(make_cert(rsa.generate_private_key(public_exponent=65537, key_size=1024)))
    assert (info["key_type"], info["key_bits"], info["signature_hash"]) == ("RSA", 1024, "sha256")
    info = tls.parse_certificate(make_cert(ec.generate_private_key(ec.SECP256R1())))
    assert (info["key_type"], info["key_bits"]) == ("EC", 256)


def test_weak_key_signature_and_deprecated_protocol_findings():
    info = {"expiry_date": NOW + timedelta(days=300), "verified": True, "protocol": "TLSv1.3", "cipher_bits": 256,
            "key_type": "RSA", "key_bits": 1024, "signature_hash": "sha1", "deprecated_protocols": ["TLSv1", "TLSv1.1"]}
    findings = tls.evaluate_tls(info, NOW)
    assert keys(findings) == ["tls.weak_key", "tls.weak_signature", "tls.deprecated_protocol"]
    assert "TLSv1, TLSv1.1" in findings[2]["finding"]

    strong = dict(info, key_bits=2048, signature_hash="sha256", deprecated_protocols=[])
    assert tls.evaluate_tls(strong, NOW) == []
    assert tls.evaluate_tls(dict(strong, key_type="EC", key_bits=256), NOW) == []   # 256-bit EC is strong


def test_probe_deprecated_protocols(monkeypatch):
    import ssl

    seen = []

    async def handshake(domain, port, context, timeout):
        seen.append(context.maximum_version)
        if context.maximum_version == ssl.TLSVersion.TLSv1:
            return b"", ("x", "TLSv1", 128), "TLSv1"
        raise ssl.SSLError("protocol version")

    monkeypatch.setattr(tls, "_handshake", handshake)
    assert run(tls.probe_deprecated_protocols("example.com")) == ["TLSv1"]
    assert len(seen) == 2


def test_wildcard_dkim_record_is_not_reported_as_forty_selectors():
    async def lookup(name, rdtype):
        if name.endswith("._domainkey.example.com") and rdtype == "TXT":
            return ["v=DKIM1; p="]
        return list(HARDENED.get((name, rdtype), []))

    session = FakeSession({STS_URL: FakeResponse(200, text="mode: enforce\n")})
    result = run(email_security.check_email_security("example.com", session, lookup, smtp_probe=None))
    assert result["dkim"] == [{"selector": "*", "bits": 0, "wildcard": True}]
    assert any("wildcard record with an empty key" in line for line in result["report"]["lines"])


def test_missing_rua_is_not_flagged_for_a_domain_without_mail():
    records = {("example.com", "TXT"): ["v=spf1 -all"], ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=reject"]}
    assert keys(email_check(records)["findings"]) == []


def test_tls_context_uses_certifi_bundle():
    import certifi
    from omnivision.http import make_ssl_context

    context = make_ssl_context()
    assert context.verify_mode.name == "CERT_REQUIRED" and context.check_hostname
    assert context.cert_store_stats()["x509_ca"] > 50 and certifi.where()
