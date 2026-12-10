import asyncio
import ssl
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from conftest import run
from omnivision.checks import tls
from omnivision.checks.tls import check_ssl_cert, days_until, evaluate_tls, parse_certificate

NOW = datetime(2026, 6, 15, 12, 0, tzinfo=timezone.utc)


def make_cert(not_after, common_name="example.com", issuer_org="Test CA", self_signed=False, sans=("example.com", "www.example.com")):
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    issuer = subject if self_signed else x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, issuer_org),
        x509.NameAttribute(NameOID.COMMON_NAME, "Test Root"),
    ])
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_after - timedelta(days=90))
        .not_valid_after(not_after)
    )
    if sans:
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]), critical=False)
    return builder.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)


def keys(findings):
    return [f.get("risk_key") for f in findings]


def test_parse_certificate_fields():
    expiry = datetime(2026, 9, 1, tzinfo=timezone.utc)
    info = parse_certificate(make_cert(expiry))
    assert info["expiry_date"] == expiry and info["expiry_date"].tzinfo is not None
    assert info["subject"] == {"commonName": "example.com"}
    assert info["issuer"]["organizationName"] == "Test CA"
    assert info["subject_alt_names"] == ["example.com", "www.example.com"]
    assert info["version"] == 3
    assert info["self_signed"] is False


def test_parse_certificate_self_signed_without_sans():
    info = parse_certificate(make_cert(NOW + timedelta(days=10), self_signed=True, sans=()))
    assert info["self_signed"] is True and info["subject_alt_names"] == []


def test_parse_certificate_rejects_garbage():
    with pytest.raises(ValueError):
        parse_certificate(b"not a certificate")


def test_days_until_handles_naive_and_aware():
    assert days_until(NOW + timedelta(days=10), NOW) == 10
    assert days_until((NOW + timedelta(days=10)).replace(tzinfo=None), NOW) == 10
    assert days_until(NOW - timedelta(days=3), NOW) == -3


def base_info(**overrides):
    info = {"expiry_date": NOW + timedelta(days=200), "verified": True, "verify_error": None,
            "protocol": "TLSv1.3", "cipher_suite": "TLS_AES_256_GCM_SHA384", "cipher_bits": 256}
    info.update(overrides)
    return info


def test_healthy_certificate_has_no_findings():
    assert evaluate_tls(base_info(), NOW) == []


def test_expired_certificate_is_reported_once():
    # Reachable now that the certificate is read without verification.
    info = base_info(expiry_date=NOW - timedelta(days=12), verified=False,
                     verify_error="certificate has expired")
    findings = evaluate_tls(info, NOW)
    assert keys(findings) == ["ssl_expired"]
    assert findings[0]["severity"] == "HIGH" and "expired 12 days ago" in findings[0]["finding"]


@pytest.mark.parametrize("days, expected", [(0, ["ssl_expiring"]), (29, ["ssl_expiring"]), (30, []), (365, [])])
def test_expiry_warning_window(days, expected):
    info = base_info(expiry_date=NOW + timedelta(days=days, hours=1))
    assert keys(evaluate_tls(info, NOW)) == expected


def test_untrusted_certificate():
    info = base_info(verified=False, verify_error="self-signed certificate")
    findings = evaluate_tls(info, NOW)
    assert keys(findings) == ["ssl_invalid"] and "self-signed certificate" in findings[0]["finding"]


def test_unknown_verification_state_is_not_a_finding():
    assert evaluate_tls(base_info(verified=None), NOW) == []


@pytest.mark.parametrize("protocol", ["TLSv1", "TLSv1.1", "SSLv3"])
def test_outdated_protocol(protocol):
    assert keys(evaluate_tls(base_info(protocol=protocol), NOW)) == ["weak_ciphers"]


def test_weak_cipher_bits():
    assert keys(evaluate_tls(base_info(cipher_bits=56, cipher_suite="DES-CBC-SHA"), NOW)) == ["weak_ciphers"]
    assert evaluate_tls(base_info(cipher_bits=128), NOW) == []


def test_error_result_has_no_findings():
    assert evaluate_tls({"error": "SSL connection timed out"}, NOW) == []


def patch_handshake(monkeypatch, outcomes):
    """outcomes: list consumed per handshake; each is a tuple or an exception."""
    calls = []

    async def fake(domain, port, context, timeout):
        calls.append(context.verify_mode)
        outcome = outcomes.pop(0)
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome

    monkeypatch.setattr(tls, "_handshake", fake)
    return calls


CIPHER = ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)


def test_check_ssl_cert_valid(monkeypatch):
    der = make_cert(NOW + timedelta(days=100))
    calls = patch_handshake(monkeypatch, [(der, CIPHER, "TLSv1.3"), (der, CIPHER, "TLSv1.3")])
    info = run(check_ssl_cert("example.com"))
    assert info["verified"] is True
    assert info["cipher_suite"] == "TLS_AES_256_GCM_SHA384"
    assert info["cipher_bits"] == 256          # the old code stored the protocol string here
    assert info["protocol"] == "TLSv1.3"
    assert calls == [ssl.CERT_NONE, ssl.CERT_REQUIRED]


def test_check_ssl_cert_reads_expired_certificate(monkeypatch):
    der = make_cert(datetime.now(timezone.utc) - timedelta(days=5))
    error = ssl.SSLCertVerificationError(1, "certificate verify failed")
    error.verify_message = "certificate has expired"
    patch_handshake(monkeypatch, [(der, CIPHER, "TLSv1.3"), error])
    info = run(check_ssl_cert("expired.example.com"))
    assert info["verified"] is False and info["verify_error"] == "certificate has expired"
    assert keys(evaluate_tls(info)) == ["ssl_expired"]


@pytest.mark.parametrize(
    "error, message",
    [
        (asyncio.TimeoutError(), "timed out"),
        (ssl.SSLError("handshake failure"), "SSL error"),
        (ConnectionRefusedError("refused"), "Connection failed"),
    ],
)
def test_check_ssl_cert_connection_errors(monkeypatch, error, message):
    patch_handshake(monkeypatch, [error])
    assert message in run(check_ssl_cert("example.com"))["error"]


def test_check_ssl_cert_second_handshake_network_failure_is_not_a_trust_failure(monkeypatch):
    der = make_cert(NOW + timedelta(days=100))
    patch_handshake(monkeypatch, [(der, CIPHER, "TLSv1.3"), ConnectionResetError("reset")])
    info = run(check_ssl_cert("example.com"))
    assert info["verified"] is None and "error" not in info


def test_check_ssl_cert_no_certificate(monkeypatch):
    patch_handshake(monkeypatch, [(None, CIPHER, "TLSv1.3")])
    assert "did not present" in run(check_ssl_cert("example.com"))["error"]
