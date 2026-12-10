"""Live TLS certificate check.

The certificate is fetched without verification so that expired and
otherwise invalid certificates can still be inspected, and a second,
verifying handshake reports whether a normal client would accept it.
"""
from __future__ import annotations

import asyncio
import logging
import ssl
import warnings
from datetime import datetime, timezone
from typing import Dict, List, Optional

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from ..findings import make_finding
from ..http import make_ssl_context

logger = logging.getLogger(__name__)

WEAK_PROTOCOLS = frozenset({"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"})
EXPIRY_WARNING_DAYS = 30
MIN_CIPHER_BITS = 128


_NAME_FIELDS = {
    "commonName": NameOID.COMMON_NAME,
    "organizationName": NameOID.ORGANIZATION_NAME,
    "countryName": NameOID.COUNTRY_NAME,
}


def _name_to_dict(name: x509.Name) -> Dict[str, str]:
    result: Dict[str, str] = {}
    for key, oid in _NAME_FIELDS.items():
        attributes = name.get_attributes_for_oid(oid)
        if attributes:
            value = attributes[0].value
            result[key] = value if isinstance(value, str) else value.decode("utf-8", "replace")
    return result


def parse_certificate(der: bytes) -> Dict:
    """Extract the fields the report needs from a DER-encoded certificate."""
    cert = x509.load_der_x509_certificate(der)
    try:
        not_after = cert.not_valid_after_utc
        not_before = cert.not_valid_before_utc
    except AttributeError:  # cryptography < 42
        not_after = cert.not_valid_after.replace(tzinfo=timezone.utc)
        not_before = cert.not_valid_before.replace(tzinfo=timezone.utc)

    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        alt_names = san.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        alt_names = []

    public_key = cert.public_key()
    if isinstance(public_key, rsa.RSAPublicKey):
        key_type = "RSA"
    elif isinstance(public_key, ec.EllipticCurvePublicKey):
        key_type = "EC"
    else:
        key_type = type(public_key).__name__.replace("PublicKey", "").lstrip("_")
    signature_hash = cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else None

    return {
        "key_type": key_type,
        "key_bits": getattr(public_key, "key_size", None),
        "signature_hash": signature_hash,
        "expiry_date": not_after,
        "not_before": not_before,
        "issuer": _name_to_dict(cert.issuer),
        "subject": _name_to_dict(cert.subject),
        "subject_alt_names": list(alt_names),
        "version": cert.version.value + 1,
        "self_signed": cert.issuer == cert.subject,
    }


def days_until(expiry: datetime, now: Optional[datetime] = None) -> int:
    """Whole days until ``expiry``; negative when it has passed."""
    now = now or datetime.now(timezone.utc)
    if expiry.tzinfo is None:
        expiry = expiry.replace(tzinfo=timezone.utc)
    return (expiry - now).days


def evaluate_tls(info: Dict, now: Optional[datetime] = None) -> List[Dict]:
    """Produce findings from the result of :func:`check_ssl_cert`."""
    if "error" in info:
        return []
    findings = []

    expiry = info.get("expiry_date")
    expired = False
    if isinstance(expiry, datetime):
        remaining = days_until(expiry, now)
        if remaining < 0:
            expired = True
            findings.append(
                make_finding(
                    "HIGH",
                    "SSL Certificate",
                    f"SSL certificate expired {abs(remaining)} days ago",
                    "ssl_expired",
                )
            )
        elif remaining < EXPIRY_WARNING_DAYS:
            findings.append(
                make_finding(
                    "MEDIUM",
                    "SSL Certificate",
                    f"SSL certificate expires in {remaining} days",
                    "ssl_expiring",
                )
            )

    if info.get("verified") is False and not expired:
        reason = info.get("verify_error") or "verification failed"
        findings.append(
            make_finding(
                "HIGH",
                "SSL Certificate",
                f"SSL certificate is not trusted: {reason}",
                "ssl_invalid",
            )
        )

    key_bits = info.get("key_bits")
    if info.get("key_type") == "RSA" and isinstance(key_bits, int) and key_bits < 2048:
        findings.append(
            make_finding("HIGH", "SSL Certificate",
                         f"Certificate uses a weak {key_bits}-bit RSA key", "tls.weak_key")
        )
    if info.get("signature_hash") in ("md5", "sha1"):
        findings.append(
            make_finding("MEDIUM", "SSL Certificate",
                         f"Certificate is signed with the broken {info['signature_hash'].upper()} algorithm",
                         "tls.weak_signature")
        )

    deprecated = info.get("deprecated_protocols") or []
    if deprecated:
        findings.append(
            make_finding("MEDIUM", "SSL Configuration",
                         f"Server still accepts deprecated protocols: {', '.join(deprecated)}",
                         "tls.deprecated_protocol")
        )

    protocol = info.get("protocol")
    bits = info.get("cipher_bits")
    if protocol in WEAK_PROTOCOLS:
        findings.append(
            make_finding(
                "MEDIUM",
                "SSL Configuration",
                f"Server negotiated the outdated protocol {protocol}",
                "weak_ciphers",
            )
        )
    elif isinstance(bits, int) and bits < MIN_CIPHER_BITS:
        findings.append(
            make_finding(
                "MEDIUM",
                "SSL Configuration",
                f"Server negotiated a weak cipher: {info.get('cipher_suite')} ({bits} bits)",
                "weak_ciphers",
            )
        )
    return findings


async def _handshake(domain: str, port: int, context: ssl.SSLContext, timeout: float):
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(domain, port, ssl=context, server_hostname=domain),
        timeout=timeout,
    )
    try:
        ssl_object = writer.get_extra_info("ssl_object")
        return ssl_object.getpeercert(binary_form=True), ssl_object.cipher(), ssl_object.version()
    finally:
        writer.close()
        try:
            await asyncio.wait_for(writer.wait_closed(), timeout=2.0)
        except (asyncio.TimeoutError, OSError, ssl.SSLError):
            pass


DEPRECATED_VERSIONS = (("TLSv1", "TLSv1"), ("TLSv1.1", "TLSv1_1"))


def _legacy_context(version_name: str) -> Optional[ssl.SSLContext]:
    """A context that offers only one old protocol version, if OpenSSL still can."""
    try:
        version = getattr(ssl.TLSVersion, version_name)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        try:
            context.set_ciphers("ALL:@SECLEVEL=0")
        except ssl.SSLError:
            context.set_ciphers("ALL")       # LibreSSL has no security levels
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            context.minimum_version = version
            context.maximum_version = version
        return context
    except (ssl.SSLError, ValueError, AttributeError):
        return None


async def probe_deprecated_protocols(domain: str, port: int = 443, timeout: float = 8.0) -> List[str]:
    """Return the deprecated TLS versions the server still accepts."""
    accepted: List[str] = []
    for label, version_name in DEPRECATED_VERSIONS:
        context = _legacy_context(version_name)
        if context is None:
            continue
        try:
            await _handshake(domain, port, context, timeout)
            accepted.append(label)
        except (ssl.SSLError, OSError, asyncio.TimeoutError):
            continue
    return accepted


async def check_ssl_cert(domain: str, port: int = 443, timeout: float = 10.0,
                         probe_protocols: bool = False) -> Dict:
    """Inspect the TLS certificate served by ``domain``."""
    unverified = ssl.create_default_context()
    unverified.check_hostname = False
    unverified.verify_mode = ssl.CERT_NONE

    try:
        der, cipher, protocol = await _handshake(domain, port, unverified, timeout)
    except asyncio.TimeoutError:
        return {"error": "SSL connection timed out"}
    except ssl.SSLError as exc:
        logger.info("SSL error for %s: %s", domain, exc)
        return {"error": f"SSL error: {exc}"}
    except OSError as exc:
        logger.info("Could not connect to %s:%s: %s", domain, port, exc)
        return {"error": f"Connection failed: {exc}"}

    if not der:
        return {"error": "Server did not present a certificate"}
    try:
        info = parse_certificate(der)
    except ValueError as exc:
        return {"error": f"Could not parse certificate: {exc}"}

    info.update(
        {
            "cipher_suite": cipher[0] if cipher else None,
            "cipher_bits": cipher[2] if cipher else None,
            "protocol": protocol,
            # Without TLS 1.3 support here, the protocol shown is this client's best, not the server's.
            "client_limited": not getattr(ssl, "HAS_TLSv1_3", False),
            "verified": True,
            "verify_error": None,
        }
    )

    try:
        await _handshake(domain, port, make_ssl_context(), timeout)
    except ssl.SSLCertVerificationError as exc:
        info["verified"] = False
        info["verify_error"] = exc.verify_message or str(exc)
    except (ssl.SSLError, OSError, asyncio.TimeoutError) as exc:
        # The certificate was already read; an unrelated failure here says
        # nothing about its validity.
        logger.debug("Verification handshake failed for %s: %s", domain, exc)
        info["verified"] = None

    if probe_protocols:
        info["deprecated_protocols"] = await probe_deprecated_protocols(domain, port, timeout)

    return info
