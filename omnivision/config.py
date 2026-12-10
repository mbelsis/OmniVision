"""Runtime configuration: API keys, scan settings and risk weights.

API keys are read from environment variables and can be overridden per run
from the command line. Nothing secret lives in this file.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Dict, List, Mapping, Optional

# Risk weights, addressed by dotted key (e.g. "dns_security.no_spf").
RISK_WEIGHTS: Dict[str, object] = {
    "ssl_expired": 25,
    "ssl_expiring": 12,
    "ssl_invalid": 20,
    "weak_ciphers": 15,
    "exposed_services": 20,
    "known_vulnerabilities": 25,
    "abuse_reports": 15,
    "typosquatting": 15,
    "dns_security": {
        "no_spf": 20,
        "no_dmarc": 20,
        "weak_spf": 15,
        "weak_dmarc": 15,
        "single_nameserver": 10,
    },
    "cloud_exposure": {
        "public_storage": 25,
    },
    "certificate_issues": {
        "non_production_cert": 10,
    },
    "http_headers": {
        "no_hsts": 10,
        "no_clickjacking_protection": 5,
        "no_content_type_options": 5,
    },
    "threat_intel": {
        "otx_pulses": 5,
        "malware": 25,
        "phishing_listed": 40,
        "malware_listed": 40,
        "malware_history": 15,
        "vendor_flagged": 25,
    },
    "vulnerabilities": {
        "known_exploited": 40,
        "high_epss": 20,
        "end_of_life": 15,
    },
    "blacklists": {
        "ip_dnsbl": 20,
        "ip_drop": 30,
        "botnet_c2": 40,
        "compromised_host": 30,
        "domain_dnsbl": 25,
    },
    "email_security": {
        "spf_too_many_lookups": 10,
        "weak_dkim_key": 15,
        "no_mta_sts": 5,
        "dmarc_partial": 5,
        "no_starttls": 10,
    },
    "dns_hardening": {
        "zone_transfer": 30,
        "open_resolver": 15,
        "no_dnssec": 5,
        "no_caa": 5,
        "ns_same_network": 5,
    },
    "subdomains": {
        "takeover": 30,
        "dangling_cname": 15,
        "non_production": 5,
        "shared_hosting": 5,
    },
    "web_security": {
        "no_https_redirect": 10,
        "exposed_sensitive_file": 30,
        "insecure_cookies": 5,
        "version_disclosure": 5,
        "no_csp": 5,
    },
    "tls": {
        "deprecated_protocol": 15,
        "weak_key": 15,
        "weak_signature": 10,
    },
    "domain_registration": {
        "expiring_soon": 25,
        "expiring": 10,
        "no_transfer_lock": 5,
    },
    "routing": {
        "rpki_invalid": 20,
        "no_rpki": 5,
    },
    "breaches": {
        "recent_breach": 20,
        "past_breach": 10,
        "exposed_accounts": 10,
        "stealer_logs": 25,
    },
    "dark_web": {
        "ransomware_victim": 60,
        "past_ransomware_victim": 30,
        "possible_mention": 5,
    },
    "external_tools": {
        "critical": 30,
        "high": 20,
        "medium": 10,
        "low": 3,
    },
}

# Services that should not normally be reachable from the internet.
CRITICAL_SERVICES: Dict[int, str] = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    445: "SMB",
    1433: "MSSQL",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    9200: "Elasticsearch",
    27017: "MongoDB",
}

# (exclusive lower bound, level), checked in order.
RISK_LEVELS = ((100, "CRITICAL"), (70, "HIGH"), (40, "MEDIUM"), (10, "LOW"))

SEVERITY_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")


def get_weight(key: str, weights: Optional[Mapping[str, object]] = None) -> float:
    """Return the weight for a dotted key, or 0 if the key is unknown."""
    node: object = RISK_WEIGHTS if weights is None else weights
    for part in key.split("."):
        if not isinstance(node, Mapping) or part not in node:
            return 0
        node = node[part]
    return node if isinstance(node, (int, float)) and not isinstance(node, bool) else 0


@dataclass
class Settings:
    """Settings for one scan."""

    shodan_api_key: str = ""
    abuseipdb_api_key: str = ""
    otx_api_key: str = ""
    censys_api_token: str = ""
    virustotal_api_key: str = ""
    abusech_auth_key: str = ""
    safebrowsing_api_key: str = ""
    hibp_api_key: str = ""
    ransomware_live_api_key: str = ""
    leakcheck_api_key: str = ""
    xposedornot_api_key: str = ""
    # Email addresses to look up in the free breach indexes.
    emails: List[str] = field(default_factory=list)
    # Company name to look for on ransomware leak sites, alongside the domain.
    company: str = ""

    # Passive mode sends nothing to the target beyond ordinary DNS and web requests.
    passive: bool = False
    # Also port-scan servers that only subdomains point at (never CDN edges or shared hosting).
    scan_subdomain_hosts: bool = False
    # Docker-based scanners to run: any of "nuclei", "nikto", "zap", "testssl".
    tools: List[str] = field(default_factory=list)
    tool_timeout: float = 900.0
    # Names of checks to leave out.
    skip: List[str] = field(default_factory=list)
    # Directory for cached threat feeds; None disables the on-disk cache.
    cache_dir: Optional[str] = field(
        default_factory=lambda: os.path.join(os.path.expanduser("~"), ".cache", "omnivision")
    )
    cache_ttl: float = 6 * 3600.0

    nmap_args: List[str] = field(
        default_factory=lambda: ["-Pn", "-sV", "--script=ssl-enum-ciphers"]
    )
    nmap_timeout: float = 300.0
    request_timeout: float = 15.0
    retry_attempts: int = 2
    retry_delay: float = 3.0

    max_hosts: int = 256
    typosquat_days: int = 30
    parallel_factor: int = 1
    show_progress: bool = True

    @classmethod
    def from_env(cls, env: Optional[Mapping[str, str]] = None, **overrides) -> "Settings":
        """Build settings from environment variables.

        Keyword overrides win over the environment when they are not None
        and not an empty string.
        """
        env = os.environ if env is None else env
        values = {
            "shodan_api_key": env.get("SHODAN_API_KEY", ""),
            "abuseipdb_api_key": env.get("ABUSEIPDB_API_KEY", ""),
            "otx_api_key": env.get("OTX_API_KEY", ""),
            "censys_api_token": env.get("CENSYS_API_TOKEN", ""),
            "virustotal_api_key": env.get("VIRUSTOTAL_API_KEY", ""),
            "abusech_auth_key": env.get("ABUSECH_AUTH_KEY", ""),
            "safebrowsing_api_key": env.get("GOOGLE_SAFE_BROWSING_KEY", ""),
            "hibp_api_key": env.get("HIBP_API_KEY", ""),
            "ransomware_live_api_key": env.get("RANSOMWARE_LIVE_API_KEY", ""),
            "leakcheck_api_key": env.get("LEAKCHECK_API_KEY", ""),
            "xposedornot_api_key": env.get("XPOSEDORNOT_API_KEY", ""),
        }
        for name, value in overrides.items():
            if value is None or value == "":
                continue
            values[name] = value
        return cls(**values)


# --- API keys from a file ---------------------------------------------------

ENV_KEYS = (
    "SHODAN_API_KEY", "ABUSEIPDB_API_KEY", "OTX_API_KEY", "CENSYS_API_TOKEN",
    "VIRUSTOTAL_API_KEY", "ABUSECH_AUTH_KEY", "GOOGLE_SAFE_BROWSING_KEY", "HIBP_API_KEY",
    "RANSOMWARE_LIVE_API_KEY", "LEAKCHECK_API_KEY", "XPOSEDORNOT_API_KEY",
)


def default_env_files() -> List[str]:
    """Where a key file is looked for when none is named: here first, then the user's config."""
    return [
        os.path.join(os.getcwd(), ".env"),
        os.path.join(os.path.expanduser("~"), ".config", "omnivision", ".env"),
    ]


def read_env_file(path: str) -> Dict[str, str]:
    """Read ``NAME=value`` lines from a file, keeping only the API key names OmniVision uses.

    Blank lines and ``#`` comments are ignored, a leading ``export`` is
    allowed and surrounding quotes are removed. Nothing is added to the
    process environment. Raises OSError when the file cannot be read.
    """
    values: Dict[str, str] = {}
    with open(path, encoding="utf-8") as handle:
        for raw in handle:
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            if line.startswith("export "):
                line = line[len("export "):].lstrip()
            name, _, value = line.partition("=")
            name, value = name.strip(), value.strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
                value = value[1:-1]
            elif " #" in value:
                value = value.split(" #", 1)[0].rstrip()      # trailing comment
            if name in ENV_KEYS and value:
                values[name] = value
    return values


def env_file_is_exposed(path: str) -> bool:
    """True when other users on this machine can read the key file."""
    if os.name != "posix":
        return False
    try:
        return bool(os.stat(path).st_mode & 0o077)
    except OSError:
        return False
