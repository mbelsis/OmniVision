"""Command-line interface."""
from __future__ import annotations

import argparse
import asyncio
import getpass
import logging
import os
import sys
from typing import Dict, List, Optional

from . import __version__, banner
from .checks.external_tools import AVAILABLE_TOOLS
from .config import Settings, default_env_files, env_file_is_exposed, read_env_file
from .reports import OUTPUT_FORMATS, format_report_text, save_report
from .scanner import analyze_target
from .intel.xposedornot import clean_emails
from .targets import InvalidTarget

logger = logging.getLogger("omnivision")

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2
EXIT_INTERRUPTED = 130


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="omnivision",
        description="External reconnaissance and risk assessment tool. "
        "Only scan systems you are authorized to test.",
    )
    parser.add_argument(
        "target",
        help="Domain (example.com), IP address (1.2.3.4) or subnet (1.2.3.0/24) to analyze",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--days", type=int, default=30,
                        help="Days to look back for similar domains (default: 30)")
    parser.add_argument("--max-hosts", type=int, default=256,
                        help="Maximum number of hosts to scan in a subnet (default: 256)")
    parser.add_argument("--verbose", "-v", action="count", default=0,
                        help="Show progress logs (-v) or debug logs (-vv)")
    parser.add_argument("--output", "-o", choices=OUTPUT_FORMATS, default="text",
                        help="Report format; raw JSON is always saved (default: text)")
    parser.add_argument("--output-dir", default=".",
                        help="Directory for report files (default: current directory)")
    parser.add_argument("--parallel", "-p", type=int, default=1,
                        help="Parallel processing factor, 1-5 (default: 1)")
    parser.add_argument("--no-progress", action="store_true", help="Disable progress bars")
    parser.add_argument("--no-banner", action="store_true", help="Do not show the logo at start-up")
    parser.add_argument("--nmap-timeout", type=float, default=300.0,
                        help="Seconds to wait for each nmap scan (default: 300)")
    parser.add_argument("--passive", action="store_true",
                        help="Passive mode: no port scan, zone transfer attempt, SMTP probe, "
                        "sensitive-file probing or external scanners")
    parser.add_argument("--scan-subdomains", action="store_true",
                        help="Also port-scan servers that only subdomains point at "
                             "(CDN edges and shared hosting servers are never scanned)")
    parser.add_argument("--tools", default="",
                        help="Comma-separated Docker scanners to run against a domain: "
                        f"{', '.join(AVAILABLE_TOOLS)} (or 'all'). These are intrusive")
    parser.add_argument("--tool-timeout", type=float, default=900.0,
                        help="Seconds to allow each external scanner (default: 900)")
    parser.add_argument("--skip", default="",
                        help="Comma-separated checks to skip, e.g. typosquatting,subdomains,nmap")
    parser.add_argument("--company", default="", metavar="NAME",
                        help="Company name to look for on ransomware leak sites, as well as the domain")
    parser.add_argument("--emails", default="", metavar="FILE",
                        help="File with email addresses, one per line, to look up in free breach "
                             "indexes (first 25 are checked)")
    parser.add_argument("--no-cache", action="store_true",
                        help="Do not cache downloaded threat feeds on disk")
    parser.add_argument("--env-file", default="", metavar="PATH",
                        help="File with API keys as NAME=value lines (default: ./.env, then "
                             "~/.config/omnivision/.env)")
    parser.add_argument("--prompt-api-keys", action="store_true",
                        help="Prompt for any API key that is not already configured")
    parser.add_argument("--shodan-key", default="", help="Shodan API key (or SHODAN_API_KEY)")
    parser.add_argument("--abuseipdb-key", default="", help="AbuseIPDB API key (or ABUSEIPDB_API_KEY)")
    parser.add_argument("--otx-key", default="", help="AlienVault OTX API key (or OTX_API_KEY)")
    parser.add_argument("--censys-token", default="",
                        help="Censys personal access token (or CENSYS_API_TOKEN)")
    parser.add_argument("--virustotal-key", default="", help="VirusTotal API key (or VIRUSTOTAL_API_KEY)")
    parser.add_argument("--abusech-key", default="", help="abuse.ch Auth-Key for URLhaus (or ABUSECH_AUTH_KEY)")
    parser.add_argument("--safebrowsing-key", default="",
                        help="Google Safe Browsing API key (or GOOGLE_SAFE_BROWSING_KEY)")
    parser.add_argument("--hibp-key", default="", help="Have I Been Pwned API key (or HIBP_API_KEY)")
    parser.add_argument("--ransomware-live-key", default="",
                        help="ransomware.live API key (or RANSOMWARE_LIVE_API_KEY)")
    parser.add_argument("--leakcheck-key", default="", help="LeakCheck API key (or LEAKCHECK_API_KEY)")
    parser.add_argument("--xposedornot-key", default="",
                        help="XposedOrNot API key for a verified domain (or XPOSEDORNOT_API_KEY)")
    return parser


def read_email_file(path: str) -> List[str]:
    """Read email addresses, one per line. Raises ValueError when the file is unusable."""
    try:
        with open(os.path.expanduser(path), encoding="utf-8") as handle:
            emails = clean_emails(handle.read().splitlines())
    except OSError as exc:
        raise ValueError(f"cannot read --emails file: {exc}") from exc
    if not emails:
        raise ValueError(f"{path} contains no valid email addresses")
    return emails


def parse_tools(value: str) -> List[str]:
    """Parse the --tools argument. Raises ValueError for an unknown tool."""
    names = [name.strip().lower() for name in value.split(",") if name.strip()]
    if "all" in names:
        return list(AVAILABLE_TOOLS)
    unknown = [name for name in names if name not in AVAILABLE_TOOLS]
    if unknown:
        raise ValueError(f"Unknown tool(s): {', '.join(unknown)}. Choose from {', '.join(AVAILABLE_TOOLS)}")
    return list(dict.fromkeys(names))


def prompt_for_api_keys(settings: Settings, ask=getpass.getpass) -> None:
    """Ask for each API key that is still empty. Input is not echoed."""
    prompts = (
        ("shodan_api_key", "Shodan API key"),
        ("abuseipdb_api_key", "AbuseIPDB API key"),
        ("otx_api_key", "OTX API key"),
        ("censys_api_token", "Censys personal access token"),
        ("virustotal_api_key", "VirusTotal API key"),
        ("abusech_auth_key", "abuse.ch Auth-Key"),
        ("safebrowsing_api_key", "Google Safe Browsing API key"),
        ("hibp_api_key", "Have I Been Pwned API key"),
        ("ransomware_live_api_key", "ransomware.live API key"),
        ("leakcheck_api_key", "LeakCheck API key"),
        ("xposedornot_api_key", "XposedOrNot API key"),
    )
    for attribute, label in prompts:
        if not getattr(settings, attribute):
            setattr(settings, attribute, ask(f"Enter {label} (or press Enter to skip): ").strip())


def load_key_file(explicit: str = "", candidates: Optional[List[str]] = None) -> Dict[str, str]:
    """Read API keys from the named file, or from the first default location that exists.

    Raises OSError when a file named with --env-file cannot be read.
    """
    if explicit:
        path: Optional[str] = os.path.expanduser(explicit)
        values = read_env_file(path)
    else:
        path = next((p for p in (default_env_files() if candidates is None else candidates)
                     if os.path.isfile(p)), None)
        if path is None:
            return {}
        try:
            values = read_env_file(path)
        except OSError as exc:
            logger.warning("Could not read %s: %s", path, exc)
            return {}
    logger.info("Loaded %d API key(s) from %s", len(values), path)
    if values and env_file_is_exposed(path):
        logger.warning("%s is readable by other users of this computer; run: chmod 600 %s", path, path)
    return values


def build_settings(args: argparse.Namespace, env: Optional[Dict[str, str]] = None,
                   key_file_candidates: Optional[List[str]] = None) -> Settings:
    """Combine the key file, environment variables and command-line arguments.

    Later sources win: key file, then environment, then command-line flags.
    A key file is only read when the real environment is used.
    """
    if env is None:
        env = {**load_key_file(getattr(args, "env_file", ""), key_file_candidates), **os.environ}
    if (env.get("CENSYS_API_ID") or env.get("CENSYS_API_SECRET")) and not env.get("CENSYS_API_TOKEN"):
        logger.warning("CENSYS_API_ID and CENSYS_API_SECRET no longer work: Censys shut down that API. "
                       "Create a personal access token and set CENSYS_API_TOKEN instead")
    settings = Settings.from_env(
        env,
        shodan_api_key=args.shodan_key,
        abuseipdb_api_key=args.abuseipdb_key,
        otx_api_key=args.otx_key,
        censys_api_token=args.censys_token,
        virustotal_api_key=args.virustotal_key,
        abusech_auth_key=args.abusech_key,
        safebrowsing_api_key=args.safebrowsing_key,
        hibp_api_key=args.hibp_key,
        ransomware_live_api_key=args.ransomware_live_key,
        leakcheck_api_key=args.leakcheck_key,
        xposedornot_api_key=args.xposedornot_key,
    )
    settings.company = args.company.strip()
    if args.emails:
        settings.emails = read_email_file(args.emails)
    settings.passive = args.passive
    settings.scan_subdomain_hosts = args.scan_subdomains
    settings.tools = parse_tools(args.tools)
    settings.tool_timeout = args.tool_timeout
    settings.skip = [name.strip() for name in args.skip.split(",") if name.strip()]
    if args.no_cache:
        settings.cache_dir = None
    settings.max_hosts = args.max_hosts
    settings.typosquat_days = args.days
    settings.parallel_factor = max(1, min(5, args.parallel))
    settings.show_progress = not args.no_progress
    settings.nmap_timeout = args.nmap_timeout
    return settings


def configure_logging(verbosity: int) -> None:
    level = logging.WARNING if verbosity <= 0 else logging.INFO if verbosity == 1 else logging.DEBUG
    logging.basicConfig(level=level, format="%(asctime)s - %(levelname)s - %(message)s", force=True)
    if verbosity < 2:
        # python-whois logs every failed WHOIS connection as an error.
        logging.getLogger("whois").setLevel(logging.CRITICAL)


def main(argv: Optional[List[str]] = None) -> int:
    """Run the CLI and return a process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.max_hosts < 1:
        parser.error("--max-hosts must be at least 1")
    if args.days < 1:
        parser.error("--days must be at least 1")
    if args.nmap_timeout <= 0:
        parser.error("--nmap-timeout must be greater than 0")

    if args.tool_timeout <= 0:
        parser.error("--tool-timeout must be greater than 0")
    try:
        parse_tools(args.tools)
    except ValueError as exc:
        parser.error(str(exc))
    if args.passive and args.scan_subdomains:
        parser.error("--scan-subdomains cannot be combined with --passive")
    if args.passive and args.tools:
        parser.error("--tools cannot be combined with --passive")

    configure_logging(args.verbose)
    try:
        settings = build_settings(args)
    except OSError as exc:
        parser.error(f"cannot read --env-file: {exc}")
    except ValueError as exc:
        parser.error(str(exc))
    if settings.parallel_factor != args.parallel:
        logger.warning("Parallel factor adjusted to %s (valid range: 1-5)", settings.parallel_factor)
    if args.prompt_api_keys:
        prompt_for_api_keys(settings)

    banner.show(sys.stderr, enabled=not args.no_banner)
    print(f"Starting reconnaissance on {args.target}...", file=sys.stderr)
    try:
        results = asyncio.run(analyze_target(args.target, settings))
    except InvalidTarget as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except KeyboardInterrupt:
        print("\nOperation cancelled by user", file=sys.stderr)
        return EXIT_INTERRUPTED
    except Exception as exc:
        logger.debug("Scan failed", exc_info=True)
        print(f"Error analyzing target: {exc}", file=sys.stderr)
        return EXIT_ERROR

    try:
        written = save_report(results, args.output, args.output_dir)
    except OSError as exc:
        print(f"Error saving report: {exc}", file=sys.stderr)
        return EXIT_ERROR

    if args.output == "text":
        print("\n" + format_report_text(results))
    else:
        print(f"\nAnalysis complete. Risk level: {results['risk_level']}")
        print(f"Found {len(results['findings'])} findings.")

    print("\nResults saved to:")
    for path in written:
        print(f"  - {path}")
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
