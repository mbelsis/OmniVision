<p align="center">
  <img src="assets/logo.svg" alt="OmniVision - external attack-surface scanner" width="560">
</p>

# OmniVision

OmniVision is an external attack-surface scanner. Point it at a domain, an IP address or a subnet and it reports what an outsider can learn about that perimeter: exposed services, known-exploited vulnerabilities, blacklist and phishing listings, email and DNS hardening gaps, subdomain takeover risks, exposed files, weak TLS and more. Findings are scored and grouped into a report a security lead can act on.

> [!WARNING]
> **Authorized use only.** Use OmniVision only against domains and IP addresses that you own, or for which you have explicit authorization from the owner to perform this kind of security testing. Active mode port-scans the target and probes its web, mail and DNS servers; scanning systems without permission may be illegal.
>
> **No warranty.** This tool is provided "as is", without warranties of any kind. The author accepts no responsibility or liability for how it is used, for the accuracy of its results, or for any damage or loss arising from its use. You alone are responsible for what you scan.

## Install

Requires Python 3.9 or newer.

```bash
git clone https://github.com/mbelsis/OmniVision.git
cd OmniVision
python3 -m venv .venv
source .venv/bin/activate            # Windows: .venv\Scripts\activate
python -m pip install --upgrade pip
pip install -e .
omnivision --version
```

Notes:

- On macOS and most Linux systems the command is `python3`, not `python`. Inside the activated environment both names work.
- Do not skip the `pip` upgrade. The `pip` bundled with older Pythons (for example the one shipped with macOS) is too old for this install and fails with `File "setup.py" or "setup.cfg" not found`.
- The `omnivision` command exists only while the environment is activated. In a new terminal, run `source .venv/bin/activate` again, or call it directly as `.venv/bin/omnivision`.

### Make the command permanent

To run `omnivision` from any folder and any new terminal without activating the environment, add an alias to your shell profile. Replace `pathto` with the location of your clone:

```bash
echo 'alias omnivision="$HOME/pathto/OmniVision/.venv/bin/omnivision"' >> ~/.zshrc
source ~/.zshrc
```

This is for zsh, the default shell on macOS. With bash (most Linux systems), use `~/.bashrc` in place of `~/.zshrc`. Keep the `OmniVision` folder and its `.venv` where they are afterwards; moving either breaks the alias.

Optional extras, both described under [External tools and prerequisites](#external-tools-and-prerequisites):

- **nmap** for port and service scanning.
- **Docker** for the external scanners (`--tools`).

## Usage

```bash
omnivision example.com                      # full active scan of a domain
omnivision example.com --passive            # third-party data and DNS only; nothing intrusive
omnivision 203.0.113.10                     # a single address
omnivision 203.0.113.0/24 --max-hosts 64    # a subnet
omnivision example.com --tools nuclei,zap   # add Docker-based vulnerability scanners
omnivision example.com -o all --output-dir reports
python3 -m omnivision example.com           # same as the `omnivision` command
```

Raw JSON is always saved. `--output` adds `text` (default), `html`, `csv` or `all`.

Exit codes: `0` success, `1` scan failed, `2` bad arguments, `130` interrupted.

### Options

| Option | Purpose |
| --- | --- |
| `--passive` | No port scan, zone-transfer attempt, SMTP probe, sensitive-file probing or external scanners |
| `--tools LIST` | Docker scanners to run against a domain: `nuclei`, `nikto`, `zap`, `testssl`, or `all` |
| `--tool-timeout N` | Seconds allowed per external scanner (default 900) |
| `--skip LIST` | Checks to leave out (names below) |
| `--days N` | Look-back window for newly registered look-alike domains (default 30) |
| `--max-hosts N` | Cap on hosts scanned in a subnet (default 256) |
| `--parallel N` | Concurrency factor 1-5 |
| `--nmap-timeout N` | Seconds per nmap scan (default 300) |
| `--no-cache` | Do not cache threat feeds in `~/.cache/omnivision` |
| `--no-progress` | Disable progress bars |
| `-v`, `-vv` | Progress or debug logging |

Names accepted by `--skip`: `dns_security`, `email_security`, `dns_hardening`, `http_headers`, `web_security`, `certificate_logs`, `subdomains`, `cloud_exposure`, `reputation`, `domain_blacklists`, `registration`, `breaches`, `otx`, `typosquatting`, `ssl_cert`, `internetdb`, `blacklists`, `routing`, `nmap`.

## Examples

The outputs below are abridged from real runs. Results depend on the target and on the day, so yours will differ.

### 1. Passive review of a domain

Nothing intrusive is sent to the target: only DNS queries, ordinary web requests and third-party data.

```console
$ omnivision example.com --passive
Starting reconnaissance on example.com...

Analysis complete. Risk level: MEDIUM
Found 14 findings.

Results saved to:
  - recon_example_com_20261210_073225.json
  - recon_example_com_20261210_073225.txt
```

The text report opens with the score and a per-category breakdown:

```text
==================================================
EXTERNAL RECONNAISSANCE REPORT FOR example.com
==================================================
Target Type: DOMAIN
Risk Level: MEDIUM
Risk Score: 65

WARNING: Target appears to be behind a CDN
CDN Provider: Cloudflare

RISK BY CATEGORY
--------------------------------------------------
  Cloud Storage                    MEDIUM      5 findings  score 25
  HTTP Security Headers            MEDIUM      3 findings  score 20
  Web Security                     MEDIUM      4 findings  score 15
  DNS Hardening                    LOW         1 findings  score 5

FINDINGS SUMMARY
--------------------------------------------------
MEDIUM Severity Findings:
  1. [HTTP Security Headers] HSTS not enabled, potential SSL/TLS downgrade risk
  2. [Web Security] http://example.com/ does not redirect to HTTPS (status 200)
  3. [Cloud Storage] A publicly listable Google Cloud Storage bucket named 'example-com' exists; confirm whether it is yours

LOW Severity Findings:
  1. [DNS Hardening] No CAA record for example.com; any certificate authority may issue certificates for it
  2. [Web Security] No Content-Security-Policy header
```

Then one section per check:

```text
IP: 104.20.23.154
  Open Ports (InternetDB): 80, 443, 2052, 2053, 8080, 8443
  Tags: cdn
  Network: 104.20.16.0/20 - AS13335 (CLOUDFLARENET - Cloudflare, Inc., US) - RPKI: valid
  DNS Blocklists: clean (8 checked)
  Port Scan: Port scan skipped

EMAIL HARDENING
--------------------------------------------------
SPF DNS lookups: 0 (limit 10)
DMARC policy: reject
DKIM: wildcard record with an empty key (the domain declares it signs no mail)

DNS HARDENING
--------------------------------------------------
DNSSEC: enabled
CAA: no records
Nameserver spread: 6 addresses in 6 networks

PHISHING AND MALWARE REPUTATION
--------------------------------------------------
OpenPhish: not listed
Not checked (no API key): urlhaus, virustotal, safebrowsing

DOMAIN REGISTRATION
--------------------------------------------------
Registrar: RESERVED-Internet Assigned Numbers Authority
Expires: 2027-08-13
Status: client delete prohibited, client transfer prohibited, client update prohibited

RECOMMENDATIONS
--------------------------------------------------
1. Publish CAA records naming the certificate authorities you use
2. Redirect all HTTP traffic to HTTPS
```

### 2. Full active scan of a host with known problems

Active mode adds the port scan, sensitive-file probing, mail-server and nameserver probes. This run is against `scanme.nmap.org`, a host the Nmap project provides for testing.

```console
$ omnivision scanme.nmap.org --skip typosquatting -o all --output-dir reports
```

```text
Risk Level: CRITICAL
Risk Score: 110

HIGH Severity Findings:
  1. [Vulnerabilities] 45.33.32.156 has 26 vulnerabilities with a high probability of exploitation (EPSS >= 50%): CVE-2013-5704, CVE-2014-0226, CVE-2015-3183 and 23 more
  2. [Vulnerabilities] Found 138 known vulnerabilities for 45.33.32.156

MEDIUM Severity Findings:
  1. [Exposed Services] Critical service SSH exposed on 45.33.32.156 port 22 (seen by InternetDB)

LOW Severity Findings:
  1. [DNS Hardening] DNSSEC is not enabled for nmap.org; DNS answers can be forged

DNS HARDENING
--------------------------------------------------
DNSSEC: not enabled
CAA: 0 issue "letsencrypt.org"
Zone transfer: refused by all nameservers
Open recursion: none
Wildcard DNS: yes (every subdomain resolves)
```

`-o all` writes four files: the raw `.json`, the `.txt` report, a styled `.html` report and a `_findings.csv` with one row per finding for spreadsheets or ticketing.

### 3. What a badly exposed web server looks like

Findings from a deliberately misconfigured test server (the hostname is a placeholder):

```text
CRITICAL Severity Findings:
  1. [Web Security] Exposed Git repository: https://shop.example.com/.git/HEAD
  2. [Web Security] Exposed environment file with secrets: https://shop.example.com/.env

HIGH Severity Findings:
  1. [Web Security] Exposed phpinfo() output: https://shop.example.com/phpinfo.php
  2. [SSL Certificate] Certificate uses a weak 1024-bit RSA key

MEDIUM Severity Findings:
  1. [SSL Certificate] Certificate is signed with the broken SHA1 algorithm
  2. [SSL Certificate] Server still accepts deprecated protocols: TLSv1, TLSv1.1
  3. [SSL Configuration] Weak TLS cipher suites offered on port 443 (weakest grade F)

LOW Severity Findings:
  1. [Web Security] Cookies set without security attributes: PHPSESSID (missing HttpOnly, SameSite)
  2. [Web Security] Response headers disclose software versions: Server: nginx/1.31.8; x-powered-by: PHP/5.6.40
```

Exposed files are confirmed by their content, not by the status code, so a site that answers `200` to every path does not produce false alarms.

### 4. Adding the Docker scanners

```console
$ omnivision shop.example.com --tools nuclei,zap --tool-timeout 600
```

Each tool gets its own report section and its issues join the findings list:

```text
EXTERNAL SCANNER: NUCLEI
--------------------------------------------------
Result: 3 high, 1 medium

EXTERNAL SCANNER: ZAP
--------------------------------------------------
Result: 2 high, 2 medium, 10 low, 1 info

HIGH Severity Findings:
  1. [Web Vulnerability (Nuclei)] Generic Env File Disclosure (https://shop.example.com/.env)
  2. [Web Vulnerability (OWASP ZAP)] PHP Version with Known Vulnerabilities (1 instances)
MEDIUM Severity Findings:
  1. [Web Vulnerability (Nuclei)] Git Configuration - Detect (https://shop.example.com/.git/config)
  2. [Web Vulnerability (OWASP ZAP)] Content Security Policy (CSP) Header Not Set (3 instances)
```

The first run of each scanner downloads its Docker image, and Nuclei also downloads its templates; see [External tools and prerequisites](#external-tools-and-prerequisites).

### 5. More command lines

```bash
# A subnet, port scan only on the first 32 hosts, faster
omnivision 203.0.113.0/24 --max-hosts 32 --parallel 3

# With API keys from the environment
export SHODAN_API_KEY=... VIRUSTOTAL_API_KEY=...
omnivision example.com --passive -o html

# Just the email and DNS posture
omnivision example.com --passive --skip typosquatting,subdomains,cloud_exposure,certificate_logs,web_security,http_headers

# Use the exit code in a script
omnivision example.com --passive --no-progress || echo "scan failed"
```

## What it checks

### Works with no API keys

| Area | Checks | Source |
| --- | --- | --- |
| Exposed services | Open ports, service versions, weak TLS ciphers | nmap, Shodan InternetDB |
| Vulnerabilities | CVEs per host, which are actively exploited, which are likely to be | InternetDB, CISA KEV, FIRST EPSS |
| IP blacklists | DNS blocklists, hijacked networks, botnet C2, compromised hosts, Tor exits | SpamCop, Barracuda, PSBL, UCEPROTECT, DroneBL and others; Spamhaus DROP, Feodo Tracker, Emerging Threats |
| Phishing listings | Whether your own domain hosts listed phishing URLs | OpenPhish |
| Domain blacklists | Domain reputation blocklists | Spamhaus DBL, SURBL, URIBL |
| Email hardening | SPF (including the 10-lookup limit), DMARC policy and gaps, DKIM key strength, MTA-STS, TLS-RPT, BIMI, STARTTLS on mail servers | DNS, SMTP |
| DNS hardening | DNSSEC, CAA, nameserver diversity, open zone transfer, open recursion, wildcard DNS | DNS |
| Subdomains | Discovery from certificate logs and common names; dangling CNAMEs and takeover-prone services | crt.sh, DNS |
| Web exposure | Exposed `.git`, `.env`, backups, credentials files; cookie flags; version disclosure; CSP; HTTPS redirect; `security.txt` | HTTP |
| HTTP headers | HSTS, clickjacking and content-type protections, CDN detection | HTTP |
| TLS | Expiry, trust, hostname match, key size, signature algorithm, deprecated protocol versions | Direct handshake |
| Certificates | Recent and non-production certificates issued for the domain | crt.sh |
| Cloud | Public storage buckets and public code organizations named after the domain | AWS, Azure, GCP, GitHub |
| Look-alike domains | Recently registered typosquatting domains | DNS, WHOIS |
| Registration | Expiry date, registrar, transfer lock | RDAP |
| Routing | Origin network and RPKI validity of each prefix | Team Cymru, RIPEstat |
| Breaches | Public data breaches recorded for the domain | Have I Been Pwned |

### Optional API keys

Set these as environment variables, pass the matching flag, or use `--prompt-api-keys`.

| Variable | Flag | Adds |
| --- | --- | --- |
| `SHODAN_API_KEY` | `--shodan-key` | Full Shodan host data |
| `ABUSEIPDB_API_KEY` | `--abuseipdb-key` | Abuse confidence score per IP |
| `OTX_API_KEY` | `--otx-key` | AlienVault OTX threat pulses |
| `CENSYS_API_ID`, `CENSYS_API_SECRET` | `--censys-id`, `--censys-secret` | Censys host data |
| `VIRUSTOTAL_API_KEY` | `--virustotal-key` | Vendor detections for the domain |
| `ABUSECH_AUTH_KEY` | `--abusech-key` | URLhaus malware-hosting listings |
| `GOOGLE_SAFE_BROWSING_KEY` | `--safebrowsing-key` | Google Safe Browsing status |

## External tools and prerequisites

OmniVision itself is pure Python and installs with `pip`. Two kinds of external software are optional. Without them the scan still runs; the related part is skipped and the report says so.

| Tool | Used for | Needed when | How it gets installed |
| --- | --- | --- | --- |
| [nmap](https://nmap.org/download) | Port scan, service versions, TLS cipher grading | Any active scan (not `--passive`, not `--skip nmap`) | **You install it.** macOS: `brew install nmap`. Debian/Ubuntu: `sudo apt install nmap`. Windows: the installer from nmap.org. It must be on the `PATH`. |
| [Docker](https://docs.docker.com/get-docker/) | Running the four scanners below | Only when you pass `--tools` | **You install it.** Docker Desktop on macOS and Windows, Docker Engine on Linux. It must be running, and your user must be able to run `docker` without `sudo`. |
| Nuclei, Nikto, OWASP ZAP, testssl.sh | Deeper vulnerability, web and TLS scanning | Only the ones you name in `--tools` | **Downloaded automatically** by Docker, as described below. |

### The Docker scanners

Nothing is downloaded when you install OmniVision or run a normal scan. A scanner image is downloaded only the first time you name that scanner in `--tools`. Docker pulls it from its official registry, keeps it, and reuses it on later runs.

| `--tools` name | Finds | Image | Approx. download |
| --- | --- | --- | --- |
| `nuclei` | Known vulnerabilities and misconfigurations from community templates | `projectdiscovery/nuclei:latest` | 0.9 GB |
| `nikto` | Web server misconfigurations and dangerous files | `ghcr.io/sullo/nikto:latest` | 50 MB |
| `zap` | OWASP ZAP baseline scan (passive web application issues) | `ghcr.io/zaproxy/zaproxy:stable` | 2.2 GB |
| `testssl` | In-depth TLS configuration review | `ghcr.io/testssl/testssl.sh:latest` | 35 MB |

Things to know:

- **First run is slow.** The download counts against `--tool-timeout` (default 900 seconds per tool). On a slow connection, pull the images beforehand so the scan does not time out:

  ```bash
  docker pull projectdiscovery/nuclei:latest
  docker pull ghcr.io/sullo/nikto:latest
  docker pull ghcr.io/zaproxy/zaproxy:stable
  docker pull ghcr.io/testssl/testssl.sh:latest
  ```

- **Nuclei also downloads its templates** on its first run, which adds a few minutes. They are stored in a Docker volume named `omnivision-nuclei` and reused afterwards.
- **Images are not updated automatically.** Run the `docker pull` commands again to get newer versions.
- **To remove everything:** `docker rmi` the four images and `docker volume rm omnivision-nuclei`.
- **These scanners are intrusive** and can take several minutes each. They run only against domain targets, never in `--passive` mode, and only when you ask for them.
- If Docker is missing or not running, the report shows an error for that scanner and the rest of the scan completes normally.

## Reports

Each report has a risk level and score, a per-category breakdown, findings by severity, per-IP details, one section per check, and recommendations. Severity levels are CRITICAL, HIGH, MEDIUM, LOW and INFO. Scoring weights live in `omnivision/config.py`.

## Development

```bash
source .venv/bin/activate
pip install -r requirements-dev.txt
python -m pytest -q
```

The test suite makes no network connections; an automatic fixture blocks sockets. It passes on Python 3.9 and 3.12.

Layout:

```
omnivision/
  cli.py            command line
  scanner.py        orchestration and scoring
  config.py         settings and risk weights
  checks/           checks that touch the target (DNS, email, web, TLS, nmap, scanners)
  intel/            third-party data sources
  reports/          text, HTML and CSV output
tests/
```

## License and disclaimer

OmniVision is open source software released under the [MIT License](LICENSE): you may use, copy, modify and redistribute it freely, including commercially.

It is provided "as is", without warranty of any kind, and the author is not responsible or liable for any use of it or for any consequences of that use. Use it only against domains and IP addresses that you own or that you have explicit authorization from the owner to test.
