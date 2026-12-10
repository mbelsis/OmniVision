<p align="center">
  <img src="assets/logo.svg" alt="OmniVision - external attack-surface scanner" width="560">
</p>

<h1 align="center">OmniVision</h1>

<p align="center">
  <b>See your network perimeter the way an attacker does.</b><br>
  An open-source external attack-surface scanner for domains, IP addresses and subnets.
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-2ea44f" alt="MIT license"></a>
  <img src="https://img.shields.io/badge/python-3.9%2B-3776ab?logo=python&logoColor=white" alt="Python 3.9 or newer">
  <img src="https://img.shields.io/badge/platform-macOS%20%7C%20Linux%20%7C%20Windows-555" alt="macOS, Linux and Windows">
  <img src="https://img.shields.io/badge/API%20keys-optional-f39c12" alt="API keys are optional">
  <img src="https://img.shields.io/badge/reports-text%20%7C%20HTML%20%7C%20JSON%20%7C%20CSV-8e44ad" alt="Text, HTML, JSON and CSV reports">
</p>

<p align="center">
  <a href="https://mbelsis.github.io/OmniVision/"><b>Project page</b></a> ·
  <a href="#install">Install</a> ·
  <a href="#examples">Examples</a> ·
  <a href="#command-reference">Command reference</a> ·
  <a href="#what-it-checks">What it checks</a> ·
  <a href="#optional-api-keys">API keys</a>
</p>

---

OmniVision is an external attack-surface scanner. Point it at a domain, an IP address or a subnet and it reports what an outsider can learn about that perimeter: exposed services, known-exploited vulnerabilities, blacklist and phishing listings, email and DNS hardening gaps, subdomain takeover risks, exposed files, weak TLS, breached staff accounts, ransomware leak-site listings and more. Findings are scored and grouped into a report a security lead can act on.

```console
$ omnivision example.com --passive
Starting reconnaissance on example.com...

Analysis complete. Risk level: MEDIUM
Found 14 findings.
```

## Highlights

| | |
| --- | --- |
| 🔎 **Exposed services** | Open ports, software versions and weak ciphers on every address, from nmap, Shodan, Censys and InternetDB. |
| 🧨 **Exploited vulnerabilities** | CVEs per host, marked when they are being exploited in the wild (CISA KEV) or likely to be soon (EPSS). |
| 📧 **Email and DNS hardening** | SPF, DKIM, DMARC, MTA-STS, DNSSEC, CAA, zone transfers and open resolvers. |
| 🌐 **Web and TLS** | Security headers, exposed files such as `.git` and `.env`, certificate problems and deprecated protocols. |
| 🧭 **Subdomains** | Discovery through certificate logs, takeover risks, forgotten staging and legacy hosts. |
| 🚫 **Reputation** | Blocklists, phishing and malware feeds, VirusTotal, Google Safe Browsing, AbuseIPDB and abuse.ch. |
| 🔑 **Breached accounts** | Your email addresses in breach data and in the logs of password-stealing malware. |
| 🕸️ **Dark web exposure** | Whether a ransomware group has listed your company on its leak site. |
| 🐳 **Deeper scans on demand** | Nuclei, Nikto, OWASP ZAP and testssl.sh from their official Docker images. |
| 📊 **One scored report** | Findings by severity, a risk score, per-address details and recommendations. |

**No API key is required.** Most checks use free, public sources; optional keys add more sources and more detail. With `--passive`, nothing intrusive is sent to the target.

> [!WARNING]
> **Authorized use only.** Use OmniVision only against domains and IP addresses that you own, or for which you have explicit authorization from the owner to perform this kind of security testing. Active mode port-scans the target and probes its web, mail and DNS servers; scanning systems without permission may be illegal.
>
> **No warranty.** This tool is provided "as is", without warranties of any kind. The author accepts no responsibility or liability for how it is used, for the accuracy of its results, or for any damage or loss arising from its use. You alone are responsible for what you scan.

## Contents

- [Install](#install) · [API keys in a `.env` file](#add-your-api-keys-optional) · [Permanent command](#make-the-command-permanent)
- [Usage](#usage) · [Command reference](#command-reference)
- [Examples](#examples)
- [What it checks](#what-it-checks) · [Optional API keys](#optional-api-keys)
- [External tools and prerequisites](#external-tools-and-prerequisites)
- [Reports](#reports) · [Development](#development) · [License and disclaimer](#license-and-disclaimer)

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

### Add your API keys (optional)

OmniVision works without any API keys. If you have some, put them in a `.env` file once and they are used on every run:

```bash
cp .env.example .env
chmod 600 .env
```

Open `.env` in an editor and fill in the keys you have, one per line, for example `SHODAN_API_KEY=your-key`. Leave the rest empty. Then check that the file is picked up:

```console
$ omnivision example.com --passive -v
... INFO - Loaded 1 API key(s) from /path/to/OmniVision/.env
```

The file is found when you run the command from the folder that contains it. To use the same keys from any folder, keep it at `~/.config/omnivision/.env` instead. Full details, including the list of key names and where to get them, are under [Optional API keys](#optional-api-keys).

### Make the command permanent

To run `omnivision` from any folder and any new terminal without activating the environment, add an alias to your shell profile. Run this **from inside the `OmniVision` folder**; `$PWD` fills in the folder's location for you, so there is no path to type:

```bash
echo "alias omnivision=\"$PWD/.venv/bin/omnivision\"" >> ~/.zshrc
source ~/.zshrc
```

Check it with `alias omnivision`: the path shown should be the folder you installed into, ending in `.venv/bin/omnivision`.

This is for zsh, the default shell on macOS. With bash (most Linux systems), use `~/.bashrc` in place of `~/.zshrc`. Keep the `OmniVision` folder and its `.venv` where they are afterwards; moving either breaks the alias.

If the command answers `no such file or directory`, the alias points at the wrong place. Remove it and add it again from inside the folder:

```bash
sed -i '' '/alias omnivision=/d' ~/.zshrc      # on Linux: sed -i '/alias omnivision=/d' ~/.bashrc
```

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

### Command reference

```text
omnivision [options] target
```


**Target**

| Parameter | What it does | Why you would use it |
| --- | --- | --- |
| `target` | The domain (`example.com`), IP address (`203.0.113.10`) or subnet (`203.0.113.0/24`) to assess. Required. | A domain gets the full set of checks (DNS, email, web, certificates, subdomains and its IP addresses). An IP or subnet gets only the per-address checks. |

**Scan behaviour**

| Parameter | What it does | Why you would use it |
| --- | --- | --- |
| `--passive` | Turns off everything intrusive: the nmap port scan, zone-transfer and open-resolver tests, the mail-server STARTTLS probe, sensitive-file probing, deprecated-TLS probing and the Docker scanners. | Use it for a first look, for frequent monitoring, or when you must not send unusual traffic to the target. Results then rely on DNS, ordinary web requests and third-party data. |
| `--scan-subdomains` | Also port-scans servers that only a subdomain points at (for example `vpn.example.com` on its own address). Cannot be combined with `--passive`. | By default such servers are looked up in third-party data only, because a subdomain can point at someone else's infrastructure. Turn this on when you know those hosts are yours. CDN edges and shared hosting servers are still never scanned. |
| `--tools LIST` | Runs Docker-based scanners against a domain target. Comma-separated: `nuclei`, `nikto`, `zap`, `testssl`, or `all`. Cannot be combined with `--passive`. | They find web and TLS vulnerabilities the built-in checks do not look for. They are off by default because they are intrusive, slow and need Docker. |
| `--tool-timeout N` | Seconds allowed for each Docker scanner. Default 900. | Raise it for large sites or for the first run, when the image download counts against this time. Lower it to cap how long a scan can take. |
| `--skip LIST` | Leaves out the named checks. Comma-separated; the accepted names are listed below this table. | Speeds up a scan, avoids a slow or irrelevant check (typosquatting is the slowest), or narrows the report to one topic. |
| `--days N` | How far back to look for newly registered look-alike (typosquatting) domains. Default 30. | A recently registered look-alike is a likely phishing setup. Use a larger number for a first assessment and a smaller one for regular monitoring. |
| `--company NAME` | Company name to look for on ransomware leak sites, in addition to the domain. | Leak sites often name the company ("Example Holdings") rather than its domain. Listings that only resemble the name are reported as leads to confirm, not as proof. |
| `--emails FILE` | Text file with email addresses, one per line (`#` starts a comment). Each address is looked up in two free breach indexes, XposedOrNot and LeakCheck. No key or account is needed. | Shows which of your own addresses appear in breaches, whether a password was exposed, and whether one was captured by password-stealing malware. The first 25 addresses are checked, one per second, because the free services limit lookups to about 25 an hour. |
| `--max-hosts N` | Maximum number of addresses scanned for a subnet, or for a domain that resolves to many addresses. Default 256. | Protects against accidentally scanning a huge range. If the limit is hit, the report says only the first N hosts were scanned. |
| `--parallel N`, `-p N` | Concurrency factor from 1 to 5. Default 1, which scans five addresses at a time; each step adds five more. | Higher values finish subnets faster but send more traffic at once and are more likely to hit rate limits on the free data sources. |
| `--nmap-timeout N` | Seconds to wait for the nmap scan of each address. Default 300. | Hosts behind firewalls can make nmap very slow. Raise it to avoid cut-off scans; lower it to keep subnet scans moving. |

**Output**

| Parameter | What it does | Why you would use it |
| --- | --- | --- |
| `--output FORMAT`, `-o FORMAT` | Report format: `text` (default), `html`, `csv` or `all`. The raw JSON is always saved as well. | `text` for reading in a terminal, `html` for sharing with management, `csv` for spreadsheets and ticketing, JSON for automation. |
| `--output-dir DIR` | Folder where report files are written. Default: the current folder. Created if missing. | Keeps reports in one place instead of wherever the command happened to be run. |
| `--verbose`, `-v`, `-vv` | `-v` prints progress messages; `-vv` prints debug detail, including every failed lookup. | Use it to see what the scan is doing or to work out why a check returned an error. |
| `--no-progress` | Hides the progress bars. | Needed for clean output in scripts, scheduled jobs and log files. |
| `--no-banner` | Hides the logo shown at start-up. | The logo appears only in a terminal, never in a file or a pipe, so scripts are unaffected. Use this if you simply prefer a quiet start. Colors are dropped when the `NO_COLOR` environment variable is set. |
| `--no-cache` | Does not store downloaded threat feeds on disk. | By default, feeds such as CISA KEV and Spamhaus DROP are kept in `~/.cache/omnivision` for six hours, so repeat scans are faster and gentler on the providers. Use this flag to force fresh data or to leave nothing on disk. |

**API keys**

| Parameter | What it does | Why you would use it |
| --- | --- | --- |
| `--env-file PATH` | Reads API keys from a file of `NAME=value` lines. Without it, `.env` in the current folder is used, then `~/.config/omnivision/.env`. | Type your keys once instead of on every run. Environment variables and flags still override the file. |
| `--prompt-api-keys` | Asks for each API key that is not already set. What you type is not shown. | The safest way to supply keys by hand: they do not end up in your shell history. |
| `--shodan-key KEY` | Shodan API key. Environment variable: `SHODAN_API_KEY`. | Adds full Shodan host data. Without it, the free keyless InternetDB still provides ports and CVEs. |
| `--abuseipdb-key KEY` | AbuseIPDB API key. Environment variable: `ABUSEIPDB_API_KEY`. | Adds an abuse confidence score for each IP address, based on reports from other networks. |
| `--otx-key KEY` | AlienVault OTX API key. Environment variable: `OTX_API_KEY`. | Shows whether the domain appears in community threat reports. |
| `--censys-token TOKEN` | Censys personal access token (starts with `censys_`). Environment variable: `CENSYS_API_TOKEN`. | A second, independent view of open ports, plus the software behind each port and flags such as login pages, databases and remote access. |
| `--virustotal-key KEY` | VirusTotal API key. Environment variable: `VIRUSTOTAL_API_KEY`. | Shows whether security vendors flag your domain as malicious. |
| `--abusech-key KEY` | abuse.ch Auth-Key. Environment variable: `ABUSECH_AUTH_KEY`. | Checks URLhaus and ThreatFox for malware hosted on, or controlled from, your domain and each of its addresses. |
| `--hibp-key KEY` | Have I Been Pwned API key. Environment variable: `HIBP_API_KEY`. | Adds the number of your email addresses found in breaches and the accounts found in infostealer logs. Works only for domains you have verified in your Have I Been Pwned dashboard. |
| `--ransomware-live-key KEY` | ransomware.live API key. Environment variable: `RANSOMWARE_LIVE_API_KEY`. | Optional. The leak-site check works without it; the key adds details for a listing: how much data the group claims, the ransom, and how many staff and customer passwords were captured by malware. |
| `--leakcheck-key KEY` | LeakCheck API key. Environment variable: `LEAKCHECK_API_KEY`. | Counts the accounts at your domain found in leaked data and in infostealer logs. Needs a paid LeakCheck plan that includes API access and domain search. Passwords are never stored or shown. |
| `--xposedornot-key KEY` | XposedOrNot API key. Environment variable: `XPOSEDORNOT_API_KEY`. | Free domain-wide search: how many addresses at your domain appear in breaches, per breach. The key only works for a domain you have verified with XposedOrNot. |
| `--safebrowsing-key KEY` | Google Safe Browsing API key. Environment variable: `GOOGLE_SAFE_BROWSING_KEY`. | Shows whether browsers warn visitors away from your site. |

**Other**

| Parameter | What it does | Why you would use it |
| --- | --- | --- |
| `--version` | Prints the installed version and exits. | Useful when reporting a problem. |
| `-h`, `--help` | Prints the built-in summary of all options and exits. | A quick reminder without opening this page. |

Names accepted by `--skip`: `dns_security`, `email_security`, `dns_hardening`, `http_headers`, `web_security`, `certificate_logs`, `subdomains`, `cloud_exposure`, `reputation`, `domain_blacklists`, `registration`, `breaches`, `leaked_credentials`, `exposed_accounts`, `email_exposure`, `leak_sites`, `otx`, `typosquatting`, `ssl_cert`, `internetdb`, `blacklists`, `routing`, `nmap`.

Every key can be given in a `.env` file, as an environment variable, as a flag, or through `--prompt-api-keys`; see [Optional API keys](#optional-api-keys). Prefer the file or the prompt: a key typed as a flag is saved in your shell history. All keys are optional; a source without a key is simply skipped.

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

<details>
<summary><b>Show the full sample output</b></summary>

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

</details>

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

### 5. Breached accounts and dark web exposure

```console
$ omnivision example.com --passive --company "Example Ltd" --emails staff.txt
```

`--company` adds the company name to the search of ransomware leak sites, and `--emails` checks a list of your own addresses (one per line) against two free breach indexes. Neither needs an API key.

```text
RANSOMWARE LEAK SITES (RANSOMWARE.LIVE)
--------------------------------------------------
Searched for: "example.com", "Example Ltd"
Listings for this domain: 1
  2026-10-06 - example.com - group incransom - US
    https://www.ransomware.live/id/ZXhhbXBsZS5jb21AaW5jcmFuc29t

EMAIL ADDRESS EXPOSURE (XPOSEDORNOT, LEAKCHECK)
--------------------------------------------------
Addresses checked: 3 of 3; found in breaches: 1
  ann@example.com: 4 breaches (Adobe, Canva, LinkedIn, Dropbox) [password exposed]
  bob@example.com: 0 breaches
  cy@example.com: 0 breaches
Breach data from XposedOrNot (xposedornot.com) and LeakCheck (leakcheck.io)

CRITICAL Severity Findings:
  1. [Dark Web Exposure] example.com was listed as a victim on the leak site of the incransom ransomware group on 2026-10-06. Stolen data may have been published
MEDIUM Severity Findings:
  1. [Data Breaches] 1 of 3 email addresses checked appear in breaches, 1 with a leaked password. Change those passwords wherever they were reused and turn on multi-factor authentication
```

For a view of the whole domain, not only the addresses you list, add one of the domain-search keys. `XPOSEDORNOT_API_KEY` is free; `HIBP_API_KEY` and `LEAKCHECK_API_KEY` are paid. See [Optional API keys](#optional-api-keys). When several of these sources report exposed accounts, the report combines them into one finding with a count per source, so the same exposure is scored once.

The leak-site check reads the public ransomware.live index. OmniVision never connects to Tor or to a hidden service.

### 6. More command lines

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
| Breaches | Public data breaches recorded for the domain. With `--emails`: which of your listed addresses appear in breaches, with exposed passwords and infostealer logs flagged (no key needed). With a domain-search key (XposedOrNot, free; Have I Been Pwned or LeakCheck, paid): how many addresses at your domain appear in third-party breaches | Have I Been Pwned, XposedOrNot, LeakCheck |
| Dark web exposure | Whether a ransomware group has listed your domain or company name on its leak site inside the Tor network | ransomware.live |

How addresses are handled:

- **Hosts behind subdomains.** Subdomains often point at servers the main domain does not (an old site, a staging server, a VPN gateway). Each such address is looked up in the third-party sources and listed in the report with its host names. It is not port-scanned by default, because it may be shared or third-party hosting. Add `--scan-subdomains` when you know those hosts are yours; CDN edges and shared hosting servers are still left alone.
- **CDN edges are not port-scanned.** When an address belongs to a CDN such as Cloudflare, a port scan would describe the CDN, not your server, so it is skipped.
- **Shared hosting is reported but not scored.** If an address is a hosting provider's shared server, its open ports and vulnerabilities are shown as information only: they belong to the provider's platform, not to you.

### Optional API keys

There are four ways to supply a key. If the same key is given more than once, the later one in this list wins:

1. **A `.env` file** (recommended): type the keys once and they are used on every run.
2. **Environment variables**, for example `export SHODAN_API_KEY=...`.
3. **Command-line flags**, for example `--shodan-key ...`. These end up in your shell history.
4. **`--prompt-api-keys`**, which asks for any key still missing without showing what you type.

#### Keeping keys in a `.env` file

```bash
cp .env.example .env
chmod 600 .env          # only you can read it
```

Then open `.env` and fill in the keys you have. Leave the others empty:

```ini
SHODAN_API_KEY=your-shodan-key
VIRUSTOTAL_API_KEY=your-virustotal-key
ABUSEIPDB_API_KEY=
```

OmniVision looks for the file in this order and uses the first one it finds:

1. the path given with `--env-file PATH`
2. `.env` in the folder you run the command from
3. `~/.config/omnivision/.env`

If you run `omnivision` from different folders (for example through the shell alias above), use the third location so the keys are always found:

```bash
mkdir -p ~/.config/omnivision
cp .env.example ~/.config/omnivision/.env
chmod 600 ~/.config/omnivision/.env
```

Check each provider's terms before relying on a free key. In particular, VirusTotal's free public API is limited to 4 lookups a minute and 500 a day, and its terms do not allow use in business workflows or commercial products; that needs a premium key.

The file holds secrets. Do not commit or share it; `.gitignore` already excludes `.env`. OmniVision warns if other users of the computer can read the file, reads only the key names listed below, and never prints key values. Run with `-v` to see which file was loaded.

| Variable | Flag | Adds |
| --- | --- | --- |
| `SHODAN_API_KEY` | `--shodan-key` | Full Shodan host data: organization, country, operating system and Shodan's own port and vulnerability records |
| `ABUSEIPDB_API_KEY` | `--abuseipdb-key` | Abuse confidence score per IP |
| `OTX_API_KEY` | `--otx-key` | Community threat reports on AlienVault OTX that name your domain, listed with titles and links. Anyone can publish one, so they are leads to review, not proof. OTX does not reject a wrong key, so a typing mistake goes unnoticed |
| `CENSYS_API_TOKEN` | `--censys-token` | Censys view of each address: open ports, the software behind them, and flags such as login pages, exposed databases and remote access. Create a personal access token in the Censys Platform; the older API ID and secret stopped working when Censys retired that API on 30 September 2026. Lookups are sent one at a time, as Censys requires |
| `VIRUSTOTAL_API_KEY` | `--virustotal-key` | Which security vendors flag the domain as malicious or suspicious. Uses one lookup per scan |
| `ABUSECH_AUTH_KEY` | `--abusech-key` | abuse.ch URLhaus (malware hosted on your domain or addresses) and ThreatFox (your domain or addresses recorded as botnet command servers or other malware infrastructure) |
| `HIBP_API_KEY` | `--hibp-key` | Have I Been Pwned domain search: how many email addresses at your domain appear in breaches (counted per breach, addresses are not listed) and which accounts appear in infostealer logs. You must first add and verify the domain at haveibeenpwned.com/DomainSearch; infostealer logs need a Pro subscription. Without a key the tool still lists breaches of the domain itself |
| `RANSOMWARE_LIVE_API_KEY` | `--ransomware-live-key` | Extra detail for ransomware leak-site listings (data claimed, ransom, passwords captured by malware, from Hudson Rock). The key is free at ransomware.live/my. The check itself needs no key, and falls back to the public index when the keyed service does not answer |
| `LEAKCHECK_API_KEY` | `--leakcheck-key` | LeakCheck domain search: how many accounts at your domain appear in leaked data, how many with a password, from which breaches, and which were captured by password-stealing malware. Requires a paid plan with API access (the service answers "Active plan required" otherwise). The tool keeps counts and account names only; leaked passwords are discarded when the response is read |
| `XPOSEDORNOT_API_KEY` | `--xposedornot-key` | XposedOrNot domain search, free: the number of addresses at your domain found in breaches, counted per breach (addresses are not listed). To get the key, verify the domain at xposedornot.com/domain (DNS record or HTML file) and copy the key from the dashboard link they email you. A free alternative to the Have I Been Pwned and LeakCheck domain searches |
| `GOOGLE_SAFE_BROWSING_KEY` | `--safebrowsing-key` | Whether Google Safe Browsing flags the domain or any discovered subdomain, which makes browsers show a warning page. Only site-level listings are found: a listing for one specific page inside a site is not |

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

The score is the sum of the weights of all scored findings, and the level follows from it (above 100 CRITICAL, above 70 HIGH, above 40 MEDIUM, above 10 LOW). Three rules keep a long list of small findings from overstating the result:

- **The level is held to one step above the worst finding.** A target whose worst finding is MEDIUM is rated HIGH at most, whatever the score.
- **Exposed accounts are counted once.** Have I Been Pwned, LeakCheck, XposedOrNot and the `--emails` list describe the same exposure, so when more than one reports it they become a single finding with a count per source.
- **Repeated alerts are not counted twice.** When a Docker scanner such as ZAP reports something the built-in checks already found (a missing HSTS, `X-Content-Type-Options`, `X-Frame-Options` or Content-Security-Policy header), the alert stays in the report marked `[already reported above, not scored]`.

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
