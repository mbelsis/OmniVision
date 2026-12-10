"""Recommendations derived from findings, shared by every report format."""
from __future__ import annotations

from typing import Dict, Iterable, List

GENERAL_RECOMMENDATIONS = (
    "Regularly monitor for new vulnerabilities and security issues",
    "Implement a vulnerability management program",
)


def build_recommendations(findings: Iterable[Dict]) -> List[str]:
    """Return a sorted, de-duplicated list of recommendations."""
    recommendations = set(GENERAL_RECOMMENDATIONS)

    for finding in findings:
        category = finding.get("category", "")
        text = str(finding.get("finding", ""))
        lowered = text.lower()
        if "not scored]" in lowered:
            continue        # a hosting provider's server: nothing the site owner can fix there
        scored = bool(finding.get("risk_key"))

        if category == "Email Security":
            if "SPF" in text and "dns lookups" not in lowered:
                recommendations.add("Implement a proper SPF record with a strict policy (-all)")
            if "DMARC" in text and "incomplete" not in lowered:
                recommendations.add("Implement a DMARC record with at least a quarantine policy")
            if "DMARC" in text and "incomplete" in lowered:
                recommendations.add("Complete the DMARC record: cover 100% of mail and subdomains, and add a reporting address")
            if "dkim" in lowered and "bits" in lowered:
                recommendations.add("Rotate DKIM keys to 2048-bit RSA")
            if "mta-sts" in lowered:
                recommendations.add("Publish an MTA-STS policy in enforce mode with TLS reporting")
            if "starttls" in lowered:
                recommendations.add("Enable STARTTLS on all mail servers")
            if "dns lookups" in lowered:
                recommendations.add("Flatten the SPF record to stay within 10 DNS lookups")
        elif category == "DNS Configuration":
            if "nameserver" in lowered:
                recommendations.add("Use at least two nameservers for redundancy")
        elif category == "Certificate Monitoring":
            if "non-production" in lowered:
                recommendations.add(
                    "Review certificates issued for non-production hosts and keep those hosts off the public internet"
                )
        elif category == "Cloud Storage":
            if scored:
                recommendations.add("Remove public access from cloud storage that does not need it")
            recommendations.add("Review access controls for cloud storage assets")
        elif category == "Vulnerabilities":
            recommendations.add("Patch systems to address known vulnerabilities")
            if "actively exploited" in lowered:
                recommendations.add("Patch actively exploited vulnerabilities (CISA KEV) immediately or take the service offline")
            if "end-of-life" in lowered:
                recommendations.add("Replace end-of-life software that no longer receives security updates")
        elif category == "Exposed Services":
            recommendations.add("Restrict access to critical services using firewalls")
            recommendations.add("Implement network segmentation for sensitive services")
        elif category == "Typosquatting":
            recommendations.add("Monitor for typosquatting domains and consider defensive registrations")
        elif category == "SSL Certificate":
            if "expire" in lowered:
                recommendations.add("Renew SSL certificate before expiration")
            if "not trusted" in lowered:
                recommendations.add("Install a certificate issued by a trusted CA that matches the hostname")
        elif category == "SSL Configuration":
            recommendations.add("Disable outdated TLS protocols and weak cipher suites")
        elif category == "HTTP Security Headers":
            recommendations.add("Add the missing HTTP security headers (HSTS, frame protection, nosniff)")
        elif category == "Abuse Reports":
            recommendations.add("Investigate hosts with abuse reports for compromise or misuse")
        elif category in ("Threat Intelligence", "Malware"):
            recommendations.add("Investigate why the domain appears in threat intelligence feeds")
        elif category == "Phishing":
            recommendations.add("Treat the phishing listing as an incident: find and remove the malicious content, then request delisting")
        elif category == "Blacklists":
            if scored:
                recommendations.add("Find the cause of each blacklist listing (compromise, spam, open relay), fix it and request delisting")
        elif category == "Compromise Indicators":
            recommendations.add("Isolate and investigate hosts flagged as compromised or as botnet infrastructure")
        elif category == "DNS Hardening":
            if "zone transfer" in lowered:
                recommendations.add("Restrict zone transfers (AXFR) to your secondary nameservers")
            if "recursive" in lowered:
                recommendations.add("Disable recursion on authoritative nameservers")
            if "dnssec" in lowered:
                recommendations.add("Enable DNSSEC and publish the DS record at the registrar")
            if "caa" in lowered:
                recommendations.add("Publish CAA records naming the certificate authorities you use")
            if "/24" in lowered:
                recommendations.add("Host nameservers in at least two separate networks")
        elif category == "Subdomains":
            if "non-production" in lowered:
                recommendations.add("Take non-production and legacy hosts off the internet, or restrict them to a VPN or allow-list")
            if "shared hosting" in lowered:
                recommendations.add("Move sites off shared hosting or retire them; you cannot patch or firewall a shared server")
            if "reachable directly" in lowered:
                recommendations.add("Review hosts outside the CDN: patch them, restrict access, and assess each one directly")
        elif category == "Subdomain Takeover":
            recommendations.add("Remove DNS records that point to cloud resources you no longer control")
        elif category == "Web Security":
            if "exposed" in lowered:
                recommendations.add("Remove exposed files from the web root and rotate any secrets they contained")
            if "redirect" in lowered:
                recommendations.add("Redirect all HTTP traffic to HTTPS")
            if "cookie" in lowered:
                recommendations.add("Set Secure, HttpOnly and SameSite on session cookies")
            if "disclose" in lowered:
                recommendations.add("Remove software version details from response headers")
            if "content-security-policy" in lowered:
                recommendations.add("Deploy a Content-Security-Policy")
        elif category == "Domain Registration":
            if "expire" in lowered:
                recommendations.add("Renew the domain registration and enable auto-renewal")
            if "transfer lock" in lowered:
                recommendations.add("Enable the registrar transfer lock on the domain")
        elif category == "Routing Security":
            recommendations.add("Ask your network provider to publish correct RPKI ROAs for your prefixes")
        elif category == "Dark Web Exposure":
            recommendations.add("Treat a leak-site listing as an incident: confirm it, find out what was taken, "
                                "and involve your incident response and legal contacts")
        elif category == "Data Breaches":
            recommendations.add("Force password resets for accounts in past breaches and enforce multi-factor authentication")
        elif category.startswith("Web Vulnerability"):
            recommendations.add("Review and fix the issues reported by the web vulnerability scanners, highest severity first")

    return sorted(recommendations)
