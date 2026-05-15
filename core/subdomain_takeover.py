"""
Subdomain Takeover Detector
============================
Checks whether a target domain or its subdomains have CNAME records pointing
to third-party services where the resource is no longer claimed.

Strategy (no external dependencies beyond requests/socket):
  1. Resolve the domain's CNAME chain via nslookup subprocess (Windows-safe)
  2. If the CNAME points to a known-vulnerable service, probe the HTTP response
  3. Check the HTTP response body against takeover fingerprints
  4. Report with confidence proportional to how many signals fired

Reference: https://github.com/EdOverflow/can-i-take-over-xyz
Inspired by: Roblox subdomain takeover ($0, 776 upvotes, H1/335330)
"""

import re
import shutil
import socket
import subprocess
from typing import Optional

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

_TIMEOUT = 10
_HEADERS = {
    "User-Agent": "SecurityAuditBot/1.0 (authorized-scan; contact=security@yourdomain.com)"
}

# ── fingerprint database ──────────────────────────────────────────────────────
# Each entry: cname_patterns (substrings to look for in CNAME target),
#             http_fingerprints (substrings in HTTP body that confirm unclaimed resource),
#             service_name, severity, cvss

TAKEOVER_FINGERPRINTS: list[dict] = [
    {
        "service":       "GitHub Pages",
        "cname_patterns":["github.io", "github.com"],
        "http_fingerprints": ["There isn't a GitHub Pages site here",
                              "For root URLs (like http://example.com/) you must provide an index",
                              "No such site"],
        "severity": "HIGH", "cvss": 8.1,
    },
    {
        "service":       "AWS S3",
        "cname_patterns":["s3.amazonaws.com", "s3-website", ".amazonaws.com"],
        "http_fingerprints": ["NoSuchBucket", "The specified bucket does not exist",
                              "NoSuchKey", "The specified key does not exist"],
        "severity": "HIGH", "cvss": 8.1,
    },
    {
        "service":       "Heroku",
        "cname_patterns":["herokudns.com", "herokussl.com", "heroku.com"],
        "http_fingerprints": ["No such app", "herokucdn.com/error-pages/no-such-app.html",
                              "There's nothing here, yet."],
        "severity": "HIGH", "cvss": 8.1,
    },
    {
        "service":       "Fastly",
        "cname_patterns":["fastly.net", "fastlylb.net", "a.ssl.fastly.net"],
        "http_fingerprints": ["Fastly error: unknown domain",
                              "Please check that this domain has been added to a service"],
        "severity": "HIGH", "cvss": 8.1,
    },
    {
        "service":       "Zendesk",
        "cname_patterns":["zendesk.com"],
        "http_fingerprints": ["Help Center Closed",
                              "Oops, this help center no longer exists",
                              "this help center no longer exists"],
        "severity": "MEDIUM", "cvss": 6.1,
    },
    {
        "service":       "Azure Web Apps",
        "cname_patterns":["azurewebsites.net", "azure-api.net", "cloudapp.net",
                          "trafficmanager.net", "blob.core.windows.net"],
        "http_fingerprints": ["404 Web Site not found",
                              "The resource you are looking for has been removed",
                              "Microsoft Azure App Service"],
        "severity": "HIGH", "cvss": 8.1,
    },
    {
        "service":       "Netlify",
        "cname_patterns":["netlify.app", "netlify.com"],
        "http_fingerprints": ["Not found - Request ID:", "Netlify DNS", "404 Page Not Found"],
        "severity": "HIGH", "cvss": 8.1,
    },
    {
        "service":       "Surge.sh",
        "cname_patterns":["surge.sh"],
        "http_fingerprints": ["project not found", "doesn't exist"],
        "severity": "HIGH", "cvss": 7.5,
    },
    {
        "service":       "Ghost",
        "cname_patterns":["ghost.io"],
        "http_fingerprints": ["The thing you were looking for is no longer here",
                              "Ghost blog not found"],
        "severity": "HIGH", "cvss": 7.5,
    },
    {
        "service":       "Shopify",
        "cname_patterns":["myshopify.com", "shopifypreview.com"],
        "http_fingerprints": ["Sorry, this shop is currently unavailable.",
                              "Only one step away from your own online store"],
        "severity": "HIGH", "cvss": 7.5,
    },
    {
        "service":       "Tumblr",
        "cname_patterns":["tumblr.com"],
        "http_fingerprints": ["Whatever you were looking for doesn't currently exist at this address",
                              "There's nothing here."],
        "severity": "MEDIUM", "cvss": 6.1,
    },
    {
        "service":       "Pantheon",
        "cname_patterns":["pantheonsite.io", "pantheon.io"],
        "http_fingerprints": ["404 error unknown site!", "The gods are wise"],
        "severity": "HIGH", "cvss": 7.5,
    },
    {
        "service":       "WP Engine",
        "cname_patterns":["wpengine.com"],
        "http_fingerprints": ["The site you were looking for couldn't be found"],
        "severity": "MEDIUM", "cvss": 6.1,
    },
    {
        "service":       "Campaign Monitor",
        "cname_patterns":["createsend.com", "cmail1.com"],
        "http_fingerprints": ["Double check the URL or return to",
                              "It looks like this page doesn't exist"],
        "severity": "MEDIUM", "cvss": 5.3,
    },
    {
        "service":       "UserVoice",
        "cname_patterns":["uservoice.com"],
        "http_fingerprints": ["This UserVoice subdomain is currently available!",
                              "This community is no longer active"],
        "severity": "HIGH", "cvss": 7.5,
    },
    {
        "service":       "Unbounce",
        "cname_patterns":["unbounce.com"],
        "http_fingerprints": ["The requested URL was not found on this server.",
                              "This Unbounce page is"],
        "severity": "MEDIUM", "cvss": 5.3,
    },
    {
        "service":       "ReadTheDocs",
        "cname_patterns":["readthedocs.io"],
        "http_fingerprints": ["unknown to Read the Docs",
                              "This page doesn't seem to exist"],
        "severity": "LOW", "cvss": 4.3,
    },
    {
        "service":       "Fly.io",
        "cname_patterns":["fly.dev", "fly.io"],
        "http_fingerprints": ["404 Not Found", "Fly.io app not found"],
        "severity": "HIGH", "cvss": 7.5,
    },
    {
        "service":       "Render",
        "cname_patterns":["onrender.com"],
        "http_fingerprints": ["Did Not Find a Site", "No Site For This Hostname"],
        "severity": "HIGH", "cvss": 7.5,
    },
    {
        "service":       "Squarespace",
        "cname_patterns":["squarespace.com", "squarespace-cdn.com"],
        "http_fingerprints": ["No Such Account", "This domain may be for sale"],
        "severity": "MEDIUM", "cvss": 5.3,
    },
    {
        "service":       "Webflow",
        "cname_patterns":["webflow.io", "webflow.com"],
        "http_fingerprints": ["The page you are looking for doesn't exist or has been moved",
                              "Oops! This page has moved"],
        "severity": "HIGH", "cvss": 7.5,
    },
    {
        "service":       "Intercom",
        "cname_patterns":["intercom.io", "custom.intercom.help"],
        "http_fingerprints": ["This page is reserved for artistic expression.",
                              "Uh oh. That page doesn't exist."],
        "severity": "HIGH", "cvss": 7.5,
    },
    {
        "service":       "Helpscout",
        "cname_patterns":["helpscoutdocs.com"],
        "http_fingerprints": ["No settings were found for this company",
                              "We couldn't find a Docs site"],
        "severity": "MEDIUM", "cvss": 5.3,
    },
    {
        "service":       "Freshdesk",
        "cname_patterns":["freshdesk.com"],
        "http_fingerprints": ["Sorry, we couldn't find the page you were looking for",
                              "this helpdesk is no longer active"],
        "severity": "MEDIUM", "cvss": 5.3,
    },
    {
        "service":       "Statuspage.io",
        "cname_patterns":["statuspage.io"],
        "http_fingerprints": ["Better Uptime - Page Not Found",
                              "You are being redirected"],
        "severity": "MEDIUM", "cvss": 5.3,
    },
    {
        "service":       "Vercel",
        "cname_patterns":["vercel.app", "now.sh"],
        "http_fingerprints": ["The deployment could not be found on Vercel",
                              "404: NOT_FOUND"],
        "severity": "HIGH", "cvss": 7.5,
    },
    {
        "service":       "Cloudfront (misconfigured)",
        "cname_patterns":["cloudfront.net"],
        "http_fingerprints": ["The request could not be satisfied",
                              "Bad request. We can't connect to the server"],
        "severity": "HIGH", "cvss": 7.5,
    },
    {
        "service":       "Elastic Beanstalk",
        "cname_patterns":["elasticbeanstalk.com"],
        "http_fingerprints": ["404 Not Found", "NoSuchBucket"],
        "severity": "HIGH", "cvss": 8.1,
    },
]

# ── CNAME resolution ──────────────────────────────────────────────────────────

def _resolve_cname(domain: str) -> Optional[str]:
    """
    Resolve the final CNAME target using nslookup (Windows + Linux).
    Falls back to a basic socket check if nslookup is unavailable.
    Returns the CNAME target string or None.
    """
    domain = domain.lstrip("*.").rstrip("/")

    if shutil.which("nslookup"):
        try:
            result = subprocess.run(
                ["nslookup", "-type=CNAME", domain],
                capture_output=True, text=True, timeout=10,
            )
            # Parse: "canonical name = target.example.com"
            match = re.search(
                r"canonical name\s*=\s*([^\s]+)", result.stdout, re.I
            )
            if match:
                return match.group(1).rstrip(".")
        except Exception:
            pass

    if shutil.which("dig"):
        try:
            result = subprocess.run(
                ["dig", "CNAME", domain, "+short"],
                capture_output=True, text=True, timeout=10,
            )
            out = result.stdout.strip()
            if out:
                return out.rstrip(".")
        except Exception:
            pass

    return None


def _host_resolves(domain: str) -> bool:
    """Return True if the domain resolves to any IP address."""
    try:
        socket.getaddrinfo(domain, None, socket.AF_INET)
        return True
    except socket.gaierror:
        return False


def _http_body(domain: str) -> str:
    """Fetch the HTTP response body for fingerprint matching."""
    for scheme in ("https", "http"):
        try:
            resp = requests.get(
                f"{scheme}://{domain}",
                headers=_HEADERS,
                timeout=_TIMEOUT,
                verify=False,
                allow_redirects=True,
            )
            return resp.text[:20_000].lower()
        except Exception:
            continue
    return ""


# ── main check ────────────────────────────────────────────────────────────────

def check_subdomain_takeover(domain: str) -> list[dict]:
    """
    Check a single domain for subdomain takeover indicators.
    Returns a list of finding dicts (may be empty).
    """
    findings = []
    domain   = domain.lstrip("*.").rstrip("/").split("/")[0]

    # 1. Resolve CNAME
    cname = _resolve_cname(domain)

    # 2. Match CNAME against fingerprint database
    matched_fingerprint = None
    if cname:
        cname_lower = cname.lower()
        for fp in TAKEOVER_FINGERPRINTS:
            if any(pat in cname_lower for pat in fp["cname_patterns"]):
                matched_fingerprint = fp
                break

    if matched_fingerprint is None:
        return []   # CNAME doesn't match any known-vulnerable service

    # 3. Check if the resource is unclaimed via HTTP body
    body = _http_body(domain)
    confirmed = any(sig.lower() in body for sig in matched_fingerprint["http_fingerprints"])

    if not confirmed:
        return []   # CNAME matches but body doesn't show unclaimed resource

    service  = matched_fingerprint["service"]
    severity = matched_fingerprint["severity"]
    cvss     = matched_fingerprint["cvss"]

    findings.append({
        "vuln_type":   "subdomain-takeover",
        "severity":    severity,
        "title":       f"Subdomain takeover: {domain} → {service}",
        "description": (
            f"The domain `{domain}` has a CNAME record pointing to `{cname}` "
            f"({service}), but the resource is no longer claimed. "
            f"An attacker can register this resource on {service} and take full "
            f"control of `{domain}`, serving arbitrary content under your brand. "
            f"At Roblox, a similar finding enabled authentication bypass (776 upvotes on H1)."
        ),
        "remediation": (
            f"Immediately remove the CNAME DNS record for `{domain}` or re-claim the "
            f"resource on {service}. Audit all DNS records and remove entries for "
            f"decommissioned services. Set up monitoring for dangling CNAMEs."
        ),
        "url":         f"https://{domain}",
        "evidence":    __import__("json").dumps({
            "domain":    domain,
            "cname":     cname,
            "service":   service,
            "confirmed": True,
        }),
        "cvss_score":  cvss,
        "confidence":  85,
    })

    return findings
