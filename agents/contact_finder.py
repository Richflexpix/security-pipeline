"""
Contact Finder Agent
====================
Resolves the correct reporting destination for each verified finding.

Source priority (no scraping, no external data purchase):
  1. 'owned'      → contact_email from config (your own team)
  2. 'bugbounty'  → submission_url already stored by scope_manager (H1/BC platform)
  3. 'engagement' → client contact email from engagement config

Additionally checks:
  • security.txt  (RFC 9116) — the modern standard for disclosure contacts
  • WHOIS email   — fallback, read-only, passive
"""

import json
import re
from typing import Optional
from urllib.parse import urlparse

import requests
import whois   # python-whois

from core.database import Finding, Target, get_session, init_db
from core.logger import get_logger
from core.rate_limiter import limiter

log = get_logger("contact_finder")

_HEADERS = {
    "User-Agent": "SecurityAuditBot/1.0 (authorized-scan; contact=security@yourdomain.com)",
}
_TIMEOUT = 10


# ── security.txt lookup ───────────────────────────────────────────────────────

def fetch_security_txt(domain: str) -> Optional[str]:
    """
    Check both /.well-known/security.txt and /security.txt.
    Returns the contact value if found, else None.
    """
    domain = domain.lstrip("*.").rstrip("/")
    urls_to_try = [
        f"https://{domain}/.well-known/security.txt",
        f"https://{domain}/security.txt",
        f"http://{domain}/.well-known/security.txt",
    ]
    for url in urls_to_try:
        try:
            limiter.wait(url)
            resp = requests.get(url, headers=_HEADERS, timeout=_TIMEOUT, verify=False)
            if resp.status_code == 200 and "contact" in resp.text.lower():
                for line in resp.text.splitlines():
                    if line.lower().startswith("contact:"):
                        contact = line.split(":", 1)[1].strip()
                        log.debug("security.txt contact for %s: %s", domain, contact)
                        return contact
        except requests.RequestException:
            continue
    return None


# ── WHOIS email lookup (passive / read-only) ──────────────────────────────────

def whois_email(domain: str) -> Optional[str]:
    """
    Parse registrant / abuse email from WHOIS.
    Falls back gracefully if whois is unavailable.
    """
    try:
        domain = domain.lstrip("*.").split("/")[0]
        parts  = domain.split(".")
        # Use registered domain only
        reg_domain = ".".join(parts[-2:]) if len(parts) >= 2 else domain

        w = whois.whois(reg_domain)
        emails = w.emails if isinstance(w.emails, list) else ([w.emails] if w.emails else [])

        # Prefer security/abuse addresses
        for email in emails:
            if email and re.search(r"(security|abuse|admin|contact)@", email, re.I):
                return email
        # Fall back to first valid email
        for email in emails:
            if email and "@" in email:
                return email
    except Exception as exc:
        log.debug("WHOIS lookup failed for %s: %s", domain, exc)
    return None


# ── resolver ──────────────────────────────────────────────────────────────────

def resolve_contact(target: Target) -> dict:
    """
    Returns a dict with:
      contact_email   – email address or None
      submission_url  – bug platform URL or None
      contact_method  – 'platform' | 'email' | 'security_txt' | 'whois' | 'unknown'
      notes           – human-readable note for report
    """
    if target.source == "bugbounty":
        # Always use the platform submission URL for bug bounty
        return {
            "contact_email":  None,
            "submission_url": target.submission_url,
            "contact_method": "platform",
            "notes":          f"Submit via bug bounty platform: {target.submission_url}",
        }

    if target.source in ("owned", "engagement") and target.contact_email:
        return {
            "contact_email":  target.contact_email,
            "submission_url": None,
            "contact_method": "email",
            "notes":          f"Internal report to: {target.contact_email}",
        }

    # Try security.txt
    sec_txt = fetch_security_txt(target.domain)
    if sec_txt:
        if sec_txt.startswith("http"):
            return {
                "contact_email":  None,
                "submission_url": sec_txt,
                "contact_method": "security_txt",
                "notes":          f"Contact from security.txt: {sec_txt}",
            }
        return {
            "contact_email":  sec_txt,
            "submission_url": None,
            "contact_method": "security_txt",
            "notes":          f"Contact from security.txt: {sec_txt}",
        }

    # WHOIS fallback (only for engagement/owned where we have authorisation)
    if target.source in ("owned", "engagement"):
        email = whois_email(target.domain)
        if email:
            return {
                "contact_email":  email,
                "submission_url": None,
                "contact_method": "whois",
                "notes":          f"WHOIS registrant email: {email}",
            }

    return {
        "contact_email":  None,
        "submission_url": None,
        "contact_method": "unknown",
        "notes":          "No contact found — manual review required.",
    }


# ── main ──────────────────────────────────────────────────────────────────────

class ContactFinderAgent:
    def run(self) -> dict:
        engine  = init_db()
        session = get_session(engine)
        try:
            # Resolve contacts for all active targets that have verified findings
            targets_with_findings = (
                session.query(Target)
                .join(Finding, Finding.target_id == Target.id)
                .filter(Finding.status == "verified")
                .distinct()
                .all()
            )

            log.info("ContactFinder: resolving contacts for %d targets", len(targets_with_findings))
            resolved = 0

            for target in targets_with_findings:
                contact = resolve_contact(target)
                log.info("Contact for %s: [%s] %s",
                         target.domain,
                         contact["contact_method"],
                         contact.get("submission_url") or contact.get("contact_email") or "none")

                # Store back on target row for reporter to use
                if contact["contact_email"] and not target.contact_email:
                    target.contact_email = contact["contact_email"]
                if contact["submission_url"] and not target.submission_url:
                    target.submission_url = contact["submission_url"]

                session.commit()
                resolved += 1

            return {"targets_resolved": resolved}
        finally:
            session.close()


if __name__ == "__main__":
    ContactFinderAgent().run()
