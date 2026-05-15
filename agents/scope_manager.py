"""
Scope Manager Agent
===================
Loads authorized targets from three sources:
  1. config/owned_domains.yaml    – infrastructure you own
  2. config/bugbounty.yaml        – H1 / Bugcrowd programmes you've enrolled in
  3. config/engagements.yaml      – red-team engagements with written authorisation

All targets are upserted into the DB.  No scanning happens here.
"""

import json
import os
import re
import time
from datetime import datetime
from typing import Optional

import requests
import yaml
from sqlalchemy.exc import IntegrityError

from core.database import Target, get_session, init_db
from core.logger import get_logger

log = get_logger("scope_manager")

_BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_CFG  = os.path.join(_BASE, "config")


# ── helpers ──────────────────────────────────────────────────────────────────

def _load_yaml(filename: str) -> dict:
    path = os.path.join(_CFG, filename)
    if not os.path.exists(path):
        log.warning("Config not found: %s", path)
        return {}
    with open(path, encoding="utf-8") as fh:
        return yaml.safe_load(fh) or {}


def _upsert_target(
    session,
    domain: str,
    source: str,
    program_name: Optional[str] = None,
    engagement_id: Optional[str] = None,
    scope_rules: Optional[dict] = None,
    contact_email: Optional[str] = None,
    submission_url: Optional[str] = None,
) -> None:
    domain = domain.strip().lower().rstrip("/")
    existing = (
        session.query(Target)
        .filter_by(domain=domain, source=source)
        .first()
    )
    if existing:
        existing.program_name   = program_name or existing.program_name
        existing.engagement_id  = engagement_id or existing.engagement_id
        existing.scope_rules    = json.dumps(scope_rules) if scope_rules else existing.scope_rules
        existing.contact_email  = contact_email or existing.contact_email
        existing.submission_url = submission_url or existing.submission_url
        existing.active = True
    else:
        target = Target(
            domain=domain,
            source=source,
            program_name=program_name,
            engagement_id=engagement_id,
            scope_rules=json.dumps(scope_rules or {}),
            contact_email=contact_email,
            submission_url=submission_url,
        )
        session.add(target)
    try:
        session.commit()
        log.debug("Upserted target: %s [%s]", domain, source)
    except IntegrityError:
        session.rollback()
        log.warning("IntegrityError upserting %s – skipping", domain)


# ── loaders ───────────────────────────────────────────────────────────────────

def load_owned_domains(session) -> int:
    cfg = _load_yaml("owned_domains.yaml")
    domains = cfg.get("domains", [])
    contact = cfg.get("default_contact_email", "")
    scope_rules = cfg.get("scope_rules", {})

    for entry in domains:
        if isinstance(entry, str):
            domain, extra = entry, {}
        else:
            domain = entry.get("domain", "")
            extra  = entry

        if not domain or not domain.strip():
            log.warning("Skipping empty domain entry in owned_domains.yaml")
            continue

        _upsert_target(
            session,
            domain=domain,
            source="owned",
            scope_rules=extra.get("scope_rules", scope_rules),
            contact_email=extra.get("contact_email", contact),
        )
    log.info("Loaded %d owned domains", len(domains))
    return len(domains)


def load_hackerone_programs(session, program_cfg: dict) -> int:
    """
    Pull live scope from HackerOne API for a single enrolled programme.
    Requires a valid HackerOne API username + token in the config.
    """
    handle    = program_cfg.get("handle", "")
    username  = program_cfg.get("api_username", "") or os.getenv("H1_USERNAME", "")
    api_token = program_cfg.get("api_token", "")    or os.getenv("H1_API_TOKEN", "")

    custom_headers = program_cfg.get("custom_headers", {})

    if not (handle and username and api_token):
        log.warning("HackerOne programme '%s' missing credentials – loading from config only", handle)
        fallback_scope = program_cfg.get("scope", [])
        for domain in fallback_scope:
            if not domain or not domain.strip():
                continue
            _upsert_target(
                session,
                domain=domain,
                source="bugbounty",
                program_name=handle,
                submission_url=f"https://hackerone.com/{handle}",
                scope_rules={"custom_headers": custom_headers} if custom_headers else None,
            )
        return len(fallback_scope)

    url = f"https://api.hackerone.com/v1/hackers/programs/{handle}"
    try:
        resp = requests.get(
            url,
            auth=(username, api_token),
            headers={"Accept": "application/json"},
            timeout=30,
        )
        resp.raise_for_status()
    except requests.RequestException as exc:
        log.error("H1 API error for %s: %s", handle, exc)
        return 0

    data    = resp.json()
    scopes  = (
        data.get("relationships", {})
            .get("structured_scopes", {})
            .get("data", [])
    )

    count = 0
    for scope_item in scopes:
        attrs = scope_item.get("attributes", {})
        if not attrs.get("eligible_for_bounty", False):
            continue
        asset_type  = attrs.get("asset_type", "")
        asset_ident = attrs.get("asset_identifier", "")
        if asset_type not in ("URL", "WILDCARD", "DOMAIN"):
            continue
        if not asset_ident or not asset_ident.strip():
            continue

        sr = {
            "eligible_for_bounty": True,
            "max_severity":        attrs.get("max_severity", "critical"),
        }
        if custom_headers:
            sr["custom_headers"] = custom_headers
        _upsert_target(
            session,
            domain=asset_ident,
            source="bugbounty",
            program_name=handle,
            submission_url=f"https://hackerone.com/{handle}",
            scope_rules=sr,
        )
        count += 1

    log.info("HackerOne %s: %d in-scope assets loaded", handle, count)
    return count


def load_bugcrowd_programs(session, program_cfg: dict) -> int:
    """
    Pull live scope from Bugcrowd API for a single enrolled programme.
    """
    slug      = program_cfg.get("slug", "")
    api_token = program_cfg.get("api_token", "") or os.getenv("BC_API_TOKEN", "")

    if not (slug and api_token):
        log.warning("Bugcrowd programme '%s' missing credentials – loading from config only", slug)
        for domain in program_cfg.get("scope", []):
            if not domain or not domain.strip():
                continue
            _upsert_target(
                session,
                domain=domain,
                source="bugbounty",
                program_name=slug,
                submission_url=f"https://bugcrowd.com/{slug}",
            )
        return len(program_cfg.get("scope", []))

    url = f"https://api.bugcrowd.com/engagements/{slug}/targets"
    try:
        resp = requests.get(
            url,
            headers={
                "Authorization": f"Token {api_token}",
                "Accept":        "application/vnd.bugcrowd+json",
            },
            timeout=30,
        )
        resp.raise_for_status()
    except requests.RequestException as exc:
        log.error("Bugcrowd API error for %s: %s", slug, exc)
        return 0

    targets = resp.json().get("data", [])
    count = 0
    for t in targets:
        attrs = t.get("attributes", {})
        uri   = attrs.get("uri", "")
        if not uri:
            continue
        _upsert_target(
            session,
            domain=uri,
            source="bugbounty",
            program_name=slug,
            submission_url=f"https://bugcrowd.com/{slug}",
        )
        count += 1

    log.info("Bugcrowd %s: %d targets loaded", slug, count)
    return count


# ── HackerOne auto-discovery ──────────────────────────────────────────────────

_H1_API = "https://api.hackerone.com/v1"


def _h1_get(path: str, username: str, token: str, params: dict = None) -> dict:
    """Single authenticated GET to the HackerOne API. Returns parsed JSON or {}."""
    try:
        resp = requests.get(
            f"{_H1_API}{path}",
            auth=(username, token),
            headers={"Accept": "application/json"},
            params=params or {},
            timeout=30,
        )
        resp.raise_for_status()
        return resp.json()
    except requests.RequestException as exc:
        log.error("H1 API error [%s]: %s", path, exc)
        return {}


def _fetch_all_h1_programs(username: str, token: str) -> list[dict]:
    """
    Pull every programme the authenticated hacker participates in.
    Endpoint: GET /v1/hackers/me/programs  (paginated, 100/page)
    Returns a flat list of programme attribute dicts.
    """
    programs = []
    page     = 1
    while True:
        data = _h1_get(
            "/hackers/me/programs",
            username, token,
            params={"page[size]": 100, "page[number]": page},
        )
        batch = data.get("data", [])
        if not batch:
            break
        programs.extend(batch)
        # H1 uses cursor pagination; stop if fewer results than page size
        if len(batch) < 100:
            break
        page += 1
        time.sleep(1)   # respect rate limits

    log.info("H1 auto-discover: fetched %d enrolled programmes", len(programs))
    return programs


def _fetch_h1_program_details(handle: str, username: str, token: str) -> dict:
    """
    Fetch full programme details including bounty table and response efficiency.
    Endpoint: GET /v1/hackers/programs/{handle}
    """
    data = _h1_get(f"/hackers/programs/{handle}", username, token)
    return data.get("attributes", {})


def _extract_max_bounty(attrs: dict) -> float:
    """Extract the maximum bounty value from a programme's attributes."""
    # bounty_table is a dict like {"critical": 10000, "high": 5000, ...}
    bounty_table = attrs.get("bounty_table") or {}
    if isinstance(bounty_table, dict):
        values = [v for v in bounty_table.values() if isinstance(v, (int, float)) and v > 0]
        return max(values) if values else 0.0
    return 0.0


def auto_discover_hackerone(session, h1_cfg: dict) -> int:
    """
    Auto-discover HackerOne programmes based on filters and sort criteria
    defined in the `auto_discover` section of bugbounty.yaml.

    Sort options (sort_by):
      max_bounty       — highest published maximum bounty first
      response_time    — fastest median response/triage efficiency first
      recent           — most recently started accepting reports first
      reports_resolved — programmes where you have the most validated reports
      none             — use API return order

    Filter options:
      bounty_only              — skip VDP/disclosure-only programmes
      open_submissions         — skip programmes currently closed
      min_response_efficiency  — minimum H1 response efficiency % (0–100)
      min_max_bounty           — minimum maximum bounty in USD
      max_programs             — cap on how many programmes to scan (0 = all)
    """
    ad_cfg     = h1_cfg.get("auto_discover", {})
    username   = os.getenv("H1_USERNAME", "")
    token      = os.getenv("H1_API_TOKEN", "")

    if not (username and token):
        log.warning("H1 auto-discover enabled but H1_USERNAME/H1_API_TOKEN not set — skipping")
        return 0

    # ── 1. Pull all enrolled programmes ──────────────────────────────────────
    raw_programs = _fetch_all_h1_programs(username, token)
    if not raw_programs:
        log.warning("H1 auto-discover: no programmes returned (check credentials)")
        return 0

    # ── 2. Apply basic attribute filters ─────────────────────────────────────
    bounty_only   = ad_cfg.get("bounty_only", True)
    open_only     = ad_cfg.get("open_submissions", True)
    min_eff       = float(ad_cfg.get("min_response_efficiency", 0))
    min_max_b     = float(ad_cfg.get("min_max_bounty", 0))

    filtered = []
    for prog in raw_programs:
        attrs  = prog.get("attributes", {})
        handle = attrs.get("handle", "")
        if not handle:
            continue
        if bounty_only and not attrs.get("offers_bounties", False):
            log.debug("H1 auto-discover: skipping VDP %s (no bounty)", handle)
            continue
        state = attrs.get("submission_state", "open")
        if open_only and state != "open":
            log.debug("H1 auto-discover: skipping %s (submissions %s)", handle, state)
            continue
        eff = float(attrs.get("response_efficiency_percentage") or 0)
        if eff < min_eff:
            log.debug("H1 auto-discover: skipping %s (efficiency %.0f%% < %.0f%%)",
                      handle, eff, min_eff)
            continue
        filtered.append({"handle": handle, "attrs": attrs})

    log.info("H1 auto-discover: %d programmes pass basic filters", len(filtered))

    # ── 3. Enrich with detailed bounty info if sorting by max_bounty ─────────
    sort_by = ad_cfg.get("sort_by", "max_bounty")

    if sort_by == "max_bounty" or min_max_b > 0:
        log.info("H1 auto-discover: fetching bounty details for %d programmes…", len(filtered))
        for entry in filtered:
            details = _fetch_h1_program_details(entry["handle"], username, token)
            entry["max_bounty"] = _extract_max_bounty(details)
            entry["attrs"].update(details)   # merge details into attrs
            time.sleep(1.5)   # H1 rate limit: be conservative

        # Apply min_max_bounty filter now that we have real values
        if min_max_b > 0:
            before = len(filtered)
            filtered = [e for e in filtered if e.get("max_bounty", 0) >= min_max_b]
            log.info("H1 auto-discover: %d → %d after min_max_bounty=%.0f filter",
                     before, len(filtered), min_max_b)

    # ── 4. Sort ───────────────────────────────────────────────────────────────
    if sort_by == "max_bounty":
        filtered.sort(key=lambda e: e.get("max_bounty", 0), reverse=True)
    elif sort_by == "response_time":
        filtered.sort(
            key=lambda e: float(e["attrs"].get("response_efficiency_percentage") or 0),
            reverse=True,
        )
    elif sort_by == "recent":
        filtered.sort(
            key=lambda e: e["attrs"].get("started_accepting_at") or "",
            reverse=True,
        )
    elif sort_by == "reports_resolved":
        filtered.sort(
            key=lambda e: int(e["attrs"].get("number_of_valid_reports_for_user") or 0),
            reverse=True,
        )
    # "none" → keep API order

    # ── 5. Cap at max_programs ────────────────────────────────────────────────
    max_progs = int(ad_cfg.get("max_programs", 0))
    if max_progs > 0:
        filtered = filtered[:max_progs]

    log.info(
        "H1 auto-discover: loading scope for %d programmes (sort=%s)",
        len(filtered), sort_by,
    )

    # ── 6. Fetch scopes and upsert targets ────────────────────────────────────
    total = 0
    for rank, entry in enumerate(filtered, start=1):
        handle     = entry["handle"]
        max_bounty = entry.get("max_bounty", 0)
        log.info(
            "  [%d/%d] %s  max_bounty=$%.0f",
            rank, len(filtered), handle, max_bounty,
        )
        count = load_hackerone_programs(
            session,
            {
                "handle":       handle,
                "api_username": username,
                "api_token":    token,
            },
        )
        total += count
        time.sleep(1)

    return total


def load_bugbounty_programs(session) -> int:
    cfg   = _load_yaml("bugbounty.yaml")
    total = 0

    # ── HackerOne ─────────────────────────────────────────────────────────────
    h1_cfg = cfg.get("hackerone", {})

    # Backward compatibility: old format was a list of programme dicts
    if isinstance(h1_cfg, list):
        for prog in h1_cfg:
            total += load_hackerone_programs(session, prog)
            time.sleep(1)
    else:
        # New format: dict with optional auto_discover + programs list
        ad = h1_cfg.get("auto_discover", {})
        if ad.get("enabled", False):
            total += auto_discover_hackerone(session, h1_cfg)

        for prog in h1_cfg.get("programs", []):
            total += load_hackerone_programs(session, prog)
            time.sleep(1)

    # ── Bugcrowd ──────────────────────────────────────────────────────────────
    bc_cfg = cfg.get("bugcrowd", {})

    # Backward compatibility: old format was a list
    if isinstance(bc_cfg, list):
        for prog in bc_cfg:
            total += load_bugcrowd_programs(session, prog)
            time.sleep(1)
    else:
        for prog in bc_cfg.get("programs", []):
            total += load_bugcrowd_programs(session, prog)
            time.sleep(1)

    return total


def load_domains_file(session, path: str) -> int:
    """
    Load targets from a plain-text domains file.

    Format — one domain per line, blank lines and # comments ignored.
    Directive comments (processed in-order, apply to subsequent domains):
      # program: <name>        — sets program_name (default: "custom")
      # header: <Key>: <Value> — adds a custom request header
      # source: <type>         — override source tag (default: "custom")

    Example domains.txt:
      # program: coupang_tw
      # header: X-HackerOne-Researcher: ad-fer
      id.tw.coupang.com
      payment.tw.coupang.com
      checkout.tw.coupang.com
    """
    if not os.path.exists(path):
        log.error("Domains file not found: %s", path)
        return 0

    program_name   = "custom"
    source         = "custom"
    custom_headers: dict = {}
    count          = 0

    with open(path, encoding="utf-8") as fh:
        for raw in fh:
            line = raw.strip()
            if not line:
                continue
            if line.startswith("#"):
                body = line.lstrip("#").strip()
                low  = body.lower()
                if low.startswith("program:"):
                    program_name = body.split(":", 1)[1].strip()
                elif low.startswith("header:"):
                    hval = body.split(":", 1)[1].strip()
                    if ":" in hval:
                        k, v = hval.split(":", 1)
                        custom_headers[k.strip()] = v.strip()
                elif low.startswith("source:"):
                    source = body.split(":", 1)[1].strip().lower()
                continue

            domain = line.lower().rstrip("/")
            if not domain:
                continue

            sr = {"custom_headers": custom_headers} if custom_headers else {}
            _upsert_target(
                session,
                domain=domain,
                source=source,
                program_name=program_name,
                scope_rules=sr,
            )
            count += 1

    log.info("Loaded %d domains from %s [program=%s source=%s]",
             count, os.path.basename(path), program_name, source)
    return count


def load_engagement_scopes(session) -> int:
    cfg   = _load_yaml("engagements.yaml")
    total = 0
    for eng in cfg.get("engagements", []):
        eid    = eng.get("id", "")
        client = eng.get("client", "")
        contact= eng.get("client_contact_email", "")
        rules  = {
            "include": eng.get("in_scope", []),
            "exclude": eng.get("out_of_scope", []),
        }
        for domain in eng.get("in_scope", []):
            if not domain or not domain.strip():
                continue
            _upsert_target(
                session,
                domain=domain,
                source="engagement",
                program_name=client,
                engagement_id=eid,
                scope_rules=rules,
                contact_email=contact,
            )
            total += 1
    log.info("Loaded %d engagement targets", total)
    return total


# ── main entry point ──────────────────────────────────────────────────────────

class ScopeManagerAgent:
    def __init__(self, domains_file: str = None):
        self.domains_file = domains_file

    def run(self) -> dict:
        engine  = init_db()
        session = get_session(engine)
        try:
            # Deactivate ALL targets before refresh — upserts reactivate current ones.
            # Any domain that is no longer in any config file stays inactive and is
            # skipped by the scanner, eliminating stale placeholder entries.
            deactivated = session.query(Target).filter_by(active=True).update({"active": False})
            session.commit()
            if deactivated:
                log.info("Deactivated %d stale targets before scope refresh", deactivated)

            owned  = load_owned_domains(session)
            bb     = load_bugbounty_programs(session)
            eng    = load_engagement_scopes(session)
            custom = 0

            if self.domains_file:
                custom = load_domains_file(session, self.domains_file)
                log.info("Domains file loaded: %d targets from %s",
                         custom, self.domains_file)

            total = owned + bb + eng + custom
            log.info(
                "Scope refresh complete – %d targets total "
                "(owned=%d bb=%d eng=%d custom=%d)",
                total, owned, bb, eng, custom,
            )
            return {
                "owned":       owned,
                "bugbounty":   bb,
                "engagements": eng,
                "custom":      custom,
                "total":       total,
            }
        finally:
            session.close()


if __name__ == "__main__":
    ScopeManagerAgent().run()
