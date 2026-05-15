"""
Recon Agent
===========
Runs AFTER ScopeManager and BEFORE BugFinder to:

  1. Subdomain expansion
     • Runs subfinder (passive) on each root domain in scope
     • Probes discovered subdomains with httpx to confirm live hosts
     • Adds live new subdomains to the DB under the same programme

  2. URL corpus collection
     • Runs gau + waybackurls on every in-scope target
     • Runs katana (active crawl) on live targets
     • Merges, deduplicates, and filters URLs with query parameters
     • Saves per-domain URL corpus to db/recon_cache.json

  3. WAF detection
     • Runs wafw00f on each target's base URL
     • Stores WAF info in the cache so BugFinder can tune bypass techniques

  4. Port discovery
     • Runs naabu on root domains for non-standard port detection

BugFinder reads db/recon_cache.json at scan time to get historical
URLs with parameters for deeper injection testing.

Design constraints:
  • All passive corpus collection — no destructive payloads
  • 1-second delay between domains to stay within rate limits
  • Respects custom_headers from target scope_rules (e.g. X-HackerOne-Researcher)
  • Gracefully skips any tool that is not installed
"""

import json
import os
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from urllib.parse import urlparse

from core.database import Target, get_session, init_db
from core.logger import get_logger
from core.recon_tools import (
    subfinder, httpx_probe, gau, waybackurls, katana,
    wafw00f as waf_detect, naabu, dnsx,
    filter_urls_with_params, dedupe_urls,
    evilwaf_origin_hunt, evilwaf_waf_scan,
    crtsh, normalize_urls, extract_param_names, extract_js_files,
)

log = get_logger("recon_agent")

_BASE      = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_CACHE_PATH = os.path.join(_BASE, "db", "recon_cache.json")

# Maximum historical URLs to keep per domain (after deduplication)
_MAX_URLS_PER_DOMAIN = 300

# Skip recon for a domain if its cache entry is fresher than this many hours.
# Lets the pipeline resume after an interruption without re-scanning everything.
_RECON_CACHE_MAX_AGE_H = 24


def _load_cache() -> dict:
    if os.path.exists(_CACHE_PATH):
        try:
            with open(_CACHE_PATH) as fh:
                return json.load(fh)
        except Exception:
            pass
    return {}


def _save_cache(cache: dict) -> None:
    os.makedirs(os.path.dirname(_CACHE_PATH), exist_ok=True)
    with open(_CACHE_PATH, "w") as fh:
        json.dump(cache, fh, indent=2)


def _root_domain(domain: str) -> str:
    """Strip wildcard prefix and return the base domain."""
    return domain.lstrip("*.").strip()


def _get_custom_headers(target: Target) -> dict:
    """Extract custom_headers from target.scope_rules JSON."""
    try:
        sr = json.loads(target.scope_rules or "{}")
        return sr.get("custom_headers", {})
    except Exception:
        return {}


# ── phase helpers ─────────────────────────────────────────────────────────────

def _expand_subdomains(session, targets: list[Target]) -> int:
    """
    Run subfinder on owned and engagement targets only.
    Bug bounty programmes explicitly define their own scope, so subfinder
    adds no value there (and wastes minutes scanning every listed subdomain).
    Returns count of new targets added.
    """
    # Only expand subdomains for owned/engagement targets
    expansion_targets = [t for t in targets if t.source in ("owned", "engagement")]
    if not expansion_targets:
        log.info("Subdomain expansion: skipped (no owned/engagement targets)")
        return 0

    root_map: dict[str, Target] = {}
    for t in expansion_targets:
        root = _root_domain(t.domain)
        if root and "." in root and not root[0].isdigit():
            root_map.setdefault(root, t)

    existing_domains = {_root_domain(t.domain) for t in targets}
    added = 0

    for root, anchor_target in root_map.items():
        log.info("Expanding subdomains for: %s", root)
        custom_headers = _get_custom_headers(anchor_target)
        found     = subfinder(root)
        crt_found = crtsh(root)
        found = list(dict.fromkeys(found + crt_found))  # merge + dedupe, preserve order
        if not found:
            time.sleep(1)
            continue

        # Filter to genuinely new subdomains
        new_subs = [s for s in found if s not in existing_domains]
        if not new_subs:
            log.info("No new subdomains for %s", root)
            time.sleep(1)
            continue

        log.info("Found %d new subdomains for %s — probing with httpx", len(new_subs), root)
        live = httpx_probe(new_subs, extra_headers=custom_headers)
        live_domains = [h.get("url", "").replace("https://", "").replace("http://", "").rstrip("/")
                        for h in live]
        live_domains = [d for d in live_domains if d]

        for sub in live_domains:
            existing = session.query(Target).filter_by(domain=sub, source=anchor_target.source).first()
            if existing:
                continue
            # Inherit scope_rules (custom_headers) from the parent programme target
            t = Target(
                domain=sub,
                source=anchor_target.source,
                program_name=anchor_target.program_name,
                scope_rules=anchor_target.scope_rules,
                submission_url=anchor_target.submission_url,
                contact_email=anchor_target.contact_email,
                active=True,
            )
            session.add(t)
            added += 1
            log.info("New subdomain added: %s [%s]", sub, anchor_target.program_name)

        session.commit()
        time.sleep(1)

    log.info("Subdomain expansion: %d new targets added", added)
    return added


def _collect_url_corpus(targets: list[Target], cache: dict) -> dict:
    """
    Run gau + waybackurls + katana on every target.
    Saves cache to disk after each domain so interrupted runs resume correctly.
    Returns updated cache dict keyed by domain.
    """
    for target in targets:
        domain = _root_domain(target.domain)
        base_url = f"https://{domain}"
        custom_headers = _get_custom_headers(target)

        # Resume check: skip if this domain was already cached recently
        entry = cache.get(domain, {})
        updated_at = entry.get("updated_at")
        if updated_at:
            try:
                age_h = (datetime.now(timezone.utc).replace(tzinfo=None) -
                         datetime.fromisoformat(updated_at)).total_seconds() / 3600
                if age_h < _RECON_CACHE_MAX_AGE_H:
                    log.info("%s: skipping (cached %.1fh ago)", domain, age_h)
                    continue
            except Exception:
                pass

        log.info("Collecting URL corpus for: %s", domain)

        try:
            # Archive URLs — run gau and waybackurls concurrently to save time
            with ThreadPoolExecutor(max_workers=2) as ex:
                f_gau = ex.submit(gau, domain)
                f_wb  = ex.submit(waybackurls, domain)
                gau_urls = f_gau.result()
                wb_urls  = f_wb.result()
            archive_urls = list(set(gau_urls + wb_urls))
            param_urls   = filter_urls_with_params(archive_urls)
            param_urls   = dedupe_urls(param_urls)[:_MAX_URLS_PER_DOMAIN]

            # Active crawl (sends requests to target — include researcher header)
            crawled = katana(base_url, depth=2, max_urls=400, extra_headers=custom_headers)
            crawled_params = filter_urls_with_params(crawled)
            crawled_params = dedupe_urls(crawled_params)[:100]

            # Merge + normalize (strip tracking params, deduplicate)
            all_param_urls = normalize_urls(
                list({*param_urls, *crawled_params})
            )[:_MAX_URLS_PER_DOMAIN]

            # WAF detection
            waf_info = waf_detect(base_url)

            # WAF bypass — run evilwaf whenever a WAF is present
            waf_bypass: dict = {}
            if waf_info.get("detected"):
                log.info("%s: WAF detected (%s) — running evilwaf bypass",
                         domain, waf_info.get("waf_name") or "unknown")
                origin_ips  = evilwaf_origin_hunt(base_url)
                scan_result = evilwaf_waf_scan(base_url)
                waf_bypass = {
                    "origin_ips":        origin_ips,
                    "confidence_scores": scan_result.get("confidence_scores", {}),
                    "bypass_hints":      scan_result.get("bypass_hints", []),
                    "scan_json":         scan_result.get("scan_json", {}),
                }
                if origin_ips:
                    log.info("%s: evilwaf found %d origin IP(s): %s",
                             domain, len(origin_ips), origin_ips)
                else:
                    log.info("%s: evilwaf found no origin IPs — WAF bypass hints: %d",
                             domain, len(scan_result.get("bypass_hints", [])))

            prev_param_count = entry.get("param_count", 0)
            param_names = extract_param_names(all_param_urls)
            js_files    = extract_js_files(crawled)[:50]

            entry.update({
                "domain":        domain,
                "param_urls":    all_param_urls,
                "crawled_urls":  crawled[:200],
                "waf":           waf_info,
                "waf_bypass":    waf_bypass,
                "parameters":    param_names,
                "js_files":      js_files,
                "param_count":   len(all_param_urls),
                "updated_at":    datetime.now(timezone.utc).replace(tzinfo=None).isoformat(),
            })

        except KeyboardInterrupt:
            # Save whatever we have before propagating so this domain isn't fully lost
            entry["domain"]     = domain
            entry["updated_at"] = datetime.now(timezone.utc).replace(tzinfo=None).isoformat()
            entry.setdefault("param_urls", [])
            cache[domain] = entry
            _save_cache(cache)
            log.warning("%s: interrupted — partial data saved", domain)
            raise

        cache[domain] = entry
        _save_cache(cache)  # persist after each domain so interrupts don't lose progress

        delta = len(all_param_urls) - prev_param_count
        log.info("%s: %d param-URLs (+%d vs prev), %d unique params, %d JS files, WAF=%s",
                 domain, len(all_param_urls), delta, len(param_names), len(js_files),
                 waf_info.get("waf_name") or ("detected" if waf_info.get("detected") else "none"))
        time.sleep(1.5)

    return cache


def _port_scan(targets: list[Target], cache: dict) -> dict:
    """Run naabu on unique root domains to find non-standard open ports."""
    scanned: set[str] = set()
    for target in targets:
        domain = _root_domain(target.domain)
        if domain in scanned or domain[0].isdigit():
            continue
        scanned.add(domain)
        ports = naabu(domain)
        non_standard = [p for p in ports if p not in (80, 443, 8080, 8443)]
        if non_standard:
            log.info("%s: non-standard ports found: %s", domain, non_standard)
            cache.setdefault(domain, {})["open_ports"] = ports
        time.sleep(0.5)
    return cache


# ── agent entry point ─────────────────────────────────────────────────────────

class ReconAgent:
    def __init__(self, source_filter: str = None):
        self.source_filter = source_filter

    def run(self) -> dict:
        engine  = init_db()
        session = get_session(engine)
        try:
            query = session.query(Target).filter_by(active=True)
            if self.source_filter:
                query = query.filter_by(source=self.source_filter)
            targets = query.all()
            if not targets:
                log.info("No active targets — recon skipped")
                return {"status": "skipped", "reason": "no_targets"}

            if self.source_filter:
                log.info("ReconAgent starting — %d %s targets", len(targets), self.source_filter)
            else:
                log.info("ReconAgent starting — %d active targets", len(targets))

            # Phase 1: discover new subdomains
            new_subs = _expand_subdomains(session, targets)

            # Reload targets (new subs may have been added) — re-apply source filter
            reload_q = session.query(Target).filter_by(active=True)
            if self.source_filter:
                reload_q = reload_q.filter_by(source=self.source_filter)
            targets = reload_q.all()

            # Phase 2: URL corpus + WAF detection
            cache = _load_cache()
            cache = _collect_url_corpus(targets, cache)

            # Phase 3: port discovery (non-standard ports → extra attack surface)
            cache = _port_scan(targets, cache)

            _save_cache(cache)
            log.info("Recon complete — cache saved to %s", _CACHE_PATH)

            total_param_urls = sum(len(v.get("param_urls", [])) for v in cache.values())
            return {
                "new_subdomains":  new_subs,
                "targets_profiled": len(targets),
                "param_urls_cached": total_param_urls,
                "cache_path": _CACHE_PATH,
            }
        finally:
            session.close()


if __name__ == "__main__":
    ReconAgent().run()
