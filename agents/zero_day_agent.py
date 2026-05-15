"""
Zero-Day Discovery Agent
========================
Runs alongside BugFinder to probe for *unknown* vulnerability patterns.

Pipeline:
  1. Build behavioral baseline — learn normal response stats per target
  2. Generate mutations — boundary values, encodings, path variants, headers,
     high-value endpoints (GraphQL / file upload / SSO / actuator)
  3. Detect anomalies — responses that deviate >3σ from IQR-robust baseline
  4. Reproducibility gate — re-probe 3 times; require ≥2 confirming responses
  5. Novelty check — query NVD CVE API; skip if similarity > 0.60
  6. Persist findings — vuln_type "anomaly-unclassified", max confidence 60
     (human must review + escalate before reporting)

Design constraints:
  • Every probe is a read-only GET or safe header injection — no writes, no
    destructive payloads, no command execution.
  • Deny-list: paths with delete/drop/truncate/reset/purge are skipped.
  • robots.txt safe mode: Disallow rules are respected for path mutations.
  • Rate-limited by the same TokenBucket used by BugFinder.
  • Adaptive backoff: 429/503 triggers exponential delay per target.
  • Max mutations per target is risk-scaled (more mutations on bug-dense targets).
  • Checkpoint: targets scanned within 24 h are skipped on resume.
  • Confidence capped at 60: anomaly ≠ confirmed vulnerability.

Output:
  db/findings.db           — new rows (status="new", vuln_type="anomaly-*")
  db/zda_checkpoint.json   — resume state
  reports/nuclei_templates/ — nuclei YAML stubs for confirmed anomalies
"""

import json
import os
import random
import re
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

from core.behavioral_baseline import build_baseline, ResponseStats
from core.mutation_engine import (
    mutate_url_params,
    mutate_path,
    mutate_high_value_endpoints,
    header_mutation_sets,
    EvolutionaryMutator,
)
from core.novelty_checker import check_novelty, NoveltyResult
from core.database import Finding, Scan, Target, get_session, init_db
from core.logger import get_logger
from core.rate_limiter import limiter

log = get_logger("zero_day_agent")

_TIMEOUT  = 12
_HEADERS  = {
    "User-Agent": "SecurityAuditBot/1.0 (authorized-scan; contact=security@yourdomain.com)"
}

_BASE            = Path(__file__).parent.parent
_ZDA_CHECKPOINT  = _BASE / "db" / "zda_checkpoint.json"
_NUCLEI_TMPL_DIR = _BASE / "reports" / "nuclei_templates"

# Anomaly classification
_CRASH_STATUSES       = frozenset([500, 502, 503, 504])
_INTERESTING_STATUSES = frozenset([400, 413, 414, 431]) | _CRASH_STATUSES

# Reproducibility — must trigger on ≥ this many of 3 re-probes
_REPRODUCE_MIN   = 2
_REPRODUCE_TOTAL = 3
_MAX_MUTATIONS   = 100   # base per-target budget (scaled by risk)

# Skip recently checkpointed targets (hours)
_CHECKPOINT_MAX_AGE_H = 24

# Paths whose segments contain these keywords are never probed
_DENY_KEYWORDS = frozenset([
    "delete", "destroy", "drop", "truncate", "reset", "purge",
    "wipe", "format", "remove_all", "flush", "erase", "shutdown",
])


# ── scoring ───────────────────────────────────────────────────────────────────

_ERROR_KEYWORDS = frozenset([
    "exception", "traceback", "stack trace", "fatal error", "syntax error",
    "null pointer", "segmentation fault", "unhandled", "java.lang.",
    "at org.apache.", "cannot read property", "typeerror", "referenceerror",
    "microsoft ole db", "sqlite_error", "pg::invalid",
])


def _anomaly_score(
    resp: requests.Response,
    baseline: ResponseStats,
) -> float:
    """
    Return a 0.0–1.0 anomaly score.  ≥ 0.50 triggers reproducibility check.
    """
    score = 0.0

    if resp.status_code in _CRASH_STATUSES:
        score += 0.50
    elif resp.status_code in _INTERESTING_STATUSES:
        score += 0.25
    elif resp.status_code not in (200, 301, 302, 304, 404) and \
         resp.status_code != baseline.modal_status():
        score += 0.10

    body_len = len(resp.content)
    if baseline.is_anomalous_length(body_len, sigma=3.0):
        score += 0.20
    if body_len < 30 and baseline.length_median() > 200:
        score += 0.20

    try:
        elapsed = resp.elapsed.total_seconds()
        if baseline.is_anomalous_time(elapsed, sigma=3.0):
            score += 0.20
        if elapsed > 8.0:
            score += 0.15
    except AttributeError:
        pass

    body_lower = resp.text[:8_000].lower()
    if any(kw in body_lower for kw in _ERROR_KEYWORDS):
        score += 0.25

    return min(1.0, score)


def _error_snippet(resp: requests.Response, max_chars: int = 500) -> str:
    body  = resp.text[:12_000]
    lines = body.splitlines()
    error_lines = [
        ln.strip() for ln in lines
        if any(kw in ln.lower() for kw in _ERROR_KEYWORDS)
    ]
    if error_lines:
        return "\n".join(error_lines[:12])
    return body[:max_chars]


# ── adaptive backoff ──────────────────────────────────────────────────────────

class _BackoffState:
    """Tracks 429/rate-limit responses and applies exponential backoff."""

    def __init__(self):
        self._consecutive  = 0
        self._backoff_until = 0.0

    def on_rate_limited(self) -> None:
        self._consecutive += 1
        delay = min(120.0, (2 ** self._consecutive) + random.uniform(0.5, 2.5))
        log.warning("Rate-limited — backing off %.1fs (consecutive=%d)", delay, self._consecutive)
        self._backoff_until = time.monotonic() + delay

    def on_success(self) -> None:
        if self._consecutive > 0:
            self._consecutive -= 1

    def wait_if_needed(self) -> None:
        remaining = self._backoff_until - time.monotonic()
        if remaining > 0:
            time.sleep(remaining)


# ── safety helpers ────────────────────────────────────────────────────────────

def _is_deny_listed(url: str) -> bool:
    """Return True if the URL path contains a destructive keyword."""
    path = urlparse(url).path.lower()
    return any(kw in path for kw in _DENY_KEYWORDS)


def _parse_robots_disallows(base_url: str, session: requests.Session) -> frozenset:
    """
    Fetch robots.txt and return frozenset of Disallow path prefixes.
    Fails open — returns empty set on any error so scanning is never blocked.
    """
    try:
        url = base_url.rstrip("/") + "/robots.txt"
        r   = session.get(url, headers=_HEADERS, timeout=10, verify=False)
        if r.status_code != 200:
            return frozenset()
        disallows: set[str] = set()
        for line in r.text.splitlines():
            line = line.strip()
            if line.lower().startswith("disallow:"):
                path = line[9:].strip().split("#")[0].strip()
                if path and path != "/":  # "/" would block everything
                    disallows.add(path)
        return frozenset(disallows)
    except Exception as exc:
        log.debug("robots.txt fetch failed for %s: %s", base_url, exc)
        return frozenset()


def _is_disallowed(url: str, disallows: frozenset) -> bool:
    if not disallows:
        return False
    path = urlparse(url).path
    return any(path.startswith(d) for d in disallows)


# ── checkpoint ────────────────────────────────────────────────────────────────

def _load_checkpoint() -> dict:
    if not _ZDA_CHECKPOINT.exists():
        return {}
    try:
        return json.loads(_ZDA_CHECKPOINT.read_text(encoding="utf-8"))
    except Exception:
        return {}


def _save_checkpoint(data: dict) -> None:
    _ZDA_CHECKPOINT.parent.mkdir(parents=True, exist_ok=True)
    _ZDA_CHECKPOINT.write_text(json.dumps(data, indent=2), encoding="utf-8")


# ── nuclei template generation ────────────────────────────────────────────────

def _save_nuclei_template(anomaly: dict, domain: str) -> Optional[str]:
    """Write a Nuclei YAML template stub so confirmed anomalies can be re-run."""
    try:
        _NUCLEI_TMPL_DIR.mkdir(parents=True, exist_ok=True)
        slug = re.sub(r"[^a-z0-9]", "-", domain.lower())[:30]
        uid  = abs(hash(anomaly["url"])) % 99999
        tmpl_id = f"zda-{slug}-{uid:05d}"
        path = urlparse(anomaly["url"]).path or "/"
        error_words = "\n".join(
            f"          - {kw!r}" for kw in list(_ERROR_KEYWORDS)[:5]
        )
        crash_list = sorted(_CRASH_STATUSES)
        yaml_body = (
            f"id: {tmpl_id}\n"
            f"info:\n"
            f"  name: 'Zero-Day Anomaly on {domain} ({anomaly['source']})'\n"
            f"  author: security-pipeline\n"
            f"  severity: high\n"
            f"  tags: zda,anomaly,unclassified\n"
            f"\n"
            f"requests:\n"
            f"  - method: GET\n"
            f"    path:\n"
            f"      - '{{{{BaseURL}}}}{path}'\n"
            f"    matchers-condition: or\n"
            f"    matchers:\n"
            f"      - type: status\n"
            f"        status: {crash_list}\n"
            f"      - type: word\n"
            f"        words:\n"
            f"{error_words}\n"
            f"        part: body\n"
            f"        condition: or\n"
        )
        out = _NUCLEI_TMPL_DIR / f"{tmpl_id}.yaml"
        out.write_text(yaml_body, encoding="utf-8")
        return str(out)
    except Exception as exc:
        log.debug("Nuclei template write failed: %s", exc)
        return None


# ── webhook alert ─────────────────────────────────────────────────────────────

def _send_webhook_alert(anomaly: dict, domain: str, severity: str) -> None:
    webhook_url = os.getenv("ZDA_WEBHOOK_URL", "").strip()
    if not webhook_url:
        return
    payload = {
        "text": (
            f"[ZDA] {severity} anomaly on `{domain}`\n"
            f"URL: {anomaly['url']}\n"
            f"Score: {anomaly['score']:.2f}  HTTP {anomaly['status']}\n"
            f"Source: {anomaly['source']}"
        ),
        "domain":   domain,
        "url":      anomaly["url"],
        "score":    anomaly["score"],
        "severity": severity,
        "source":   anomaly["source"],
    }
    try:
        requests.post(webhook_url, json=payload, timeout=8)
    except Exception as exc:
        log.debug("Webhook alert failed: %s", exc)


# ── reproducibility gate ──────────────────────────────────────────────────────

def _is_reproducible(
    session: requests.Session,
    url:     str,
    headers: dict,
) -> tuple[bool, list[int]]:
    """Re-probe the URL _REPRODUCE_TOTAL times with random jitter.
    Returns (confirmed, list_of_status_codes)."""
    statuses: list[int] = []
    for _ in range(_REPRODUCE_TOTAL):
        try:
            limiter.wait(url)
            r = session.get(url, headers=headers, timeout=_TIMEOUT, verify=False)
            statuses.append(r.status_code)
        except requests.RequestException:
            statuses.append(0)
        time.sleep(random.uniform(0.3, 0.9))  # jitter prevents rate-limit correlation

    interesting = sum(1 for s in statuses if s in _INTERESTING_STATUSES)
    return interesting >= _REPRODUCE_MIN, statuses


# ── per-target probe ──────────────────────────────────────────────────────────

def _probe_target(
    base_url:     str,
    http:         requests.Session,
    baseline:     ResponseStats,
    backoff:      _BackoffState,
    disallows:    frozenset,
    max_mutations: int = _MAX_MUTATIONS,
) -> list[dict]:
    """
    Run all mutation strategies against base_url.
    Returns anomaly dicts — NOT yet filtered for novelty.
    """
    anomalies: list[dict] = []
    mutator   = EvolutionaryMutator()
    tried     = 0

    def _probe_url(url: str, source: str) -> None:
        nonlocal tried
        if tried >= max_mutations:
            return
        if _is_deny_listed(url) or _is_disallowed(url, disallows):
            return
        tried += 1
        backoff.wait_if_needed()
        try:
            limiter.wait(url)
            resp = http.get(url, headers=_HEADERS, timeout=_TIMEOUT, verify=False)
        except requests.RequestException:
            return
        if resp.status_code == 429:
            backoff.on_rate_limited()
            return
        backoff.on_success()

        score = _anomaly_score(resp, baseline)
        if source == "url-mutation" and score >= 0.30:
            mutator.record_anomaly(url, score)
        if score >= 0.50:
            ok, statuses = _is_reproducible(http, url, _HEADERS)
            if ok:
                anomalies.append({
                    "url":      url,
                    "score":    score,
                    "status":   resp.status_code,
                    "body_len": len(resp.content),
                    "snippet":  _error_snippet(resp),
                    "statuses": statuses,
                    "source":   source,
                    "headers":  {},
                })

    # ── URL parameter mutations ───────────────────────────────────────────────
    for url in mutate_url_params(base_url)[:max_mutations // 2]:
        _probe_url(url, "url-mutation")

    # ── Path mutations ────────────────────────────────────────────────────────
    for url in mutate_path(base_url)[:20]:
        _probe_url(url, "path-mutation")

    # ── High-value endpoint probing ───────────────────────────────────────────
    # GraphQL, file upload, SSO callbacks, Spring Boot actuator, debug endpoints
    for url in mutate_high_value_endpoints(base_url):
        _probe_url(url, "high-value-path")

    # ── Header mutations ──────────────────────────────────────────────────────
    for hdrs in header_mutation_sets()[:20]:
        if tried >= max_mutations:
            break
        tried += 1
        backoff.wait_if_needed()
        try:
            limiter.wait(base_url)
            resp = http.get(base_url, headers=hdrs, timeout=_TIMEOUT, verify=False)
        except requests.RequestException:
            continue
        if resp.status_code == 429:
            backoff.on_rate_limited()
            continue
        backoff.on_success()

        score = _anomaly_score(resp, baseline)
        if score >= 0.50:
            injected = {k: v for k, v in hdrs.items() if k not in _HEADERS}
            ok, statuses = _is_reproducible(http, base_url, hdrs)
            if ok:
                anomalies.append({
                    "url":      base_url,
                    "score":    score,
                    "status":   resp.status_code,
                    "body_len": len(resp.content),
                    "snippet":  _error_snippet(resp),
                    "statuses": statuses,
                    "source":   "header-mutation",
                    "headers":  injected,
                })

    # ── Evolutionary breeding from high-score survivors ───────────────────────
    if mutator.has_survivors:
        for url in mutator.breed(count=15):
            _probe_url(url, "evolutionary")

    log.info(
        "Zero-day probe %s: %d mutations tried, %d anomalies confirmed",
        base_url, tried, len(anomalies),
    )
    return anomalies


# ── main agent ────────────────────────────────────────────────────────────────

class ZeroDayAgent:
    def run(self) -> dict:
        engine  = init_db()
        session = get_session(engine)

        try:
            targets = session.query(Target).filter_by(active=True).all()
            log.info("Zero-day agent: %d targets", len(targets))

            checkpoint      = _load_checkpoint()
            http            = requests.Session()
            total_probed    = 0
            total_anomalies = 0
            novel_saved     = 0

            for target in targets:
                domain   = target.domain.lstrip("*.")
                base_url = domain if domain.startswith("http") else f"https://{domain}"
                target_novel = 0

                # ── Checkpoint resume ─────────────────────────────────────────
                cp = checkpoint.get(domain, {})
                if cp.get("done"):
                    try:
                        age_h = (
                            datetime.now(timezone.utc).replace(tzinfo=None) -
                            datetime.fromisoformat(cp["done_at"])
                        ).total_seconds() / 3600
                        if age_h < _CHECKPOINT_MAX_AGE_H:
                            log.info("Zero-day %s: skipping (checkpointed %.1fh ago)", domain, age_h)
                            continue
                    except Exception:
                        pass

                # ── Risk-based mutation budget ─────────────────────────────────
                high_crit = session.query(Finding).filter(
                    Finding.target_id == target.id,
                    Finding.severity.in_(["HIGH", "CRITICAL"]),
                    Finding.status.in_(["verified", "new"]),
                ).count()
                if high_crit >= 3:
                    budget = int(_MAX_MUTATIONS * 2.0)
                elif high_crit >= 1:
                    budget = int(_MAX_MUTATIONS * 1.5)
                else:
                    budget = _MAX_MUTATIONS
                log.info("Zero-day %s: budget=%d mutations (existing HIGH/CRITICAL=%d)",
                         domain, budget, high_crit)

                # ── Build behavioral baseline ──────────────────────────────────
                baseline = build_baseline(base_url, http)
                if len(baseline.status_codes) < 2:
                    log.warning("Skipping %s — too few baseline samples", domain)
                    continue

                # ── robots.txt safe mode ───────────────────────────────────────
                disallows = _parse_robots_disallows(base_url, http)
                if disallows:
                    log.info("Zero-day %s: %d robots.txt Disallow rules loaded",
                             domain, len(disallows))

                # ── Per-target adaptive backoff state ──────────────────────────
                backoff = _BackoffState()

                anomalies = _probe_target(base_url, http, baseline, backoff, disallows, budget)
                total_probed    += 1
                total_anomalies += len(anomalies)

                for a in anomalies:
                    novelty_desc = (
                        f"HTTP {a['status']} response anomaly. {a['snippet'][:200]}"
                    )
                    novelty: NoveltyResult = check_novelty(
                        description = novelty_desc,
                        vuln_type   = a["source"],
                        domain      = domain,
                    )

                    if not novelty.is_novel and novelty.similarity > 0.60:
                        log.debug(
                            "Anomaly at %s matches %s (sim=%.2f) — skipping",
                            a["url"], novelty.closest_cve, novelty.similarity,
                        )
                        continue

                    novel_saved  += 1
                    target_novel += 1
                    severity      = "HIGH" if a["status"] in _CRASH_STATUSES else "MEDIUM"
                    confidence    = min(60, int(a["score"] * 60))

                    # Alert + template generation for HIGH anomalies
                    _send_webhook_alert(a, domain, severity)
                    tmpl_path = _save_nuclei_template(a, domain)

                    scan = Scan(
                        id           = str(uuid.uuid4()),
                        target_id    = target.id,
                        scan_type    = "zero-day",
                        status       = "completed",
                        completed_at = datetime.now(timezone.utc).replace(tzinfo=None),
                    )
                    session.add(scan)
                    session.flush()

                    finding = Finding(
                        target_id   = target.id,
                        scan_id     = scan.id,
                        vuln_type   = "anomaly-unclassified",
                        severity    = severity,
                        title       = (
                            f"Unclassified anomaly [{a['source']}] — "
                            f"HTTP {a['status']}, score={a['score']:.2f}"
                        ),
                        description = (
                            f"A mutated request to `{a['url']}` produced an anomalous response "
                            f"(HTTP {a['status']}, body {a['body_len']} bytes). "
                            f"The anomaly was reproduced {_REPRODUCE_MIN}/{_REPRODUCE_TOTAL} times.\n\n"
                            f"**NVD novelty:** {novelty.label()}\n\n"
                            f"**Error extract:**\n```\n{a['snippet'][:400]}\n```\n\n"
                            + (f"**Nuclei template:** `{tmpl_path}`\n\n" if tmpl_path else "")
                            + "**⚠ Human review required** — this is a hypothesis, not a "
                              "confirmed vulnerability. Validate manually before reporting."
                        ),
                        evidence    = json.dumps({
                            "url":             a["url"],
                            "score":           a["score"],
                            "status":          a["status"],
                            "body_len":        a["body_len"],
                            "snippet":         a["snippet"][:300],
                            "statuses":        a["statuses"],
                            "source":          a["source"],
                            "headers":         a["headers"],
                            "novelty_novel":   novelty.is_novel,
                            "novelty_cve":     novelty.closest_cve,
                            "novelty_sim":     novelty.similarity,
                            "nuclei_template": tmpl_path,
                        }),
                        url         = a["url"],
                        remediation = (
                            "Unclassified anomaly — human analysis required.\n"
                            "1. Reproduce manually with the evidence URL.\n"
                            "2. Identify the root cause.\n"
                            "3. Update vuln_type and severity before remediating."
                        ),
                        cvss_score  = 7.5 if severity == "HIGH" else 5.0,
                        confidence  = confidence,
                        status      = "new",
                    )
                    session.add(finding)

                session.commit()
                log.info("Zero-day %s: %d anomalies → %d novel saved",
                         domain, len(anomalies), target_novel)

                # ── Save checkpoint ────────────────────────────────────────────
                checkpoint[domain] = {
                    "done":     True,
                    "done_at":  datetime.now(timezone.utc).replace(tzinfo=None).isoformat(),
                    "anomalies": len(anomalies),
                    "novel":    target_novel,
                }
                _save_checkpoint(checkpoint)

            log.info(
                "Zero-day agent complete — %d targets, %d anomalies, %d novel",
                total_probed, total_anomalies, novel_saved,
            )
            return {
                "targets_scanned":  total_probed,
                "anomalies_found":  total_anomalies,
                "novel_saved":      novel_saved,
            }

        finally:
            session.close()


if __name__ == "__main__":
    ZeroDayAgent().run()
