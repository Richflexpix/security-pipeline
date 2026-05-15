"""
Intelligence Agent
==================
Runs AFTER BugVerifier to:

  1. Feed verified/false-positive outcomes into the LearningEngine so that
     confidence scores improve over time.

  2. Match verified findings against the CISA Known Exploited Vulnerabilities
     (KEV) catalog and alert via webhook for any HIGH/CRITICAL KEV matches.

  3. Generate per-vuln-type dynamic confidence thresholds from historical
     true-positive rates (via LearningEngine.get_all_thresholds).

  4. Tech-stack cluster analysis — identify targets sharing a tech cluster
     where sibling targets have verified a vuln that this target lacks,
     generating high-confidence candidate checks.

  5. Risk-score every verified finding using:
       CVSS score × KEV multiplier (1.5) × systemic multiplier (1.2)

  6. Generate two output files per run:
       reports/YYYY-MM-DD/intelligence_briefing_YYYY-MM-DD.md   (human)
       reports/YYYY-MM-DD/intelligence_data_YYYY-MM-DD.json     (machine)

  7. Persist tech-stack profiles per domain so future scans can skip the
     profiling phase and go straight to targeted checks.
"""

import json
import os
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

import requests

from core.database import Finding, Scan, Target, get_session, init_db
from core.intelligence import (
    get_intelligence_report, record_outcome,
    LearningEngine, STACK_VULN_PATTERNS,
)
from core.logger import get_logger

log = get_logger("intelligence_agent")

_BASE        = Path(__file__).parent.parent
_REPORT_DIR  = _BASE / "reports"
_KEV_CACHE   = _BASE / "db" / "kev_cache.json"

_KEV_URL        = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
_KEV_MAX_AGE_H  = 24

_SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
_SEVERITY_CVSS  = {"CRITICAL": 9.0, "HIGH": 7.0, "MEDIUM": 5.0, "LOW": 3.0, "INFO": 1.0}

# Keywords mapping our vuln_type strings to CISA KEV vulnerability descriptions
_VULN_TYPE_KEV_KEYWORDS: dict[str, list[str]] = {
    "sql-error-canary":          ["sql injection", "structured query"],
    "xss-reflection":            ["cross-site scripting", "xss", "reflected"],
    "ssti":                      ["template injection", "server-side template"],
    "ssrf-surface":              ["server-side request forgery", "ssrf"],
    "file-upload-rce":           ["file upload", "unrestricted file", "arbitrary file", "remote code execution"],
    "exposed-spring-actuator":   ["spring", "spring boot", "spring framework", "actuator"],
    "exposed-git":               ["git", "source code disclosure"],
    "graphql-introspection":     ["graphql"],
    "cors-misconfiguration":     ["cors", "cross-origin resource sharing"],
    "oauth-misconfiguration":    ["oauth", "openid", "authorization bypass", "authentication bypass"],
    "open-redirect":             ["open redirect", "url redirect"],
    "crlf-injection":            ["crlf", "header injection", "http response splitting"],
    "exposed-api-docs":          ["swagger", "api documentation", "openapi"],
    "web-cache-poisoning":       ["cache poisoning", "web cache", "cache deception"],
    "http-request-smuggling":    ["request smuggling", "desync", "http smuggling"],
    "exposed-kubernetes-api":    ["kubernetes", "k8s"],
    "subdomain-takeover":        ["subdomain takeover", "dangling dns"],
    "sensitive-file-exposure":   ["information disclosure", "sensitive data", "configuration exposure"],
    "exposed-jenkins":           ["jenkins", "ci/cd"],
    "exposed-grafana":           ["grafana", "monitoring"],
    "secret-in-response":        ["credential", "api key", "token exposure"],
    "directory-listing":         ["directory listing", "directory traversal", "path traversal"],
}


# ── CISA KEV ──────────────────────────────────────────────────────────────────

def _fetch_kev_catalog() -> list[dict]:
    """Fetch and cache the CISA KEV catalog (24h TTL). Fails open (returns [])."""
    if _KEV_CACHE.exists():
        try:
            data = json.loads(_KEV_CACHE.read_text(encoding="utf-8"))
            cached_at = datetime.fromisoformat(data.get("cached_at", "2000-01-01"))
            age_h = (datetime.now(timezone.utc).replace(tzinfo=None) - cached_at).total_seconds() / 3600
            if age_h < _KEV_MAX_AGE_H:
                vulns = data.get("vulnerabilities", [])
                log.info("CISA KEV: loaded %d entries from cache (%.1fh old)", len(vulns), age_h)
                return vulns
        except Exception:
            pass

    try:
        resp = requests.get(_KEV_URL, timeout=30)
        if resp.status_code == 200:
            catalog = resp.json().get("vulnerabilities", [])
            _KEV_CACHE.parent.mkdir(parents=True, exist_ok=True)
            _KEV_CACHE.write_text(
                json.dumps({
                    "cached_at":       datetime.now(timezone.utc).replace(tzinfo=None).isoformat(),
                    "vulnerabilities": catalog,
                }),
                encoding="utf-8",
            )
            log.info("CISA KEV catalog fetched: %d entries", len(catalog))
            return catalog
    except Exception as exc:
        log.warning("CISA KEV fetch failed: %s", exc)
    return []


def _match_kev(findings: list, kev_catalog: list[dict]) -> dict[int, list[dict]]:
    """
    Match findings against KEV by vuln_type keyword lookup.
    Returns dict: finding.id → list of matching KEV entry dicts (capped at 3).
    """
    if not kev_catalog:
        return {}

    # Pre-build lowercase search corpus for each KEV entry
    kev_corpus = []
    for kev in kev_catalog:
        haystack = " ".join([
            kev.get("vendorProject", ""),
            kev.get("product", ""),
            kev.get("vulnerabilityName", ""),
            kev.get("shortDescription", ""),
        ]).lower()
        kev_corpus.append((haystack, kev))

    matches: dict[int, list[dict]] = {}
    for f in findings:
        keywords = _VULN_TYPE_KEV_KEYWORDS.get(f.vuln_type, [])
        if not keywords:
            continue
        matched = []
        for haystack, kev in kev_corpus:
            if any(kw in haystack for kw in keywords):
                matched.append({
                    "cve_id":   kev.get("cveID", ""),
                    "vendor":   kev.get("vendorProject", ""),
                    "product":  kev.get("product", ""),
                    "name":     kev.get("vulnerabilityName", ""),
                    "due_date": kev.get("dueDate", ""),
                })
        if matched:
            matches[f.id] = matched[:3]

    return matches


# ── webhook ────────────────────────────────────────────────────────────────────

def _send_intel_webhook(payload: dict) -> None:
    """POST alert JSON to INTEL_WEBHOOK_URL or ZDA_WEBHOOK_URL (if configured)."""
    url = os.getenv("INTEL_WEBHOOK_URL") or os.getenv("ZDA_WEBHOOK_URL")
    if not url:
        return
    try:
        requests.post(url, json=payload, timeout=10)
    except Exception as exc:
        log.debug("Intel webhook failed: %s", exc)


# ── risk scoring ──────────────────────────────────────────────────────────────

def _risk_score(finding, kev_matched: bool, systemic: bool) -> float:
    base  = finding.cvss_score if finding.cvss_score else _SEVERITY_CVSS.get(finding.severity, 5.0)
    score = base
    if kev_matched:
        score *= 1.5
    if systemic:
        score *= 1.2
    return round(min(10.0, score), 2)


# ── systemic vuln map ─────────────────────────────────────────────────────────

def _systemic_vuln_map(findings: list) -> dict[str, set]:
    """Return dict of vuln_type → set(target_ids) from pre-loaded findings list."""
    vuln_targets: dict[str, set] = defaultdict(set)
    for f in findings:
        vuln_targets[f.vuln_type].add(f.target_id)
    return dict(vuln_targets)


# ── tech-stack cluster analysis ───────────────────────────────────────────────

def _tech_cluster_analysis(findings: list) -> list[dict]:
    """
    Infer tech stacks from pre-loaded verified findings using STACK_VULN_PATTERNS.
    Returns insights where a target in a cluster is missing checks that
    sibling targets have already verified.
    """
    vuln_to_stacks: dict[str, list[str]] = {}
    for stack, vulns in STACK_VULN_PATTERNS.items():
        for v in vulns:
            vuln_to_stacks.setdefault(v, []).append(stack)

    target_stacks: dict[int, set[str]] = defaultdict(set)
    target_vulns:  dict[int, set[str]] = defaultdict(set)
    for f in findings:
        target_vulns[f.target_id].add(f.vuln_type)
        for stack in vuln_to_stacks.get(f.vuln_type, []):
            target_stacks[f.target_id].add(stack)

    stack_targets: dict[str, set[int]] = defaultdict(set)
    for target_id, stacks in target_stacks.items():
        for stack in stacks:
            stack_targets[stack].add(target_id)

    insights: list[dict] = []
    for stack, target_ids in stack_targets.items():
        if len(target_ids) < 2:
            continue
        expected = set(STACK_VULN_PATTERNS.get(stack, []))
        for tid in target_ids:
            known      = target_vulns[tid]
            other_vulns = set().union(*(target_vulns[o] for o in target_ids if o != tid))
            candidates = (other_vulns & expected) - known
            if candidates:
                insights.append({
                    "stack":        stack,
                    "target_id":    tid,
                    "candidates":   sorted(candidates),
                    "cluster_size": len(target_ids),
                })

    return insights[:20]


# ── outcome recording ─────────────────────────────────────────────────────────

def _record_outcomes(session) -> dict[str, int]:
    """Feed all newly verified/false-positive findings into the LearningEngine."""
    since = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=2)
    findings = (
        session.query(Finding)
        .filter(Finding.verified_at >= since)
        .filter(Finding.status.in_(["verified", "false_positive"]))
        .all()
    )
    counts = Counter()
    for f in findings:
        verified = f.status == "verified"
        record_outcome(f.vuln_type, verified)
        counts["verified" if verified else "false_positive"] += 1
    log.info("LearningEngine: recorded %d verified, %d false positive outcomes",
             counts["verified"], counts["false_positive"])
    return dict(counts)


# ── trending analysis ─────────────────────────────────────────────────────────

def _trending_vulns(session, days: int = 7) -> list[dict]:
    """Most common verified finding types in the last N days."""
    since = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=days)
    findings = (
        session.query(Finding)
        .filter(Finding.discovered_at >= since)
        .filter(Finding.status == "verified")
        .all()
    )
    counter: Counter = Counter()
    sev_map: dict    = {}
    for f in findings:
        counter[f.vuln_type] += 1
        if f.vuln_type not in sev_map or \
           _SEVERITY_ORDER.get(f.severity, 9) < _SEVERITY_ORDER.get(sev_map[f.vuln_type], 9):
            sev_map[f.vuln_type] = f.severity
    return [
        {"vuln_type": vt, "count": n, "severity": sev_map.get(vt, "INFO")}
        for vt, n in counter.most_common(10)
    ]


# ── cross-target pattern detection ───────────────────────────────────────────

def _cross_target_patterns(vuln_map: dict[str, set]) -> list[str]:
    """
    Look for vulnerability types that appear across 3+ targets —
    a sign of a systemic issue (shared CDN, framework version, or template).
    Accepts pre-computed vuln_map from _systemic_vuln_map().
    """
    insights = []
    for vt, target_ids in vuln_map.items():
        if len(target_ids) >= 3:
            insights.append(
                f"`{vt}` appears across {len(target_ids)} targets — "
                f"likely a systemic issue (shared infrastructure, template, or configuration)."
            )
    return insights


# ── report generation ─────────────────────────────────────────────────────────

def _generate_briefing(
    session,
    date_str: str,
    outcome_counts: dict,
    trending: list[dict],
    cross_patterns: list[str],
    intel_report: dict,
    kev_matches: dict,
    cluster_insights: list[dict],
    dynamic_thresholds: dict,
    top_risks: list[dict],
    total_verified: int = 0,
    total_fp: int = 0,
) -> str:
    targets = session.query(Target).filter_by(active=True).all()
    # total_verified and total_fp are passed in from run() to avoid redundant queries

    reliable = [(k, v) for k, v in intel_report.items() if v["verdict"] == "reliable"]
    noisy    = [(k, v) for k, v in intel_report.items() if v["verdict"] == "noisy"]

    lines = [
        f"# Intelligence Briefing — {date_str}",
        "",
        "*Generated by the Learning Engine after analysing all scan outcomes.*",
        "",
        "---",
        "",
        "## What the scanner has learned",
        "",
        f"Over all scans to date, the pipeline has fired **{total_verified + total_fp} findings** "
        f"total: **{total_verified} verified** and **{total_fp} filtered as false positives**.",
        "",
    ]

    if reliable:
        lines += ["### Most reliable checks (high true-positive rate)", ""]
        for vuln_type, stats in reliable[:5]:
            lines.append(
                f"- **`{vuln_type}`** — {stats['true_positive_rate']} TP rate "
                f"({stats['verified']}/{stats['total_fired']} confirmed), "
                f"confidence adjusted {stats['confidence_adjustment']}"
            )
        lines.append("")

    if noisy:
        lines += ["### Noisiest checks (high false-positive rate)", ""]
        for vuln_type, stats in noisy[:5]:
            lines.append(
                f"- **`{vuln_type}`** — {stats['true_positive_rate']} TP rate "
                f"({stats['verified']}/{stats['total_fired']} confirmed). "
                f"Treat findings of this type as informational pending manual review."
            )
        lines.append("")

    if dynamic_thresholds:
        lines += ["## Dynamic confidence thresholds", ""]
        lines.append(
            "Thresholds auto-adjusted from baseline 85 based on historical TP rates. "
            "High TP rate → lower threshold (more findings pass); low TP rate → stricter."
        )
        lines.append("")
        lines.append("| Vuln Type | Threshold |")
        lines.append("|-----------|-----------|")
        for vt, thresh in sorted(dynamic_thresholds.items(), key=lambda x: x[1]):
            lines.append(f"| `{vt}` | {thresh} |")
        lines.append("")

    kev_count = len(kev_matches)
    if kev_count:
        lines += [f"## CISA KEV matches ({kev_count} findings)", ""]
        lines.append(
            "These verified findings match vulnerability classes in the CISA Known Exploited "
            "Vulnerabilities catalog — actively exploited in the wild. "
            "**Prioritise submission or remediation immediately.**"
        )
        lines.append("")
        for finding_id, kev_entries in list(kev_matches.items())[:10]:
            k = kev_entries[0]
            lines.append(
                f"- Finding #{finding_id} — **{k.get('cve_id', 'N/A')}** "
                f"({k.get('vendor', '')} {k.get('product', '')}): "
                f"{k.get('name', '')} — CISA due: {k.get('due_date', 'N/A')}"
            )
        lines.append("")

    if top_risks:
        lines += ["## Top risk findings", ""]
        lines.append(
            "Risk score = CVSS base × KEV multiplier (×1.5 if KEV match) "
            "× systemic multiplier (×1.2 if 3+ targets). Max 10."
        )
        lines.append("")
        for r in top_risks[:5]:
            kev_flag = " [KEV]" if r["kev_matched"] else ""
            sys_flag = " [systemic]" if r["systemic"] else ""
            lines.append(
                f"- **[{r['severity']}]** Finding #{r['id']} `{r['vuln_type']}` "
                f"— risk **{r['risk_score']}**{kev_flag}{sys_flag}"
            )
        lines.append("")

    if trending:
        lines += ["## Trending vulnerabilities (last 7 days)", ""]
        for item in trending:
            lines.append(
                f"- [{item['severity']}] **`{item['vuln_type']}`** — "
                f"{item['count']} verified occurrence(s)"
            )
        lines.append("")

    if cross_patterns:
        lines += ["## Systemic patterns across targets", ""]
        for insight in cross_patterns:
            lines.append(f"- {insight}")
        lines.append("")

    if cluster_insights:
        lines += ["## Tech-stack cluster candidates", ""]
        lines.append(
            "Targets sharing a tech cluster where sibling targets have already verified "
            "a vuln that this target has not yet been tested for:"
        )
        lines.append("")
        for ci in cluster_insights[:8]:
            cands = ", ".join(f"`{v}`" for v in ci["candidates"])
            lines.append(
                f"- Target #{ci['target_id']} ({ci['stack']} cluster, "
                f"{ci['cluster_size']} members): candidate checks → {cands}"
            )
        lines.append("")

    lines += ["## Recommended actions", ""]

    action = 1
    if kev_count:
        lines.append(
            f"{action}. **Submit or escalate the {kev_count} KEV-matched findings immediately** — "
            f"these vulnerability classes are being actively exploited in the wild."
        )
        action += 1
    if noisy:
        top_noisy = noisy[0][0]
        lines.append(
            f"{action}. **Review `{top_noisy}` findings manually** — this check has a low TP rate. "
            f"Consider tightening its probe logic or raising the minimum confidence threshold."
        )
        action += 1
    if trending:
        top_vuln = trending[0]["vuln_type"]
        lines.append(
            f"{action}. **Prioritise remediation of `{top_vuln}`** — "
            f"it is the most common verified finding this week."
        )
        action += 1
    if cross_patterns:
        lines.append(
            f"{action}. **Investigate systemic patterns** — "
            f"vulnerabilities across {len(cross_patterns)} vuln class(es) suggest a shared root cause."
        )
        action += 1
    if cluster_insights:
        lines.append(
            f"{action}. **Run targeted checks on cluster candidates** — "
            f"tech-stack siblings are likely vulnerable to the same issues ({len(cluster_insights)} hints)."
        )

    lines += [
        "",
        "---",
        f"*Intelligence Engine | {date_str} | {len(targets)} active targets*",
    ]

    return "\n".join(lines)


# ── main ──────────────────────────────────────────────────────────────────────

class IntelligenceAgent:
    def run(self) -> dict:
        engine  = init_db()
        session = get_session(engine)
        try:
            date_str = datetime.now(timezone.utc).replace(tzinfo=None).strftime("%Y-%m-%d")

            # Load verified findings once — shared across all analysis steps below.
            # This avoids 4 separate DB queries for the same dataset.
            verified_findings = session.query(Finding).filter_by(status="verified").all()
            vuln_map          = _systemic_vuln_map(verified_findings)

            outcome_counts   = _record_outcomes(session)
            trending         = _trending_vulns(session)
            cross_patterns   = _cross_target_patterns(vuln_map)
            intel_report     = get_intelligence_report()
            cluster_insights = _tech_cluster_analysis(verified_findings)

            # Dynamic thresholds from LearningEngine historical TP rates
            learner            = LearningEngine()
            dynamic_thresholds = learner.get_all_thresholds()

            # CISA KEV matching
            log.info("Fetching CISA KEV catalog...")
            kev_catalog = _fetch_kev_catalog()
            kev_matches = _match_kev(verified_findings, kev_catalog)
            if kev_matches:
                log.info("KEV: %d verified findings match KEV entries", len(kev_matches))

            # Risk scoring — systemic_vulns derived from pre-computed vuln_map
            systemic_vulns = {vt for vt, tids in vuln_map.items() if len(tids) >= 3}
            scored: list[dict] = []
            for f in verified_findings:
                kev_matched = f.id in kev_matches
                systemic    = f.vuln_type in systemic_vulns
                scored.append({
                    "id":          f.id,
                    "vuln_type":   f.vuln_type,
                    "severity":    f.severity,
                    "url":         f.url or "",
                    "risk_score":  _risk_score(f, kev_matched, systemic),
                    "kev_matched": kev_matched,
                    "systemic":    systemic,
                })
            top_risks = sorted(scored, key=lambda x: x["risk_score"], reverse=True)[:20]

            # Webhook alert for KEV-matched HIGH/CRITICAL findings
            kev_alerts = [
                s for s in top_risks
                if s["kev_matched"] and s["severity"] in ("HIGH", "CRITICAL")
            ]
            if kev_alerts:
                _send_intel_webhook({
                    "event":       "kev_match",
                    "date":        date_str,
                    "alert_count": len(kev_alerts),
                    "findings":    kev_alerts[:5],
                })
                log.info("KEV webhook alert sent for %d HIGH/CRITICAL findings", len(kev_alerts))

            briefing = _generate_briefing(
                session, date_str, outcome_counts,
                trending, cross_patterns, intel_report,
                kev_matches, cluster_insights,
                dynamic_thresholds, top_risks,
                total_verified=len(verified_findings),
                total_fp=total_fp,
            )

            run_dir = _REPORT_DIR / date_str
            run_dir.mkdir(parents=True, exist_ok=True)

            # Markdown briefing
            md_path = run_dir / f"intelligence_briefing_{date_str}.md"
            md_path.write_text(briefing, encoding="utf-8")

            # Machine-readable JSON export
            total_fp = session.query(Finding).filter_by(status="false_positive").count()
            json_data = {
                "generated_at": datetime.now(timezone.utc).replace(tzinfo=None).isoformat(),
                "date":         date_str,
                "summary": {
                    "total_findings":   session.query(Finding).count(),
                    "verified":         len(verified_findings),
                    "false_positives":  total_fp,
                    "active_targets":   session.query(Target).filter_by(active=True).count(),
                    "kev_matches":      len(kev_matches),
                    "cluster_insights": len(cluster_insights),
                },
                "kev_matches":        [
                    {"finding_id": int(fid), "entries": entries}
                    for fid, entries in kev_matches.items()
                ],
                "tech_clusters":      cluster_insights,
                "trending_vulns":     trending,
                "dynamic_thresholds": dynamic_thresholds,
                "top_risks":          top_risks,
                "intel_report":       intel_report,
            }
            json_path = run_dir / f"intelligence_data_{date_str}.json"
            json_path.write_text(json.dumps(json_data, indent=2), encoding="utf-8")

            log.info("Intelligence briefing: %s", md_path)
            log.info("Intelligence data JSON: %s", json_path)

            return {
                "briefing_path":        str(md_path),
                "json_path":            str(json_path),
                "outcomes_recorded":    outcome_counts,
                "trending_vulns":       len(trending),
                "systemic_patterns":    len(cross_patterns),
                "kev_matches":          len(kev_matches),
                "cluster_insights":     len(cluster_insights),
                "intel_report_entries": len(intel_report),
            }
        finally:
            session.close()


if __name__ == "__main__":
    IntelligenceAgent().run()
