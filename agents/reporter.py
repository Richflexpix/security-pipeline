"""
Documentation & Reporting Agent
================================
Consumes all verified findings and produces:

  A. HTML report (reports/YYYY-MM-DD/)
     • One per target  (target_<domain>.html)
     • One daily summary (daily_summary_<date>.html)

  B. Markdown report (same directory)
     • Good for Git commits, Confluence, Jira

  C. Bug bounty submission drafts (reports/YYYY-MM-DD/bugbounty_drafts/)
     • Formatted text ready to paste into H1 / Bugcrowd submission forms
     • Optional: auto-submit to HackerOne API if H1_API_TOKEN is set

  D. Engagement client reports (reports/YYYY-MM-DD/engagements/)
     • Professional Markdown formatted for client delivery

All findings are logged with timestamps regardless of output type.
"""

import json
import os
import re
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import requests
from jinja2 import Environment, FileSystemLoader

from core.database import Finding, Report, Target, get_session, init_db
from core.h1_patterns import KNOWLEDGE_BASE, SEVERITY_PLAIN, SEVERITY_BUSINESS, get_entry
from core.logger import get_logger

log = get_logger("reporter")

_BASE      = Path(__file__).parent.parent
_TMPL_DIR  = _BASE / "templates"
_REPORT_DIR= _BASE / "reports"

_SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


# ── human narrative engine ────────────────────────────────────────────────────

def _build_finding_narrative(f: Finding) -> dict:
    """
    Enrich a Finding with human-readable narrative fields drawn from the
    H1 knowledge base.  Returns a dict that can be merged into template context.
    """
    entry = get_entry(f.vuln_type)

    # Choose narrative text — prefer KB entry, fall back to finding's own description
    attack_narrative = entry.get("attack_narrative") or f.description or ""
    business_impact  = entry.get("business_impact") or SEVERITY_BUSINESS.get(f.severity, "")
    attack_steps     = entry.get("attack_steps") or []
    remediation      = entry.get("remediation") or f.remediation or "Apply vendor security guidance."
    h1_refs          = entry.get("h1_references") or []
    priority_note    = entry.get("priority_note") or ""
    severity_plain   = SEVERITY_PLAIN.get(f.severity, "review recommended")

    # Format H1 reference summary (max 2)
    h1_summary = ""
    if h1_refs:
        parts = []
        for ref in h1_refs[:2]:
            parts.append(
                f"**{ref['title']}** ({ref['company']}, {ref['bounty']})"
            )
        h1_summary = "Similar findings on HackerOne earned: " + " · ".join(parts) + "."

    return {
        "attack_narrative": attack_narrative,
        "business_impact":  business_impact,
        "attack_steps":     attack_steps,
        "remediation_full": remediation,
        "h1_refs":          h1_refs[:2],
        "h1_summary":       h1_summary,
        "priority_note":    priority_note,
        "severity_plain":   severity_plain,
    }


def _generate_executive_summary(
    targets_data: list[dict],
    all_verified: list[Finding],
    date_str: str,
) -> str:
    """
    Write a plain-English executive summary paragraph suitable for non-technical
    stakeholders.  Mirrors how a senior security consultant would open a report.
    """
    if not all_verified:
        return (
            f"The automated security assessment completed on {date_str} found no "
            f"verified vulnerabilities across the {len(targets_data)} target(s) in scope. "
            f"This indicates a healthy security posture for the tested systems, though "
            f"automated scanning cannot substitute for manual penetration testing."
        )

    counts = defaultdict(int)
    for f in all_verified:
        counts[f.severity] += 1

    # Build the severity sentence
    parts = []
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        n = counts.get(sev, 0)
        if n:
            parts.append(f"{n} {sev.lower()}")

    severity_sentence = ", ".join(parts[:-1])
    if len(parts) > 1:
        severity_sentence += f", and {parts[-1]}"
    elif parts:
        severity_sentence = parts[0]

    critical_count = counts.get("CRITICAL", 0)
    high_count     = counts.get("HIGH", 0)

    urgency = ""
    if critical_count:
        urgency = (
            f"  **Immediate action is required**: {critical_count} critical "
            f"finding(s) represent vulnerabilities that are exploitable today without "
            f"requiring special skill or prior access — an attacker discovering these "
            f"would have significant impact on your business within hours."
        )
    elif high_count:
        urgency = (
            f"  The {high_count} high-severity finding(s) should be addressed within "
            f"7 days, as they represent a real risk to your users and data."
        )

    target_names = ", ".join(d["domain"] for d in targets_data[:3])
    if len(targets_data) > 3:
        target_names += f", and {len(targets_data) - 3} more"

    return (
        f"An automated security assessment of {target_names} was completed on {date_str}. "
        f"The scan identified **{len(all_verified)} verified security finding(s)**: "
        f"{severity_sentence}."
        f"{urgency}  "
        f"All findings were independently re-verified before inclusion in this report to "
        f"minimise false positives.  The checks performed were informed by analysis of "
        f"the top 100 highest-paid HackerOne vulnerability reports, including issues that "
        f"earned up to $50,000 in responsible disclosure bounties."
    )


# ── jinja2 env ────────────────────────────────────────────────────────────────

def _jinja_env() -> Environment:
    env = Environment(loader=FileSystemLoader(str(_TMPL_DIR)), autoescape=True)
    env.filters["tojson"] = lambda v, indent=None: json.dumps(v, indent=indent)
    return env


# ── formatting helpers ────────────────────────────────────────────────────────

def _severity_emoji(sev: str) -> str:
    return {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🟢", "INFO": "🔵"}.get(sev, "⚪")


def _finding_to_markdown(f: Finding) -> str:
    narrative = _build_finding_narrative(f)

    lines = [
        f"### {_severity_emoji(f.severity)} [{f.severity}] {f.title}",
        f"",
        f"> **Risk level:** {narrative['severity_plain']}",
        f"",
        f"| Field       | Value |",
        f"|-------------|-------|",
        f"| ID          | #{f.id} |",
        f"| Type        | `{f.vuln_type}` |",
        f"| URL         | {f.url} |",
        f"| CVSS        | {f.cvss_score or 'N/A'} |",
        f"| Confidence  | {f.confidence}% |",
        f"| Discovered  | {f.discovered_at.strftime('%Y-%m-%d %H:%M') if f.discovered_at else '—'} |",
        f"",
        f"#### What was found",
        f"",
        f"{narrative['attack_narrative']}",
        f"",
    ]

    if narrative["business_impact"]:
        lines += [
            f"#### Business impact",
            f"",
            f"{narrative['business_impact']}",
            f"",
        ]

    if narrative["attack_steps"]:
        lines += ["#### How an attacker would exploit this", ""]
        for i, step in enumerate(narrative["attack_steps"], 1):
            lines.append(f"{i}. {step}")
        lines.append("")

    if narrative["h1_summary"]:
        lines += [f"*{narrative['h1_summary']}*", ""]

    lines += [
        f"#### How to fix it",
        f"",
        f"{narrative['remediation_full']}",
        f"",
    ]

    if f.evidence:
        try:
            ev = json.loads(f.evidence)
            ev_str = json.dumps(ev, indent=2)
        except Exception:
            ev_str = f.evidence
        lines += ["<details><summary>Technical evidence</summary>", "", "```json", ev_str, "```", "", "</details>", ""]

    return "\n".join(lines)


def _h1_submission_draft(target: Target, findings: list[Finding]) -> str:
    """Format a HackerOne-style submission for a group of findings on one target."""
    sorted_findings = sorted(findings, key=lambda f: _SEVERITY_ORDER.get(f.severity, 9))
    worst           = sorted_findings[0]

    title = f"[{worst.severity}] {worst.title} on {target.domain}"
    body  = f"""## Summary

{worst.description}

## Target

- Domain: `{target.domain}`
- Programme: {target.program_name or 'N/A'}

## Findings ({len(findings)} total)

"""
    for f in sorted_findings:
        body += f"### {_severity_emoji(f.severity)} {f.title}\n\n"
        body += f"**URL:** {f.url}\n\n"
        body += f"**Description:** {f.description}\n\n"
        if f.remediation:
            body += f"**Remediation:** {f.remediation}\n\n"
        if f.evidence:
            try:
                ev = json.dumps(json.loads(f.evidence), indent=2)
            except Exception:
                ev = f.evidence
            body += f"**Evidence:**\n```json\n{ev}\n```\n\n"
        body += "---\n\n"

    body += """## Impact

These vulnerabilities may allow an attacker to compromise user sessions, access sensitive data,
or escalate privileges.  See individual findings above for per-finding impact.

## Remediation

See individual finding remediation notes above.
"""
    return f"**Title:** {title}\n\n{body}"


def _submit_to_hackerone(
    target: Target,
    findings: list[Finding],
    session,
) -> Optional[str]:
    """
    Optionally auto-submit the report to HackerOne via API.
    Only runs when H1_USERNAME and H1_API_TOKEN are set.
    Returns report URL on success, None otherwise.
    """
    username  = os.getenv("H1_USERNAME", "")
    api_token = os.getenv("H1_API_TOKEN", "")
    if not (username and api_token and target.program_name):
        return None

    sorted_f = sorted(findings, key=lambda f: _SEVERITY_ORDER.get(f.severity, 9))
    worst    = sorted_f[0]

    sev_map = {
        "CRITICAL": "critical", "HIGH": "high",
        "MEDIUM": "medium", "LOW": "low", "INFO": "none",
    }

    payload = {
        "data": {
            "type": "report",
            "attributes": {
                "team_handle":                target.program_name,
                "title":                      f"[{worst.severity}] {worst.title} on {target.domain}",
                "vulnerability_information":  _h1_submission_draft(target, findings),
                "impact":                     f"See report body.  Worst severity: {worst.severity}.",
                "severity_rating":            sev_map.get(worst.severity, "none"),
            },
        }
    }

    try:
        resp = requests.post(
            "https://api.hackerone.com/v1/hackers/reports",
            auth=(username, api_token),
            json=payload,
            headers={"Accept": "application/json"},
            timeout=30,
        )
        if resp.status_code == 201:
            report_id  = resp.json()["data"]["id"]
            report_url = f"https://hackerone.com/reports/{report_id}"
            log.info("H1 submission successful: %s", report_url)
            return report_url
        else:
            log.warning("H1 submission failed %d: %s", resp.status_code, resp.text[:300])
    except requests.RequestException as exc:
        log.error("H1 API error: %s", exc)

    return None


# ── output writers ────────────────────────────────────────────────────────────

def write_html_report(run_dir: Path, date_str: str, targets_data: list[dict], all_findings: list[Finding]) -> Path:
    env  = _jinja_env()
    tmpl = env.get_template("report.html")

    verified = [f for f in all_findings if f.status in ("verified", "reported")]

    counts = defaultdict(int)
    for f in verified:
        counts[f.severity] += 1

    total_verified       = len(verified)
    total_false_positive = sum(1 for f in all_findings if f.status == "false_positive")
    executive_summary    = _generate_executive_summary(targets_data, verified, date_str)

    # Enrich each section's findings with narrative
    enriched_sections = []
    for section in targets_data:
        enriched_findings = []
        for f in section["findings"]:
            narrative = _build_finding_narrative(f)
            enriched_findings.append({
                "finding":   f,
                "narrative": narrative,
            })
        enriched_sections.append({**section, "enriched_findings": enriched_findings})

    html = tmpl.render(
        run_date=date_str,
        total_targets=len(targets_data),
        total_verified=total_verified,
        total_false_positive=total_false_positive,
        counts={s: counts.get(s, 0) for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")},
        executive_summary=executive_summary,
        target_sections=enriched_sections,
    )

    out_path = run_dir / f"daily_summary_{date_str}.html"
    out_path.write_text(html, encoding="utf-8")
    log.info("HTML report: %s", out_path)
    return out_path


def write_markdown_report(run_dir: Path, date_str: str, targets_data: list[dict]) -> Path:
    all_verified = [f for s in targets_data for f in s.get("findings", [])]
    exec_summary = _generate_executive_summary(targets_data, all_verified, date_str)

    lines = [
        f"# Security Report — {date_str}",
        "",
        f"*Generated: {datetime.now(timezone.utc).replace(tzinfo=None).strftime('%Y-%m-%d %H:%M')} UTC*",
        "",
        "## Executive Summary",
        "",
        exec_summary,
        "",
        "---",
        "",
    ]

    for section in targets_data:
        lines += [
            f"## {section['domain']} [{section['source']}]",
            "",
        ]
        if section.get("program_name"):
            lines += [f"**Programme:** {section['program_name']}", ""]
        if not section["findings"]:
            lines += ["_No verified findings._", ""]
            continue
        for f in section["findings"]:
            lines.append(_finding_to_markdown(f))
        if section.get("contact"):
            lines += [f"**Report to:** {section['contact']}", ""]
        lines.append("---")
        lines.append("")

    out_path = run_dir / f"daily_summary_{date_str}.md"
    out_path.write_text("\n".join(lines), encoding="utf-8")
    log.info("Markdown report: %s", out_path)
    return out_path


def write_bugbounty_drafts(run_dir: Path, target: Target, findings: list[Finding]) -> Path:
    bb_dir = run_dir / "bugbounty_drafts"
    bb_dir.mkdir(exist_ok=True)

    safe_name = re.sub(r"[^a-z0-9_-]", "_", target.domain.lower())
    draft     = _h1_submission_draft(target, findings)
    out_path  = bb_dir / f"{safe_name}.md"
    out_path.write_text(draft, encoding="utf-8")
    log.info("Bug bounty draft: %s", out_path)
    return out_path


def write_engagement_report(run_dir: Path, target: Target, findings: list[Finding], date_str: str) -> Path:
    eng_dir   = run_dir / "engagements"
    eng_dir.mkdir(exist_ok=True)
    safe_name = re.sub(r"[^a-z0-9_-]", "_", target.domain.lower())

    sorted_f = sorted(findings, key=lambda f: _SEVERITY_ORDER.get(f.severity, 9))

    lines = [
        f"# Penetration Test Report",
        f"",
        f"**Client:** {target.program_name or 'Confidential'}  ",
        f"**Engagement ID:** {target.engagement_id or 'N/A'}  ",
        f"**Target:** {target.domain}  ",
        f"**Date:** {date_str}  ",
        f"**Status:** Draft — For client review",
        f"",
        f"---",
        f"",
        f"## Executive Summary",
        f"",
        f"The assessment of `{target.domain}` identified **{len(findings)} verified"
        f" finding(s)**.  "
        f"The most severe finding is rated **{sorted_f[0].severity if sorted_f else 'N/A'}**.",
        f"",
        f"## Findings",
        f"",
    ]

    for f in sorted_f:
        lines.append(_finding_to_markdown(f))

    lines += [
        "---",
        "",
        "## Methodology",
        "",
        "All testing was performed using non-destructive, read-only probes.  "
        "No data was modified, deleted, or exfiltrated.  "
        "All scans were conducted within the agreed scope.",
        "",
        f"**Contact:** {target.contact_email or 'N/A'}",
    ]

    out_path = eng_dir / f"{safe_name}_{date_str}.md"
    out_path.write_text("\n".join(lines), encoding="utf-8")
    log.info("Engagement report: %s", out_path)
    return out_path


# ── main ──────────────────────────────────────────────────────────────────────

class ReporterAgent:
    def run(self) -> dict:
        engine  = init_db()
        session = get_session(engine)

        try:
            date_str = datetime.now(timezone.utc).replace(tzinfo=None).strftime("%Y-%m-%d")
            run_dir  = _REPORT_DIR / date_str
            run_dir.mkdir(parents=True, exist_ok=True)

            targets = session.query(Target).filter_by(active=True).all()
            all_findings: list[Finding] = []
            targets_data: list[dict]    = []

            for target in targets:
                verified = (
                    session.query(Finding)
                    .filter_by(target_id=target.id, status="verified")
                    .order_by(Finding.cvss_score.desc())
                    .all()
                )
                all_findings += verified

                contact = target.submission_url or target.contact_email or ""

                targets_data.append({
                    "domain":       target.domain,
                    "source":       target.source,
                    "program_name": target.program_name,
                    "findings":     sorted(verified, key=lambda f: _SEVERITY_ORDER.get(f.severity, 9)),
                    "contact":      contact,
                })

                if not verified:
                    continue

                # Source-specific outputs
                if target.source == "bugbounty":
                    draft_path = write_bugbounty_drafts(run_dir, target, verified)

                    # Auto-submit if credentials present
                    h1_url = _submit_to_hackerone(target, verified, session)
                    for f in verified:
                        rep = Report(
                            finding_id    = f.id,
                            report_type   = "bugbounty",
                            output_path   = str(draft_path),
                            submission_url= h1_url or target.submission_url,
                            submitted_at  = datetime.now(timezone.utc).replace(tzinfo=None) if h1_url else None,
                            status        = "submitted" if h1_url else "draft",
                        )
                        session.add(rep)
                        if h1_url:
                            f.reported_at = datetime.now(timezone.utc).replace(tzinfo=None)
                            f.status      = "reported"

                elif target.source == "engagement":
                    rpt_path = write_engagement_report(run_dir, target, verified, date_str)
                    for f in verified:
                        rep = Report(
                            finding_id = f.id,
                            report_type= "engagement",
                            output_path= str(rpt_path),
                            status     = "draft",
                        )
                        session.add(rep)

                else:  # owned
                    for f in verified:
                        rep = Report(
                            finding_id = f.id,
                            report_type= "internal",
                            status     = "draft",
                        )
                        session.add(rep)

            session.commit()

            # Daily aggregated reports (all sources)
            html_path = write_html_report(run_dir, date_str, targets_data, all_findings)
            md_path   = write_markdown_report(run_dir, date_str, targets_data)

            n_verified = sum(1 for f in all_findings if f.status in ("verified", "reported"))
            log.info("Reporter complete — %d verified findings written to %s", n_verified, run_dir)

            return {
                "run_dir":        str(run_dir),
                "html_report":    str(html_path),
                "markdown_report":str(md_path),
                "findings_reported": n_verified,
            }
        finally:
            session.close()


if __name__ == "__main__":
    ReporterAgent().run()
