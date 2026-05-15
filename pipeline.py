"""
Pipeline Orchestrator
=====================
Runs all agents in sequence with full error handling, retries, and
per-agent timing.  Can be invoked directly or called by the scheduler.

Usage:
    python pipeline.py                 # run immediately
    python pipeline.py --source owned  # restrict to one source type
"""

import argparse
import os
import sys
import time
import traceback
from datetime import datetime, timezone

# Force UTF-8 for all subprocess output on Windows (prevents cp1252 decode
# errors when tools like gau/waybackurls emit non-ASCII characters).
os.environ.setdefault("PYTHONUTF8", "1")

from dotenv import load_dotenv
load_dotenv(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env"))

from core.database import init_db
from core.logger import get_logger
from agents.scope_manager       import ScopeManagerAgent
from agents.recon_agent         import ReconAgent
from agents.bug_finder          import BugFinderAgent
from agents.zero_day_agent      import ZeroDayAgent
from agents.pentest_ai_agent    import PentestAIAgent
from agents.bug_verifier        import BugVerifierAgent
from agents.contact_finder      import ContactFinderAgent
from agents.reporter            import ReporterAgent
from agents.intelligence_agent  import IntelligenceAgent

log = get_logger("pipeline")


class _Interrupted(Exception):
    """Sentinel re-raised from KeyboardInterrupt so run_pipeline can clean up."""


def run_agent(name: str, fn) -> tuple[bool, dict, float]:
    """
    Run a single agent function, returning (success, result, elapsed_seconds).
    Never raises — all exceptions are caught and logged.
    KeyboardInterrupt is converted to _Interrupted so the pipeline can exit cleanly.
    """
    log.info("━━━ Starting: %s ━━━", name)
    t0 = time.monotonic()
    try:
        result  = fn()
        elapsed = time.monotonic() - t0
        log.info("✓ %s finished in %.1fs — %s", name, elapsed, result)
        return True, result or {}, elapsed
    except KeyboardInterrupt:
        elapsed = time.monotonic() - t0
        log.warning("✗ %s interrupted by user after %.1fs", name, elapsed)
        raise _Interrupted(name)
    except Exception as exc:
        elapsed = time.monotonic() - t0
        log.error("✗ %s FAILED after %.1fs: %s", name, elapsed, exc)
        log.debug(traceback.format_exc())
        return False, {"error": str(exc)}, elapsed


def run_pipeline(
    source_filter: str = None,
    domains_file: str = None,
    skip_recon: bool = False,
    start_from: str = None,
) -> dict:
    """
    Full pipeline run.  source_filter restricts ReconAgent + BugFinder to one
    source (owned | bugbounty | engagement | custom).  When domains_file is
    given without an explicit source_filter, source_filter is auto-set to
    "custom" so only those domains are scanned.

    skip_recon=True  — skip ReconAgent entirely (uses existing cache).
    start_from=<domain> — BugFinder resumes from this domain; all targets
                          before it in the list are skipped regardless of
                          last_scanned status.
    """
    started_at = datetime.now(timezone.utc).replace(tzinfo=None)

    # When a domains file is provided without an explicit source filter,
    # restrict all agents to custom source so only those domains are scanned.
    if domains_file and not source_filter:
        source_filter = "custom"

    log.info("═══════════════════════════════════════════")
    log.info("  Security Pipeline — %s", started_at.isoformat())
    if source_filter:
        log.info("  Source filter: %s", source_filter)
    if domains_file:
        log.info("  Domains file:  %s", domains_file)
    if skip_recon:
        log.info("  --skip-recon:  ReconAgent will be bypassed")
    if start_from:
        log.info("  --start-from:  %s", start_from)
    log.info("═══════════════════════════════════════════")

    # Ensure DB schema is up to date
    init_db()

    pipeline_results = {
        "started_at": started_at.isoformat(),
        "agents":     {},
        "success":    True,
    }

    # ── 1. Scope Manager ──────────────────────────────────────────────────────
    ok, result, elapsed = run_agent("ScopeManager", ScopeManagerAgent(domains_file=domains_file).run)
    pipeline_results["agents"]["scope_manager"] = {
        "ok": ok, "result": result, "elapsed_s": round(elapsed, 2)
    }
    if not ok:
        log.error("Scope manager failed — aborting pipeline")
        pipeline_results["success"] = False
        return pipeline_results

    # ── 2. Recon Agent ────────────────────────────────────────────────────────
    # Runs subfinder (passive subdomain discovery), httpx (live probe),
    # gau + waybackurls (URL corpus), katana (crawl), wafw00f (WAF detection).
    # Results are written to db/recon_cache.json for BugFinder to consume.
    # Pass --skip-recon to bypass this step when the cache is already populated.
    if skip_recon:
        log.info("━━━ Skipping: ReconAgent (--skip-recon) ━━━")
        pipeline_results["agents"]["recon_agent"] = {"ok": True, "result": {"skipped": True}, "elapsed_s": 0}
    else:
        ok, result, elapsed = run_agent("ReconAgent", ReconAgent(source_filter=source_filter).run)
        pipeline_results["agents"]["recon_agent"] = {
            "ok": ok, "result": result, "elapsed_s": round(elapsed, 2)
        }
        if not ok:
            log.warning("ReconAgent failed — continuing without recon data")

    # ── 3. Bug Finder ─────────────────────────────────────────────────────────
    finder = BugFinderAgent()
    if source_filter or start_from:
        from core.database import Target, get_session, get_engine

        def filtered_run():
            engine  = get_engine()
            session = get_session(engine)
            try:
                from core.database import init_db as _idb
                _idb()
                q = session.query(Target).filter_by(active=True)
                if source_filter:
                    q = q.filter_by(source=source_filter)
                targets = q.all()

                # --start-from: skip every target before the named domain
                if start_from:
                    start_lower = start_from.lstrip("*.").lower()
                    skip_idx = next(
                        (i for i, t in enumerate(targets) if t.domain.lstrip("*.").lower() == start_lower),
                        None,
                    )
                    if skip_idx is not None:
                        log.info("--start-from: resuming at %s (skipping %d targets)", start_from, skip_idx)
                        targets = targets[skip_idx:]
                    else:
                        log.warning("--start-from: domain %s not found in target list — scanning all", start_from)

                log.info("BugFinder: scanning %d targets", len(targets))
                total = 0
                for t in targets:
                    findings = finder.scan_target(t, session)
                    total   += len(findings)
                return {"targets_scanned": len(targets), "total_findings": total}
            finally:
                session.close()

        finder.run = filtered_run

    ok, result, elapsed = run_agent("BugFinder", finder.run)
    pipeline_results["agents"]["bug_finder"] = {
        "ok": ok, "result": result, "elapsed_s": round(elapsed, 2)
    }
    if not ok:
        log.warning("BugFinder failed — continuing with existing findings")

    # ── 4. Zero-Day Agent ─────────────────────────────────────────────────────
    # Runs anomaly-based (non-pattern) mutation probes alongside BugFinder.
    # Findings land in db with vuln_type="anomaly-unclassified", max confidence 60.
    # BugVerifier treats them the same as any other new finding.
    ok, result, elapsed = run_agent("ZeroDayAgent", ZeroDayAgent().run)
    pipeline_results["agents"]["zero_day_agent"] = {
        "ok": ok, "result": result, "elapsed_s": round(elapsed, 2)
    }
    if not ok:
        log.warning("ZeroDayAgent failed — continuing without zero-day findings")

    # ── 5. PentestAI Agent (tool-based scanning via hexstrike backend) ───────
    # Runs nuclei (CVE/misconfig templates), nikto (server misconfigs), and
    # gobuster (directory discovery) against every active target.
    # Requires hexstrike-ai backend running at http://localhost:8888.
    # Skips gracefully if backend is unavailable — does not fail the pipeline.
    ok, result, elapsed = run_agent("PentestAIAgent", PentestAIAgent().run)
    pipeline_results["agents"]["pentest_ai_agent"] = {
        "ok": ok, "result": result, "elapsed_s": round(elapsed, 2)
    }
    if not ok:
        log.warning("PentestAIAgent failed — continuing without tool-based findings")

    # ── 6. Bug Verifier (pattern + anomaly + tool-based findings) ────────────
    ok, result, elapsed = run_agent("BugVerifier", BugVerifierAgent().run)
    pipeline_results["agents"]["bug_verifier"] = {
        "ok": ok, "result": result, "elapsed_s": round(elapsed, 2)
    }

    # ── 7. Contact Finder ─────────────────────────────────────────────────────
    ok, result, elapsed = run_agent("ContactFinder", ContactFinderAgent().run)
    pipeline_results["agents"]["contact_finder"] = {
        "ok": ok, "result": result, "elapsed_s": round(elapsed, 2)
    }

    # ── 8. Reporter ───────────────────────────────────────────────────────────
    ok, result, elapsed = run_agent("Reporter", ReporterAgent().run)
    pipeline_results["agents"]["reporter"] = {
        "ok": ok, "result": result, "elapsed_s": round(elapsed, 2)
    }

    # ── 9. Intelligence Agent ─────────────────────────────────────────────────
    # Runs after Reporter so outcome counts are final for this pipeline run.
    # Feeds verified/FP outcomes into the LearningEngine and writes the
    # intelligence briefing to reports/YYYY-MM-DD/intelligence_briefing_*.md
    ok, result, elapsed = run_agent("IntelligenceAgent", IntelligenceAgent().run)
    pipeline_results["agents"]["intelligence_agent"] = {
        "ok": ok, "result": result, "elapsed_s": round(elapsed, 2)
    }
    if ok:
        log.info("Intelligence briefing: %s", result.get("briefing_path", "—"))

    # ── Summary ───────────────────────────────────────────────────────────────
    finished_at   = datetime.now(timezone.utc).replace(tzinfo=None)
    total_elapsed = (finished_at - started_at).total_seconds()
    pipeline_results["finished_at"]    = finished_at.isoformat()
    pipeline_results["total_elapsed_s"]= round(total_elapsed, 2)

    failed_agents = [k for k, v in pipeline_results["agents"].items() if not v["ok"]]
    if failed_agents:
        pipeline_results["success"] = False
        log.warning("Pipeline finished with failures in: %s", failed_agents)
    else:
        log.info("Pipeline completed successfully in %.1fs", total_elapsed)

    reporter_result = pipeline_results["agents"].get("reporter", {}).get("result", {})
    log.info("Results written to: %s", reporter_result.get("run_dir", "—"))

    log.info("═══════════════════════════════════════════")
    return pipeline_results


def _summarise_and_exit(pipeline_results: dict, interrupted: bool = False) -> None:
    finished_at   = datetime.now(timezone.utc).replace(tzinfo=None)
    started_str   = pipeline_results.get("started_at", "?")
    elapsed       = pipeline_results.get("total_elapsed_s", 0)
    agents_done   = list(pipeline_results.get("agents", {}).keys())

    log.info("═══════════════════════════════════════════")
    if interrupted:
        log.warning("Pipeline stopped by user (Ctrl+C)")
        log.warning("Agents completed before stop: %s", agents_done or "none")
    log.info("Partial results saved to database — run Reporter manually to generate reports")
    log.info("═══════════════════════════════════════════")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run the security scanning pipeline")
    parser.add_argument(
        "--source",
        choices=["owned", "bugbounty", "engagement", "custom"],
        default=None,
        help="Restrict scan to one target source type",
    )
    parser.add_argument(
        "--domains",
        metavar="FILE",
        default=None,
        help=(
            "Path to a plain-text file of domains to scan (one per line). "
            "Supports # comments and directives: "
            "'# program: <name>', '# header: Key: Value', '# source: <type>'. "
            "Example: python pipeline.py --domains domains.txt"
        ),
    )
    parser.add_argument(
        "--skip-recon",
        action="store_true",
        default=False,
        help=(
            "Skip the ReconAgent step and use the existing cache. "
            "Useful when restarting after a BugFinder interruption and the "
            "recon cache is still populated. "
            "Example: python pipeline.py --domains domains.txt --skip-recon"
        ),
    )
    parser.add_argument(
        "--start-from",
        metavar="DOMAIN",
        default=None,
        help=(
            "Resume BugFinder from a specific domain, skipping all targets "
            "that appear before it in the list. "
            "Example: python pipeline.py --domains domains.txt --skip-recon --start-from brianjoycecpa.com"
        ),
    )
    args = parser.parse_args()

    # Resolve domains file path relative to CWD
    domains_file = None
    if args.domains:
        domains_file = os.path.abspath(args.domains)
        if not os.path.exists(domains_file):
            print(f"[ERROR] Domains file not found: {domains_file}", file=sys.stderr)
            sys.exit(1)

    _results: dict = {"started_at": "", "agents": {}, "success": False}
    try:
        _results = run_pipeline(
            source_filter=args.source,
            domains_file=domains_file,
            skip_recon=args.skip_recon,
            start_from=args.start_from,
        )
        sys.exit(0 if _results["success"] else 1)
    except _Interrupted:
        _summarise_and_exit(_results, interrupted=True)
        sys.exit(130)  # standard exit code for Ctrl+C
    except KeyboardInterrupt:
        _summarise_and_exit(_results, interrupted=True)
        sys.exit(130)
