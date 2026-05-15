"""
Scheduler
=========
Runs the pipeline every 24 hours using APScheduler (pure Python — no cron
daemon required).  Keeps itself alive and logs each run's outcome.

Usage:
    python scheduler.py                    # daily at 02:00 UTC
    python scheduler.py --hour 6           # daily at 06:00 UTC
    python scheduler.py --run-now          # run immediately then schedule
    python scheduler.py --interval-hours 6 # every 6 hours instead of daily

The scheduler writes a heartbeat to logs/scheduler.pid so you can monitor it.

On Windows: run as a background service with NSSM or just:
    pythonw scheduler.py
On Linux/macOS: use systemd or screen/tmux.
"""

import argparse
import os
import signal
import sys
import time
from datetime import datetime, timezone

from dotenv import load_dotenv
load_dotenv(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env"))

from apscheduler.schedulers.blocking import BlockingScheduler
from apscheduler.triggers.cron import CronTrigger
from apscheduler.triggers.interval import IntervalTrigger
from apscheduler.events import EVENT_JOB_ERROR, EVENT_JOB_EXECUTED

from core.logger import get_logger
from pipeline import run_pipeline

log = get_logger("scheduler")

_BASE    = os.path.dirname(os.path.abspath(__file__))
_PID_FILE= os.path.join(_BASE, "logs", "scheduler.pid")


# ── APScheduler event listeners ───────────────────────────────────────────────

def on_job_executed(event):
    if event.retval:
        ok    = event.retval.get("success", False)
        secs  = event.retval.get("total_elapsed_s", 0)
        rdir  = event.retval.get("agents", {}).get("reporter", {}).get("result", {}).get("run_dir", "—")
        if ok:
            log.info("Scheduled run succeeded in %.0fs — report: %s", secs, rdir)
        else:
            failed = [k for k, v in event.retval.get("agents", {}).items() if not v.get("ok")]
            log.warning("Scheduled run had failures: %s", failed)


def on_job_error(event):
    log.error("Scheduled job raised an exception: %s", event.exception)


# ── pipeline wrapper (catches all exceptions so scheduler keeps running) ──────

def scheduled_run():
    log.info("Scheduled pipeline triggered at %s UTC", datetime.now(timezone.utc).replace(tzinfo=None).isoformat())
    try:
        return run_pipeline()
    except Exception as exc:
        log.error("Pipeline crashed: %s", exc, exc_info=True)
        return {"success": False, "error": str(exc)}


# ── PID file ──────────────────────────────────────────────────────────────────

def _write_pid():
    os.makedirs(os.path.dirname(_PID_FILE), exist_ok=True)
    with open(_PID_FILE, "w") as fh:
        fh.write(str(os.getpid()))
    log.debug("PID %d written to %s", os.getpid(), _PID_FILE)


def _cleanup_pid(*_):
    if os.path.exists(_PID_FILE):
        os.unlink(_PID_FILE)
    sys.exit(0)


# ── main ──────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="Security pipeline scheduler")
    parser.add_argument("--hour",           type=int, default=2,   help="UTC hour for daily run (default: 2)")
    parser.add_argument("--minute",         type=int, default=0,   help="UTC minute (default: 0)")
    parser.add_argument("--interval-hours", type=int, default=None, help="Run every N hours instead of daily")
    parser.add_argument("--run-now",        action="store_true",    help="Fire immediately then schedule")
    args = parser.parse_args()

    _write_pid()
    signal.signal(signal.SIGINT,  _cleanup_pid)
    signal.signal(signal.SIGTERM, _cleanup_pid)

    scheduler = BlockingScheduler(timezone="UTC")
    scheduler.add_listener(on_job_executed, EVENT_JOB_EXECUTED)
    scheduler.add_listener(on_job_error,    EVENT_JOB_ERROR)

    if args.interval_hours:
        trigger = IntervalTrigger(hours=args.interval_hours)
        log.info("Scheduling pipeline every %d hour(s)", args.interval_hours)
    else:
        trigger = CronTrigger(hour=args.hour, minute=args.minute)
        log.info("Scheduling pipeline daily at %02d:%02d UTC", args.hour, args.minute)

    scheduler.add_job(
        scheduled_run,
        trigger=trigger,
        id="security_pipeline",
        name="Security Pipeline",
        max_instances=1,          # never run overlapping scans
        coalesce=True,            # if missed, run once not many times
        misfire_grace_time=3600,  # allow 1-hour late start
    )

    if args.run_now:
        log.info("--run-now: firing pipeline immediately")
        scheduled_run()

    log.info("Scheduler running — press Ctrl+C to stop")
    try:
        scheduler.start()
    except (KeyboardInterrupt, SystemExit):
        log.info("Scheduler stopped")
        _cleanup_pid()


if __name__ == "__main__":
    main()
