"""
HexStrike REST API Client
=========================
Thin HTTP wrapper around the hexstrike-ai backend that runs at
http://localhost:8888.  Returns {} on network/HTTP errors so callers
can gracefully skip rather than crash.

The hexstrike server must be running before the pipeline starts.
Start it with:
    cd C:/Users/Administrator/Downloads/MCP/hexstrike-ai
    hexstrike-env/Scripts/python.exe hexstrike_server.py
"""

import requests
from core.logger import get_logger

log = get_logger("hexstrike_client")

_BASE    = "http://localhost:8888"
_TIMEOUT = 300   # seconds — nuclei scans can be slow


def _post(endpoint: str, payload: dict) -> dict:
    try:
        r = requests.post(f"{_BASE}/{endpoint}", json=payload, timeout=_TIMEOUT)
        r.raise_for_status()
        return r.json()
    except requests.exceptions.ConnectionError:
        log.warning("HexStrike backend not reachable at %s", _BASE)
        return {}
    except Exception as exc:
        log.warning("HexStrike %s failed: %s", endpoint, exc)
        return {}


def _get(endpoint: str) -> dict:
    try:
        r = requests.get(f"{_BASE}/{endpoint}", timeout=10)
        r.raise_for_status()
        return r.json()
    except Exception:
        return {}


# ── health ────────────────────────────────────────────────────────────────────

def is_available() -> bool:
    """Return True if the hexstrike backend is up and responding."""
    try:
        r = requests.get(f"{_BASE}/ping", timeout=5)
        return r.ok
    except Exception:
        return False


# ── tool wrappers ─────────────────────────────────────────────────────────────

def nuclei_scan(
    target: str,
    severity: str = "medium,high,critical",
    tags: str = "cve,misconfig,exposure,default-login,takeover",
) -> dict:
    """
    Run nuclei against target.
    Returns hexstrike response dict with key 'stdout' containing raw JSON-lines output.
    Pass -json so each finding is a parseable JSON object on its own line.
    """
    return _post("api/tools/nuclei", {
        "target":          target,
        "severity":        severity,
        "tags":            tags,
        "additional_args": "-json -silent -no-color -rate-limit 5 -timeout 10",
    })


def nikto_scan(target: str) -> dict:
    """
    Run nikto against target.
    Returns hexstrike response dict with key 'stdout' containing text output.
    """
    return _post("api/tools/nikto", {
        "target":          target,
        "additional_args": "-ask no -nointeractive",
    })


def gobuster_dir(
    target: str,
    wordlist: str = "/usr/share/wordlists/dirb/common.txt",
) -> dict:
    """
    Run gobuster directory brute-force against target.
    Returns hexstrike response dict with key 'stdout' containing path lines.
    """
    return _post("api/tools/gobuster", {
        "url":             target,
        "mode":            "dir",
        "wordlist":        wordlist,
        "match_codes":     "200,204,301,302,307,401,403,405",
        "additional_args": "-q --no-progress -t 10",
    })


def nuclei_scan_url(
    url: str,
    severity: str = "medium,high,critical",
    tags: str = "xss,sqli,ssrf,lfi,rce,idor",
) -> dict:
    """
    Nuclei scan targeted at a specific URL (for param-based vuln detection).
    Uses web-based tags most relevant for bug bounty param testing.
    """
    return _post("api/tools/nuclei", {
        "target":          url,
        "severity":        severity,
        "tags":            tags,
        "additional_args": "-json -silent -no-color -rate-limit 3 -timeout 10",
    })
