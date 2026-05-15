"""
Thin wrappers around optional external tools (nuclei, nmap, httpx-cli).
Each function returns [] if the tool is not installed — the pipeline degrades
gracefully rather than crashing.
"""

import json
import shutil
import subprocess
import tempfile
import os
from typing import Any
from core.logger import get_logger

log = get_logger("tools")

_TIMEOUT = 120  # seconds per tool invocation


def _run(cmd: list[str], parse_json_lines: bool = False) -> list[dict]:
    """Run a subprocess and return parsed output or []."""
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=_TIMEOUT,
        )
        stdout = result.stdout or ""
        if result.returncode != 0 and not stdout.strip():
            log.warning("Tool %s exited %d: %s", cmd[0], result.returncode, (result.stderr or "")[:300])
            return []
        if parse_json_lines:
            rows = []
            for line in stdout.splitlines():
                line = line.strip()
                if line:
                    try:
                        rows.append(json.loads(line))
                    except json.JSONDecodeError:
                        pass
            return rows
        return [{"raw": stdout}]
    except FileNotFoundError:
        log.debug("Tool not found: %s (skipping)", cmd[0])
        return []
    except subprocess.TimeoutExpired:
        log.warning("Tool %s timed out after %ds", cmd[0], _TIMEOUT)
        return []
    except Exception as exc:
        log.error("Tool %s error: %s", cmd[0], exc)
        return []


def nuclei_scan(target: str, severity: str = "medium,high,critical") -> list[dict]:
    """
    Run nuclei against a target.  Requires nuclei in PATH.
    Returns list of finding dicts parsed from JSONL output.
    """
    if not shutil.which("nuclei"):
        return []

    with tempfile.NamedTemporaryFile(suffix=".txt", delete=False, mode="w") as tf:
        tf.write(target + "\n")
        tmp = tf.name

    try:
        cmd = [
            "nuclei",
            "-l", tmp,
            "-severity", severity,
            "-json",
            "-silent",
            "-rate-limit", "10",
            "-bulk-size", "5",
            "-timeout", "10",
            "-retries", "1",
            "-no-color",
        ]
        rows = _run(cmd, parse_json_lines=True)
        log.info("nuclei: %d findings for %s", len(rows), target)
        return rows
    finally:
        os.unlink(tmp)


def nmap_scan(host: str, ports: str = "80,443,8080,8443,8888") -> list[dict]:
    """Run nmap service scan. Requires nmap in PATH."""
    if not shutil.which("nmap"):
        return []

    cmd = [
        "nmap", "-sV", "--open",
        "-p", ports,
        "--script", "http-headers,ssl-cert",
        "-oN", "-",
        host,
    ]
    result = _run(cmd)
    return result  # raw text — caller parses as needed


def httpx_scan(target: str) -> list[dict]:
    """
    Run projectdiscovery/httpx for quick HTTP fingerprinting.
    Returns list of JSON objects (one per URL).
    """
    if not shutil.which("httpx"):
        return []

    cmd = [
        "httpx",
        "-u", target,
        "-json",
        "-silent",
        "-follow-redirects",
        "-status-code",
        "-title",
        "-tech-detect",
        "-timeout", "10",
    ]
    rows = _run(cmd, parse_json_lines=True)
    log.info("httpx: %d results for %s", len(rows), target)
    return rows


def nuclei_finding_to_dict(row: dict) -> dict[str, Any]:
    """Normalise a raw nuclei JSONL row into pipeline Finding fields."""
    sev_map = {
        "critical": "CRITICAL",
        "high":     "HIGH",
        "medium":   "MEDIUM",
        "low":      "LOW",
        "info":     "INFO",
    }
    info = row.get("info", {})
    return {
        "vuln_type":   info.get("tags", ["unknown"])[0] if info.get("tags") else "unknown",
        "severity":    sev_map.get(info.get("severity", "info").lower(), "INFO"),
        "title":       info.get("name", "nuclei finding"),
        "description": info.get("description", ""),
        "remediation": info.get("remediation", ""),
        "url":         row.get("matched-at", row.get("host", "")),
        "evidence":    json.dumps({
            "template":  row.get("template-id", ""),
            "matcher":   row.get("matcher-name", ""),
            "extracted": row.get("extracted-results", []),
        }),
        "cvss_score":  float(info.get("classification", {}).get("cvss-score", 0) or 0),
        "confidence":  85,
    }
