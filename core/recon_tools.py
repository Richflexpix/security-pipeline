"""
Recon Tools
===========
Thin subprocess wrappers for the security tools installed in the pentest-ai
environment.  Each wrapper tries the tool natively (Windows PATH) then via
WSL, and returns an empty result instead of raising on failure.

Tools covered (all installed in pentest-ai):
  subfinder    — passive subdomain discovery
  httpx        — HTTP probing & tech detection
  gau          — archive URL corpus (Common Crawl + Wayback)
  waybackurls  — Wayback Machine URL corpus
  katana       — active web crawler
  wafw00f      — WAF fingerprinting
  arjun        — hidden HTTP parameter discovery
  naabu        — fast port scanner
  gobuster     — directory brute-force
  dnsx         — DNS resolution + record enum
  evilwaf      — WAF bypass: Cloudflare origin-IP discovery + vulnerability scan
"""

import json
import os
import re
import subprocess
import sys
import tempfile
import time
from typing import Optional

from core.logger import get_logger

log = get_logger("recon_tools")

# ── internal helpers ──────────────────────────────────────────────────────────

def _run(cmd: list[str], stdin: str = None, timeout: int = 120) -> str:
    """Run cmd natively, then via WSL.  Returns stdout or empty string."""
    for prefix in ([], ["wsl"]):
        full = prefix + cmd
        try:
            r = subprocess.run(
                full,
                input=stdin,
                capture_output=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
            )
            stdout = r.stdout or ""
            if r.returncode == 0 or stdout.strip():
                return stdout
        except FileNotFoundError:
            continue
        except subprocess.TimeoutExpired:
            log.warning("Timeout running: %s", " ".join(full))
            return ""
        except Exception as exc:
            log.debug("Error running %s: %s", " ".join(full), exc)
            return ""
    return ""


def _wsl_path(windows_path: str) -> str:
    """Convert Windows path to WSL path for use in wsl commands."""
    # e.g. C:\Users\... → /mnt/c/Users/...
    p = windows_path.replace("\\", "/")
    if len(p) > 1 and p[1] == ":":
        p = "/mnt/" + p[0].lower() + p[2:]
    return p


# ── public tool wrappers ───────────────────────────────────────────────────────

def subfinder(domain: str, extra_headers: dict = None) -> list[str]:
    """Passive subdomain enumeration.  Returns list of discovered subdomains."""
    cmd = ["subfinder", "-d", domain, "-silent", "-all"]
    out = _run(cmd, timeout=120)
    results = [line.strip() for line in out.splitlines() if line.strip()]
    log.info("subfinder %s: %d subdomains", domain, len(results))
    return results


def httpx_probe(domains: list[str], extra_headers: dict = None) -> list[dict]:
    """
    Probe a list of domains/URLs.  Returns a list of dicts with keys:
      url, status_code, title, tech, content_length, webserver
    """
    if not domains:
        return []
    header_args = []
    for k, v in (extra_headers or {}).items():
        header_args += ["-H", f"{k}: {v}"]

    cmd = (
        ["httpx", "-silent", "-json",
         "-title", "-tech-detect", "-status-code",
         "-content-length", "-web-server",
         "-timeout", "10", "-retries", "1"]
        + header_args
    )
    out = _run(cmd, stdin="\n".join(domains), timeout=180)
    results = []
    for line in out.splitlines():
        try:
            results.append(json.loads(line))
        except Exception:
            pass
    log.info("httpx: %d live hosts from %d probed", len(results), len(domains))
    return results


def gau(domain: str) -> list[str]:
    """Get All URLs from Common Crawl + Wayback Machine archives."""
    cmd = ["gau", "--subs", "--threads", "5", domain]
    out = _run(cmd, timeout=180)
    urls = [u.strip() for u in out.splitlines() if u.strip().startswith("http")]
    log.info("gau %s: %d URLs", domain, len(urls))
    return urls


def waybackurls(domain: str) -> list[str]:
    """Fetch historical URLs from the Wayback Machine."""
    cmd = ["waybackurls", domain]
    out = _run(cmd, timeout=120)
    urls = [u.strip() for u in out.splitlines() if u.strip().startswith("http")]
    log.info("waybackurls %s: %d URLs", domain, len(urls))
    return urls


def katana(url: str, depth: int = 2, max_urls: int = 500,
           extra_headers: dict = None) -> list[str]:
    """
    Active web crawl.  Returns discovered endpoint URLs.
    Caps at max_urls to avoid runaway crawls on large sites.
    """
    header_args = []
    for k, v in (extra_headers or {}).items():
        header_args += ["-H", f"{k}: {v}"]

    cmd = (
        ["katana", "-u", url,
         "-d", str(depth),
         "-silent", "-jc",            # JavaScript crawling
         "-ef", "png,jpg,gif,svg,css,woff,woff2,ttf,ico",   # skip binary assets
         "-c", "5",                   # 5 concurrent crawlers
         "-timeout", "10"]
        + header_args
    )
    out = _run(cmd, timeout=300)
    urls = list({u.strip() for u in out.splitlines() if u.strip().startswith("http")})
    if len(urls) > max_urls:
        urls = urls[:max_urls]
    log.info("katana %s: %d endpoints (capped at %d)", url, len(urls), max_urls)
    return urls


def wafw00f(url: str) -> dict:
    """
    WAF fingerprinting.  Returns dict with keys:
      detected (bool), waf_name (str or None)
    """
    cmd = ["wafw00f", url, "-a"]
    out = _run(cmd, timeout=60)
    result = {"detected": False, "waf_name": None}
    for line in out.splitlines():
        line = line.strip()
        if "is behind" in line.lower() or "is protected by" in line.lower():
            result["detected"] = True
            # Extract WAF name: "The site ... is behind <WAF>"
            parts = line.split("is behind")
            if len(parts) > 1:
                result["waf_name"] = parts[1].strip().rstrip("!. ").strip("'")
        elif "no waf detected" in line.lower():
            result["detected"] = False
    log.info("wafw00f %s: detected=%s name=%s", url, result["detected"], result["waf_name"])
    return result


def arjun(url: str, extra_headers: dict = None) -> list[str]:
    """
    Hidden HTTP parameter discovery.  Returns list of discovered parameter names.
    Uses a temp file for JSON output (arjun doesn't support stdout JSON cleanly).
    """
    header_args = []
    for k, v in (extra_headers or {}).items():
        header_args += ["-H", f"{k}: {v}"]

    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tf:
        tmp = tf.name

    cmd = (
        ["arjun", "-u", url, "--stable", "-oJ", tmp, "-q"]
        + header_args
    )
    _run(cmd, timeout=120)
    params = []
    try:
        with open(tmp) as fh:
            data = json.load(fh)
        # arjun JSON: { "url": { "params": [...] } } or { "params": [...] }
        if isinstance(data, dict):
            for v in data.values():
                if isinstance(v, dict) and "params" in v:
                    params = v["params"]
                    break
            if not params and "params" in data:
                params = data["params"]
    except Exception:
        pass
    finally:
        try:
            os.unlink(tmp)
        except Exception:
            pass
    log.info("arjun %s: %d params", url, len(params))
    return params


def naabu(host: str) -> list[int]:
    """Fast port scan.  Returns list of open port numbers."""
    cmd = ["naabu", "-host", host, "-silent", "-json",
           "-top-ports", "1000", "-timeout", "5"]
    out = _run(cmd, timeout=120)
    ports = []
    for line in out.splitlines():
        try:
            obj = json.loads(line)
            p = obj.get("port")
            if p:
                ports.append(int(p))
        except Exception:
            pass
    log.info("naabu %s: %d open ports", host, len(ports))
    return sorted(ports)


def dnsx(domain: str) -> dict:
    """
    DNS record enumeration.  Returns dict with record types as keys.
    """
    cmd = ["dnsx", "-d", domain, "-silent", "-json",
           "-a", "-aaaa", "-cname", "-mx", "-txt", "-resp"]
    out = _run(cmd, timeout=60)
    records: dict = {}
    for line in out.splitlines():
        try:
            obj = json.loads(line)
            for rtype in ("a", "aaaa", "cname", "mx", "txt"):
                vals = obj.get(rtype, [])
                if vals:
                    records.setdefault(rtype, []).extend(vals)
        except Exception:
            pass
    return records


def filter_urls_with_params(urls: list[str]) -> list[str]:
    """Return only URLs that contain query parameters (injection candidates)."""
    from urllib.parse import urlparse, parse_qs
    out = []
    for u in urls:
        try:
            qs = parse_qs(urlparse(u).query)
            if qs:
                out.append(u)
        except Exception:
            pass
    return out


def dedupe_urls(urls: list[str], max_per_param_name: int = 3) -> list[str]:
    """
    Deduplicate URLs, keeping at most max_per_param_name examples per
    unique (path, param-name) pair.  Prevents 10 000 identical fuzzing targets.
    """
    from urllib.parse import urlparse, parse_qs
    seen: dict = {}
    out = []
    for u in urls:
        try:
            p = urlparse(u)
            params = frozenset(parse_qs(p.query).keys())
            key = (p.netloc, p.path, params)
            if seen.get(key, 0) < max_per_param_name:
                seen[key] = seen.get(key, 0) + 1
                out.append(u)
        except Exception:
            out.append(u)
    return out


# ── evilwaf WAF bypass ─────────────────────────────────────────────────────────

_EVILWAF_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "tools", "evilwaf",
)
_EVILWAF_SCRIPT = os.path.join(_EVILWAF_DIR, "evilwaf.py")
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _run_evilwaf(args: list[str], timeout: int = 180) -> str:
    """Run evilwaf.py inside the pipeline venv.  Returns stdout or empty string."""
    if not os.path.exists(_EVILWAF_SCRIPT):
        log.warning("evilwaf not found at %s — skipping", _EVILWAF_SCRIPT)
        return ""
    cmd = [sys.executable, _EVILWAF_SCRIPT] + args
    try:
        r = subprocess.run(
            cmd,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            cwd=_EVILWAF_DIR,
        )
        return (r.stdout or "") + (r.stderr or "")
    except subprocess.TimeoutExpired:
        log.warning("evilwaf timed out after %ds for: %s", timeout, args)
        return ""
    except Exception as exc:
        log.debug("evilwaf error: %s", exc)
        return ""


def evilwaf_origin_hunt(url: str) -> list[str]:
    """
    Run evilwaf --auto-hunt to discover the real origin IP(s) behind a WAF
    (primarily Cloudflare).  Returns a list of candidate IP strings.
    The caller should verify each IP still serves the target before using it.
    """
    log.info("evilwaf origin-hunt: %s", url)
    out = _run_evilwaf(["-t", url, "--auto-hunt", "--no-tui"], timeout=120)
    ips = list(dict.fromkeys(_IP_RE.findall(out)))
    # Filter private/loopback/reserved ranges — we only want routable IPs
    public = [
        ip for ip in ips
        if not (
            ip.startswith("127.") or ip.startswith("10.") or
            ip.startswith("192.168.") or ip == "0.0.0.0" or
            ip.startswith("169.254.")
        )
    ]
    log.info("evilwaf origin-hunt %s: %d candidate origin IPs — %s", url, len(public), public)
    return public


def evilwaf_waf_scan(url: str) -> dict:
    """
    Run evilwaf --scan-only to perform multi-layer WAF vulnerability analysis.
    Returns a dict with keys:
      raw_output (str), confidence_scores (dict layer→score), bypass_hints (list[str])
    """
    log.info("evilwaf waf-scan: %s", url)
    with tempfile.TemporaryDirectory() as scan_dir:
        out = _run_evilwaf(
            ["-t", url, "--scan-only", "--no-tui", "--scan-output", scan_dir],
            timeout=180,
        )
        # Parse confidence scores from lines like: "[Layer 3] confidence: 72%"
        scores: dict[str, int] = {}
        for m in re.finditer(r"\[Layer\s*(\d+)\].*?confidence[:\s]+(\d+)", out, re.IGNORECASE):
            scores[f"layer_{m.group(1)}"] = int(m.group(2))

        # Collect bypass hints — lines mentioning "bypass", "origin", "header"
        hints = [
            line.strip() for line in out.splitlines()
            if any(kw in line.lower() for kw in ("bypass", "origin ip", "x-forwarded", "cf-connecting"))
            and line.strip()
        ][:20]

        # Pull any JSON output files evilwaf wrote to scan_dir
        json_data: dict = {}
        try:
            for fname in os.listdir(scan_dir):
                if fname.endswith(".json"):
                    with open(os.path.join(scan_dir, fname)) as fh:
                        json_data[fname] = json.load(fh)
        except Exception:
            pass

    result = {
        "raw_output":        out[:4000],
        "confidence_scores": scores,
        "bypass_hints":      hints,
        "scan_json":         json_data,
    }
    log.info("evilwaf waf-scan %s: %d layers scored, %d bypass hints", url, len(scores), len(hints))
    return result


# ── certificate transparency (crt.sh) ────────────────────────────────────────

def crtsh(domain: str, timeout: int = 30) -> list[str]:
    """
    Certificate Transparency subdomain lookup via crt.sh (no API key required).
    Returns a sorted deduplicated list of subdomains. Fails open on error.
    """
    import requests as _req
    try:
        resp = _req.get(
            f"https://crt.sh/?q=%.{domain}&output=json",
            timeout=timeout,
            headers={"Accept": "application/json"},
        )
        if resp.status_code != 200:
            return []
        subs: set[str] = set()
        for entry in resp.json():
            for name in (entry.get("name_value", "") or "").splitlines():
                name = name.strip().lower().lstrip("*.")
                if name and domain in name and " " not in name:
                    subs.add(name)
        result = sorted(subs)
        log.info("crt.sh %s: %d subdomains", domain, len(result))
        return result
    except Exception as exc:
        log.debug("crt.sh %s: %s", domain, exc)
        return []


# ── URL normalization and extraction ─────────────────────────────────────────

_TRACKING_PARAMS: frozenset = frozenset([
    "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content",
    "utm_id", "utm_reader", "utm_name", "utm_place", "utm_cid",
    "fbclid", "gclid", "dclid", "gbraid", "wbraid",
    "mc_cid", "mc_eid", "_hsenc", "_hsmi", "hsctatracking",
    "mkt_tok", "igshid", "s_kwcid", "ef_id", "ncid", "ref",
])


def normalize_urls(urls: list[str]) -> list[str]:
    """
    Strip tracking query parameters and deduplicate.
    Preserves numeric path segments (IDOR surface) — only removes known analytics params.
    """
    from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
    seen: set[str] = set()
    out: list[str] = []
    for u in urls:
        try:
            p   = urlparse(u)
            qs  = {k: v for k, v in parse_qs(p.query, keep_blank_values=True).items()
                   if k.lower() not in _TRACKING_PARAMS}
            norm = urlunparse(p._replace(query=urlencode(qs, doseq=True)))
            if norm not in seen:
                seen.add(norm)
                out.append(norm)
        except Exception:
            if u not in seen:
                seen.add(u)
                out.append(u)
    return out


def extract_param_names(urls: list[str]) -> list[str]:
    """Return sorted unique query parameter names across a URL list."""
    from urllib.parse import urlparse, parse_qs
    names: set[str] = set()
    for u in urls:
        try:
            names.update(parse_qs(urlparse(u).query).keys())
        except Exception:
            pass
    return sorted(names)


def extract_js_files(urls: list[str]) -> list[str]:
    """Return deduplicated URLs pointing to JavaScript source files."""
    seen: set[str] = set()
    out: list[str] = []
    for u in urls:
        base = u.split("?")[0].rstrip("/")
        if base.endswith(".js") and u not in seen:
            seen.add(u)
            out.append(u)
    return out
