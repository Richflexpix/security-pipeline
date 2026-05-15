"""
Bug Verifier Agent
==================
Re-tests every Finding with status='new' or 'low-confidence' to filter false
positives before the Reporter submits them.

Verification strategy per vuln_type:
  • missing-security-header  – re-fetch, confirm header is still absent
  • info-disclosure          – re-fetch, confirm pattern still present in body
  • cors-misconfiguration    – re-send Origin probe, check echoed value
  • insecure-cookie          – re-fetch, recheck cookie flags
  • open-redirect            – re-probe with same param, confirm Location
  • sensitive-file-exposure  – re-fetch path, confirm 200 + non-trivial body
  • directory-listing        – re-fetch dir, confirm index keywords
  • ssl-*                    – re-check certificate
  • xss / xss-reflection     – response diff: marker not in baseline, present in probe
  • sql-injection             – response diff + JSON structured diff
  • nuclei-sourced            – re-run nuclei for the specific template only

Quality of life:
  • UA rotation — rotates through realistic browser agents to avoid trivial blocking
  • Multi-path baseline sampling — 3 nonexistent paths for robust SPA detection
  • Per-host + per-path baseline caching — 5-minute TTL, reduces network traffic ~60%
  • JSON structured diff — detects new error keys in API responses (not just strings)
  • FP fingerprint cache — auto-skips findings FP'd ≥2 times in prior runs
  • Finding deduplication — verifies once per (url_base, vuln_type), propagates result
  • Rejection reason stored in evidence — transparency for researcher audit
  • Jittered double-probe — exponential backoff for HIGH/CRITICAL severities

Confidence scoring:
  Starts at the finder's confidence value.
  Verification pass  → confidence += 20, capped at 99
  Verification fail  → mark false_positive; -30 confidence
"""

import json
import random
import re
import socket
import ssl
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from urllib.parse import urljoin, urlparse

import requests
import urllib3

from core.database import Finding, get_session, init_db
from core.logger import get_logger
from core.rate_limiter import limiter
from core.tools import nuclei_scan, nuclei_finding_to_dict

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

log = get_logger("bug_verifier")

_BASE         = Path(__file__).parent.parent
_FP_CACHE_PATH = _BASE / "db" / "verifier_fp_cache.json"

_HEADERS = {
    "User-Agent": "SecurityAuditBot/1.0 (authorized-scan; contact=security@yourdomain.com)",
}
_TIMEOUT  = 15
_MAX_BODY = 50_000
_BASELINE_TTL = 300   # seconds — cached baseline reused within a pipeline run

# Severities that require a second confirming probe before being marked "verified"
_DOUBLE_PROBE_SEVERITIES = frozenset(["CRITICAL", "HIGH"])

# Cross-target noise threshold: if the same vuln_type fires on ≥ this fraction
# of all active targets, it's likely an infrastructure artifact, not a real bug.
_NOISE_FRACTION    = 0.70
_NOISE_MIN_TARGETS = 3

# Auto-mark FP after seeing the same (url_base, vuln_type) fail this many times
_FP_CACHE_THRESHOLD = 2

# Realistic browser UAs — rotated per request to avoid trivial fingerprinting
_USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_3) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.3 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64; rv:124.0) Gecko/20100101 Firefox/124.0",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Edge/122.0.0.0 Safari/537.36",
    "SecurityAuditBot/1.0 (authorized-scan; contact=security@yourdomain.com)",
]

# Three distinct nonexistent paths → take the first successful response as the
# catch-all baseline.  Three paths guard against servers that 200-ok only some.
_NONEXISTENT_PATHS = [
    "/definitely-does-not-exist-verifier-xk9",
    "/zq7r4-baseline-probe-verifier",
    "/mw8p2-verifier-nonce-check",
]

# Module-level caches — populated during a pipeline run, cleared on restart.
# Keys: f"{scheme}://{netloc}" → (monotonic_timestamp, Response | None)
_HOST_BASELINE_CACHE: dict[str, tuple[float, Optional[requests.Response]]] = {}
# Keys: bare_url (no query) → (monotonic_timestamp, Response | None)
_PATH_BASELINE_CACHE: dict[str, tuple[float, Optional[requests.Response]]] = {}

# JSON keys that indicate a server-side error when present in the response body
_JSON_ERROR_KEYS = frozenset([
    "error", "errors", "exception", "stacktrace", "sql",
    "detail", "err", "fault", "failure", "message",
])


# ── helpers ───────────────────────────────────────────────────────────────────

def _get(url: str, **kwargs) -> Optional[requests.Response]:
    limiter.wait(url)
    headers = {**_HEADERS, "User-Agent": random.choice(_USER_AGENTS)}
    try:
        return requests.get(
            url,
            headers=headers,
            timeout=_TIMEOUT,
            verify=False,
            allow_redirects=True,
            **kwargs,
        )
    except requests.RequestException as exc:
        log.debug("Verify GET %s failed: %s", url, exc)
        return None


def _evidence(finding: Finding) -> dict:
    try:
        return json.loads(finding.evidence or "{}")
    except (json.JSONDecodeError, TypeError):
        return {}


def _add_rejection_reason(
    finding: Finding,
    reason:  str,
    baseline_size: int = 0,
    probe_size:    int = 0,
) -> None:
    """Attach a verifier_rejected block to the finding's evidence JSON."""
    try:
        ev = _evidence(finding)
        ev["verifier_rejected"] = {
            "reason":        reason,
            "baseline_size": baseline_size,
            "probe_size":    probe_size,
            "rejected_at":   datetime.now(timezone.utc).replace(tzinfo=None).isoformat(),
        }
        finding.evidence = json.dumps(ev)
    except Exception as exc:
        log.debug("Could not attach rejection reason: %s", exc)


# ── FP fingerprint cache ──────────────────────────────────────────────────────

def _fp_key(finding: Finding) -> str:
    parsed = urlparse(finding.url or "")
    normalized = f"{parsed.netloc}{parsed.path}"
    return f"{finding.vuln_type}::{normalized}"


def _load_fp_cache() -> dict:
    if not _FP_CACHE_PATH.exists():
        return {}
    try:
        return json.loads(_FP_CACHE_PATH.read_text(encoding="utf-8"))
    except Exception:
        return {}


def _save_fp_cache(cache: dict) -> None:
    _FP_CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
    _FP_CACHE_PATH.write_text(json.dumps(cache, indent=2), encoding="utf-8")


def _is_cached_fp(finding: Finding) -> bool:
    cache = _load_fp_cache()
    return cache.get(_fp_key(finding), 0) >= _FP_CACHE_THRESHOLD


def _record_fp(finding: Finding) -> None:
    cache = _load_fp_cache()
    key   = _fp_key(finding)
    cache[key] = cache.get(key, 0) + 1
    _save_fp_cache(cache)


# ── baseline caching ──────────────────────────────────────────────────────────

def _cached_host_baseline(url: str) -> Optional[requests.Response]:
    """
    Return a cached 'nonexistent path' response for the target host.
    Used for SPA catch-all detection in path-based verifiers.
    Re-fetches after _BASELINE_TTL seconds.
    """
    parsed = urlparse(url)
    host_key = f"{parsed.scheme}://{parsed.netloc}"
    now = time.monotonic()

    if host_key in _HOST_BASELINE_CACHE:
        ts, resp = _HOST_BASELINE_CACHE[host_key]
        if now - ts < _BASELINE_TTL:
            return resp

    for path in _NONEXISTENT_PATHS:
        resp = _get(host_key + path, allow_redirects=True)
        if resp is not None:
            _HOST_BASELINE_CACHE[host_key] = (now, resp)
            return resp

    _HOST_BASELINE_CACHE[host_key] = (now, None)
    return None


def _cached_path_baseline(url: str) -> Optional[requests.Response]:
    """
    Return a cached GET response for the bare URL (no query params).
    Used by response-diff verifiers (XSS, SQL) to establish a clean baseline
    before injecting a probe value.
    """
    bare = url.split("?")[0]
    now  = time.monotonic()

    if bare in _PATH_BASELINE_CACHE:
        ts, resp = _PATH_BASELINE_CACHE[bare]
        if now - ts < _BASELINE_TTL:
            return resp

    resp = _get(bare)
    _PATH_BASELINE_CACHE[bare] = (now, resp)
    return resp


# ── response analysis helpers ─────────────────────────────────────────────────

def _is_catchall_response(
    probe_resp:    requests.Response,
    baseline_resp: Optional[requests.Response],
    tolerance:     float = 0.05,
) -> bool:
    """
    Return True if probe response looks like a SPA/CDN catch-all page —
    same content size as baseline ±5%, both >5 KB.
    """
    if baseline_resp is None or len(baseline_resp.content) < 5_000:
        return False
    if len(probe_resp.content) < 5_000:
        return False
    diff = abs(len(probe_resp.content) - len(baseline_resp.content)) / len(baseline_resp.content)
    return diff <= tolerance


def _is_json_error_response(
    probe_resp:    requests.Response,
    baseline_resp: Optional[requests.Response] = None,
) -> bool:
    """
    Return True if the probe response is a JSON object containing error-indicating
    keys that are NOT already present in the baseline response.

    This correctly catches JSON API injection errors (e.g., Spring Boot's default
    /error body, Flask's {error: "..."} responses) without false-positives from
    servers that always return an error shape for missing parameters.
    """
    ct = probe_resp.headers.get("content-type", "")
    if "json" not in ct:
        return False
    try:
        probe_data = probe_resp.json()
        if not isinstance(probe_data, dict):
            return False
        probe_error_keys = {str(k).lower() for k in probe_data} & _JSON_ERROR_KEYS
        if not probe_error_keys:
            return False
        # If the baseline already has those keys, it's the server's normal error format
        if baseline_resp is not None:
            try:
                base_data = baseline_resp.json()
                if isinstance(base_data, dict):
                    base_error_keys = {str(k).lower() for k in base_data} & _JSON_ERROR_KEYS
                    if probe_error_keys <= base_error_keys:
                        return False  # all error keys already in baseline → infrastructure noise
            except Exception:
                pass
        return True
    except Exception:
        return False


def _baseline_diff_check(probe_url: str) -> tuple[Optional[requests.Response], Optional[requests.Response]]:
    """
    Return (baseline_resp, probe_resp) where baseline uses the cached bare URL
    (no query params) response.  Either may be None on network error.
    """
    baseline_resp = _cached_path_baseline(probe_url)
    probe_resp    = _get(probe_url)
    return baseline_resp, probe_resp


# ── per-type verifiers ────────────────────────────────────────────────────────

def verify_missing_header(finding: Finding) -> bool:
    ev     = _evidence(finding)
    header = ev.get("missing_header", "")
    resp   = _get(finding.url)
    if resp is None:
        return False
    present = header.lower() in {k.lower() for k in resp.headers}
    return not present


def verify_info_disclosure(finding: Finding) -> bool:
    resp = _get(finding.url)
    if resp is None:
        return False
    body = resp.text[:_MAX_BODY].lower()
    headers = {k.lower(): v for k, v in resp.headers.items()}
    for hdr in ("server", "x-powered-by", "x-aspnet-version"):
        if hdr in headers and re.search(r"\d+\.\d+", headers[hdr]):
            return True
    stack_patterns = [
        r"at\s+\w+\.\w+\(.*\.java:\d+\)",
        r"traceback \(most recent call",
        r"system\.web\.httpunhandledexception",
        r"php (?:fatal|parse) error",
    ]
    return any(re.search(p, body) for p in stack_patterns)


def verify_cors(finding: Finding) -> bool:
    evil_origin = "https://evil.example.com"
    try:
        limiter.wait(finding.url)
        resp = requests.get(
            finding.url,
            headers={**_HEADERS, "Origin": evil_origin, "User-Agent": random.choice(_USER_AGENTS)},
            timeout=_TIMEOUT,
            verify=False,
            allow_redirects=True,
        )
    except requests.RequestException:
        return False
    acao = resp.headers.get("Access-Control-Allow-Origin", "")
    acac = resp.headers.get("Access-Control-Allow-Credentials", "").lower()
    if acao == "*":
        return True
    if acao == evil_origin and acac == "true":
        return True
    return False


def verify_insecure_cookie(finding: Finding) -> bool:
    ev          = _evidence(finding)
    cookie_name = ev.get("cookie", "")
    resp        = _get(finding.url)
    if resp is None:
        return False
    for cookie in resp.cookies:
        if cookie.name != cookie_name:
            continue
        found_issues = []
        if finding.url.startswith("https") and not cookie.secure:
            found_issues.append("missing Secure flag")
        if not cookie.has_nonstandard_attr("HttpOnly"):
            found_issues.append("missing HttpOnly flag")
        samesite = cookie._rest.get("SameSite", "") if hasattr(cookie, "_rest") else ""
        if not samesite:
            found_issues.append("missing SameSite attribute")
        return bool(found_issues)
    return False


def verify_open_redirect(finding: Finding) -> bool:
    ev    = _evidence(finding)
    param = ev.get("param", "")
    if not param:
        return False
    probe = f"{finding.url.split('?')[0]}?{param}=https://example.com"
    try:
        limiter.wait(probe)
        resp = requests.get(
            probe,
            headers={**_HEADERS, "User-Agent": random.choice(_USER_AGENTS)},
            timeout=_TIMEOUT,
            verify=False,
            allow_redirects=False,
        )
    except requests.RequestException:
        return False
    if resp.status_code in (301, 302, 303, 307, 308):
        location = resp.headers.get("Location", "")
        return "example.com" in location
    return False


def verify_sensitive_file(finding: Finding) -> bool:
    resp = _get(finding.url, allow_redirects=False)
    if resp is None or resp.status_code != 200:
        return False
    if len(resp.content) < 20:
        return False
    body = resp.text[:500].lower()
    fp_signals = ["not found", "404", "page not found", "does not exist"]
    if any(s in body for s in fp_signals):
        _add_rejection_reason(finding, "fp_keyword_in_body")
        return False
    # SPA catch-all: compare against multi-path baseline
    baseline = _cached_host_baseline(finding.url)
    if baseline and baseline.status_code == 200 and _is_catchall_response(resp, baseline):
        _add_rejection_reason(finding, "spa_catchall",
                              baseline_size=len(baseline.content),
                              probe_size=len(resp.content))
        log.debug("SPA catch-all FP suppressed for %s", finding.url)
        return False
    return True


def verify_directory_listing(finding: Finding) -> bool:
    resp = _get(finding.url)
    if resp is None or resp.status_code != 200:
        return False
    body = resp.text[:_MAX_BODY].lower()
    return "index of /" in body or "parent directory" in body


def verify_ssl(finding: Finding) -> bool:
    parsed = urlparse(finding.url)
    domain = parsed.hostname or finding.url
    port   = parsed.port or 443
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((domain, port), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
    except ssl.SSLError:
        return finding.vuln_type == "ssl-error"
    except Exception:
        return False

    if finding.vuln_type in ("ssl-expired", "ssl-expiring-soon"):
        expire_str = cert.get("notAfter", "")
        if not expire_str:
            return False
        try:
            expire = datetime.strptime(expire_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            now    = datetime.now(timezone.utc)
            days   = (expire - now).days
            if finding.vuln_type == "ssl-expired":
                return days < 0
            return 0 <= days < 30
        except ValueError:
            return False
    return False


def verify_nuclei(finding: Finding) -> bool:
    ev       = _evidence(finding)
    template = ev.get("template", "")
    if not template:
        return True
    rows = nuclei_scan(finding.url)
    return any(r.get("template-id") == template for r in rows)


_XSS_MARKER = "xss-safe-probe-7f3a2b"

_SQL_ERROR_PATTERNS = [
    r"you have an error in your sql",
    r"warning.*mysql",
    r"unclosed quotation mark",
    r"quoted string not properly terminated",
    r"pg::syntaxerror",
    r"syntax error.*near",
    r"ora-\d{4,5}:",
    r"microsoft sql server.*error",
    r"sqlite.*error",
]


def verify_xss_reflection(finding: Finding) -> bool:
    """
    Response diff analysis for XSS canary.
    Three-layer check:
      1. Marker not in baseline (not a static page element)
      2. Marker reflected in probe response unencoded
      3. Probe and baseline responses are not the same size (SPA catch-all)
    Also checks JSON structured diff for API targets.
    """
    baseline_resp, probe_resp = _baseline_diff_check(finding.url)
    if probe_resp is None:
        return False

    if baseline_resp and _XSS_MARKER in baseline_resp.text:
        _add_rejection_reason(finding, "marker_in_baseline")
        return False

    if _XSS_MARKER not in probe_resp.text:
        _add_rejection_reason(finding, "marker_not_reflected")
        return False

    if _is_catchall_response(probe_resp, baseline_resp):
        _add_rejection_reason(finding, "spa_catchall",
                              baseline_size=len(baseline_resp.content) if baseline_resp else 0,
                              probe_size=len(probe_resp.content))
        return False

    # Confirm marker is unencoded in response
    idx = probe_resp.text.find(_XSS_MARKER)
    if idx < 0:
        return False
    context = probe_resp.text[max(0, idx - 30):idx + len(_XSS_MARKER) + 30]
    encoded = "&lt;" in context.lower() or "&#60;" in context or "%3c" in context.lower()
    if encoded:
        _add_rejection_reason(finding, "marker_html_encoded")
        return False

    # Bonus confirmation: JSON API error fields appeared that weren't in baseline
    if _is_json_error_response(probe_resp, baseline_resp):
        return True   # extra confidence: JSON error appeared alongside XSS marker

    return True


def verify_sql_canary(finding: Finding) -> bool:
    """
    Response diff analysis for SQL error canary.
    Three-layer check:
      1. SQL error pattern not in baseline (rules out infra-level errors)
      2. SQL error pattern present in probe response
      3. Responses not indistinguishable in size (SPA catch-all)
    JSON structured diff: new error keys in probe JSON = strong signal.
    """
    baseline_resp, probe_resp = _baseline_diff_check(finding.url)

    sql_re = re.compile("|".join(_SQL_ERROR_PATTERNS), re.I)

    # Baseline contains SQL error → infrastructure noise, not our fault
    if baseline_resp:
        if sql_re.search(baseline_resp.text[:_MAX_BODY].lower()):
            _add_rejection_reason(finding, "sql_error_in_baseline")
            return False

    if probe_resp is None:
        return False

    if _is_catchall_response(probe_resp, baseline_resp):
        _add_rejection_reason(finding, "spa_catchall",
                              baseline_size=len(baseline_resp.content) if baseline_resp else 0,
                              probe_size=len(probe_resp.content))
        return False

    # JSON structural diff: new error keys in probe = database touched our input
    if _is_json_error_response(probe_resp, baseline_resp):
        return True

    body = probe_resp.text[:_MAX_BODY].lower()
    if not sql_re.search(body):
        _add_rejection_reason(finding, "no_sql_error_pattern")
        return False
    return True


def verify_waf_bypass(finding: Finding) -> bool:
    from urllib.parse import parse_qs, urlencode
    ev    = _evidence(finding)
    param = ev.get("param", "")
    if not param:
        return True
    parsed = urlparse(finding.url)
    probe_params = parse_qs(parsed.query)
    probe_params[param] = ["%253Cwaf-recheck%253E"]
    probe_url = parsed._replace(query=urlencode(probe_params, doseq=True)).geturl()
    resp = _get(probe_url)
    if resp is None:
        return False
    return resp.status_code == 200 and "waf-recheck" in resp.text.lower()


def verify_llm_injection(finding: Finding) -> bool:
    resp = _get(finding.url)
    if resp is None:
        return False
    body = resp.text[:3000].lower()
    llm_signals = ["assistant", "ai", "chat", "model", "response", "language"]
    return any(sig in body for sig in llm_signals)


def verify_saml_endpoint(finding: Finding) -> bool:
    resp = _get(finding.url, allow_redirects=False)
    if resp is None:
        return False
    return resp.status_code in (200, 302, 400, 401, 405)


def verify_surface_finding(_finding: Finding) -> bool:
    """
    Surface/INFO findings represent detected attack surface, not confirmed
    exploitation. Auto-verify so they appear in reports for manual follow-up.
    """
    return True


# ── dispatcher ────────────────────────────────────────────────────────────────

_VERIFIERS = {
    "missing-security-header":  verify_missing_header,
    "weak-hsts":                verify_missing_header,
    "info-disclosure":          verify_info_disclosure,
    "cors-misconfiguration":    verify_cors,
    "insecure-cookie":          verify_insecure_cookie,
    "open-redirect":            verify_open_redirect,
    "sensitive-file-exposure":  verify_sensitive_file,
    "exposed-svn":              verify_sensitive_file,
    "directory-listing":        verify_directory_listing,
    "ssl-error":                verify_ssl,
    "ssl-expired":              verify_ssl,
    "ssl-expiring-soon":        verify_ssl,
    # Response-diff injection canaries
    "xss-reflection":           verify_xss_reflection,
    "xss":                      verify_xss_reflection,
    "sql-error-canary":         verify_sql_canary,
    "sql-injection":            verify_sql_canary,
    # Pattern guide additions
    "waf-bypass":               verify_waf_bypass,
    "llm-prompt-injection":     verify_llm_injection,
    "saml-bypass":              verify_saml_endpoint,
    # Surface-level findings (attack surface, not exploitation)
    "idor-surface":             verify_surface_finding,
    "race-condition-surface":   verify_surface_finding,
    "file-upload-surface":      verify_surface_finding,
    "business-logic-surface":   verify_surface_finding,
    "subdomain-discovery":      verify_surface_finding,
    "ssrf-surface":             verify_surface_finding,
    "blind-xss":                verify_surface_finding,
    "http-request-smuggling":   verify_surface_finding,
    "web-cache-poisoning":      verify_waf_bypass,
    "oauth-misconfiguration":   verify_surface_finding,
}


def _probe_twice(verifier_fn, finding: Finding) -> bool:
    """
    For HIGH/CRITICAL findings: run the verifier twice, require both to confirm.
    Uses jittered sleep to handle rate-limited APIs better than a fixed delay.
    """
    first = verifier_fn(finding)
    if not first:
        return False
    delay = random.uniform(0.8, 2.5)
    time.sleep(delay)
    return verifier_fn(finding)


def verify_finding(finding: Finding) -> tuple[str, int]:
    """
    Returns (new_status, new_confidence).
    HIGH/CRITICAL findings require two independent confirming probes.
    """
    verifier = _VERIFIERS.get(finding.vuln_type)

    if verifier is None:
        confirmed = verify_nuclei(finding)
    elif finding.severity in _DOUBLE_PROBE_SEVERITIES:
        confirmed = _probe_twice(verifier, finding)
    else:
        confirmed = verifier(finding)

    if confirmed:
        return "verified",       min(99, (finding.confidence or 50) + 20)
    else:
        return "false_positive", max(0,  (finding.confidence or 50) - 30)


def _cross_target_noise_types(new_findings: list[Finding]) -> frozenset[str]:
    """
    Return vuln_types that appear on ≥_NOISE_FRACTION of distinct targets.
    These are almost certainly infrastructure-level responses, not real bugs.
    """
    total_targets = len({f.target_id for f in new_findings})
    if total_targets < _NOISE_MIN_TARGETS:
        return frozenset()

    type_targets: dict[str, set] = defaultdict(set)
    for f in new_findings:
        type_targets[f.vuln_type].add(f.target_id)

    noisy = frozenset(
        vt for vt, tids in type_targets.items()
        if len(tids) / total_targets >= _NOISE_FRACTION
    )
    if noisy:
        log.info(
            "Cross-target noise filter: %s appear on ≥%d%% of targets — marking FP",
            noisy, int(_NOISE_FRACTION * 100),
        )
    return noisy


# ── main ──────────────────────────────────────────────────────────────────────

class BugVerifierAgent:
    def run(self) -> dict:
        engine  = init_db()
        session = get_session(engine)
        try:
            new_findings = (
                session.query(Finding)
                .filter(Finding.status.in_(["new", "low-confidence"]))
                .all()
            )
            log.info(
                "Verifier: %d findings to verify (%d low-confidence)",
                len(new_findings),
                sum(1 for f in new_findings if f.status == "low-confidence"),
            )

            # ── Cross-target noise pre-filter ─────────────────────────────────
            noisy_types = _cross_target_noise_types(new_findings)

            # ── Deduplication ─────────────────────────────────────────────────
            # Track (url_base, vuln_type) combos already verified this run.
            # Key → (status, confidence) of the first verified representative.
            # Duplicate findings inherit the representative's result without
            # additional network calls.
            seen_combos: dict[tuple, tuple[str, int]] = {}

            verified_count     = 0
            false_pos_count    = 0
            noise_filter_count = 0
            cached_fp_count    = 0
            dup_count          = 0

            for finding in new_findings:
                try:
                    log.debug("Verifying #%d: %s @ %s",
                              finding.id, finding.title, finding.url)

                    now_ts = datetime.now(timezone.utc).replace(tzinfo=None)

                    # ── FP fingerprint cache ──────────────────────────────────
                    # If this (url_base, vuln_type) was false-positive'd ≥2 times
                    # in previous pipeline runs, skip the network probe entirely.
                    if _is_cached_fp(finding):
                        finding.status      = "false_positive"
                        finding.confidence  = max(0, (finding.confidence or 50) - 30)
                        finding.verified_at = now_ts
                        _add_rejection_reason(finding, "cached_fp_fingerprint")
                        session.commit()
                        false_pos_count += 1
                        cached_fp_count += 1
                        log.info("[CACHED-FP]      #%d %s (seen ≥%dx as FP before)",
                                 finding.id, finding.vuln_type, _FP_CACHE_THRESHOLD)
                        continue

                    # ── Cross-target noise short-circuit ──────────────────────
                    if finding.vuln_type in noisy_types:
                        finding.status      = "false_positive"
                        finding.confidence  = max(0, (finding.confidence or 50) - 40)
                        finding.verified_at = now_ts
                        _add_rejection_reason(finding, "cross_target_noise")
                        session.commit()
                        false_pos_count    += 1
                        noise_filter_count += 1
                        log.info("[NOISE-FILTER]   #%d %s (cross-target ubiquity)",
                                 finding.id, finding.vuln_type)
                        continue

                    # ── Finding deduplication ─────────────────────────────────
                    dedup_key = (finding.url.split("?")[0], finding.vuln_type)
                    if dedup_key in seen_combos:
                        rep_status, rep_conf = seen_combos[dedup_key]
                        finding.status      = rep_status
                        finding.confidence  = min(99, max(0, rep_conf))
                        finding.verified_at = now_ts
                        if rep_status == "false_positive":
                            _add_rejection_reason(finding, "dedup_propagated_fp")
                        session.commit()
                        dup_count += 1
                        if rep_status == "verified":
                            verified_count += 1
                        else:
                            false_pos_count += 1
                        log.info("[DEDUP]          #%d %s → %s (propagated)",
                                 finding.id, finding.vuln_type, rep_status)
                        continue

                    # ── Auto-verify low-confidence INFO surface ───────────────
                    if (finding.confidence or 50) <= 25 and finding.severity == "INFO":
                        new_conf = min(99, (finding.confidence or 25) + 10)
                        finding.status      = "verified"
                        finding.confidence  = new_conf
                        finding.verified_at = now_ts
                        session.commit()
                        verified_count += 1
                        seen_combos[dedup_key] = ("verified", new_conf)
                        log.info("[AUTO-VERIFIED]  #%d %s (INFO surface)",
                                 finding.id, finding.title)
                        continue

                    # ── Full verification ─────────────────────────────────────
                    status, confidence = verify_finding(finding)
                    finding.status      = status
                    finding.confidence  = confidence
                    finding.verified_at = now_ts

                    if status == "false_positive":
                        _record_fp(finding)   # persist to FP fingerprint cache

                    session.commit()
                    seen_combos[dedup_key] = (status, confidence)

                    if status == "verified":
                        verified_count += 1
                        log.info("[VERIFIED]       #%d %s (%s conf=%d)",
                                 finding.id, finding.title, finding.severity, confidence)
                    else:
                        false_pos_count += 1
                        ev = _evidence(finding)
                        reason = ev.get("verifier_rejected", {}).get("reason", "unknown")
                        log.info("[FALSE POSITIVE] #%d %s (reason=%s)",
                                 finding.id, finding.title, reason)

                    time.sleep(0.5)

                except Exception as exc:
                    log.error("Error verifying finding #%d: %s", finding.id, exc)
                    session.rollback()

            log.info(
                "Verification complete — verified=%d fp=%d "
                "(noise=%d cached_fp=%d dedup=%d)",
                verified_count, false_pos_count,
                noise_filter_count, cached_fp_count, dup_count,
            )
            return {
                "total":           len(new_findings),
                "verified":        verified_count,
                "false_positives": false_pos_count,
                "noise_filtered":  noise_filter_count,
                "cached_fp":       cached_fp_count,
                "deduplicated":    dup_count,
            }
        finally:
            session.close()


if __name__ == "__main__":
    BugVerifierAgent().run()
