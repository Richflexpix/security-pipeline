"""
Behavioral Baseline Profiler
============================
Learns the "normal" response profile for a target by probing a set of
standard paths and recording response statistics.

Tracked per target:
  - HTTP status code distribution
  - Response body length   (mean ± σ)
  - Response time          (mean ± σ)
  - Header presence counts

Used by the anomaly detector to compute a sigma-distance score for
each mutation response — mutations that land far outside the baseline
distribution are flagged as anomalies.

Baselines are persisted to db/baselines.json so only the first scan per
target is expensive.
"""

import json
import statistics
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional
from urllib.parse import urljoin, urlparse

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

from core.logger import get_logger
from core.rate_limiter import limiter

log     = get_logger("baseline")
_BASE   = Path(__file__).parent.parent
_CACHE  = _BASE / "db" / "baselines.json"

_TIMEOUT = 10
_HEADERS = {
    "User-Agent": "SecurityAuditBot/1.0 (authorized-scan; contact=security@yourdomain.com)"
}

# Paths used to build the baseline distribution.
# Mix of guaranteed-200 (root), likely-404 (nonexistent), and infrastructure paths.
_BASELINE_PATHS = [
    "/",
    "/robots.txt",
    "/favicon.ico",
    "/sitemap.xml",
    "/baseline-nonexistent-path-zq9r2",   # calibrated 404
    "/baseline-nonexistent-path-mw4k7",   # second 404 sample
]


# ── data model ────────────────────────────────────────────────────────────────

@dataclass
class ResponseStats:
    status_codes:   list = field(default_factory=list)
    body_lengths:   list = field(default_factory=list)
    response_times: list = field(default_factory=list)
    header_counts:  dict = field(default_factory=dict)   # header_name → occurrence count

    # ── derived stats ─────────────────────────────────────────────────────────

    def length_mean(self) -> float:
        return statistics.mean(self.body_lengths)  if self.body_lengths  else 0.0

    def length_stdev(self) -> float:
        return statistics.stdev(self.body_lengths) if len(self.body_lengths) > 1 else 0.0

    def time_mean(self) -> float:
        return statistics.mean(self.response_times)  if self.response_times  else 0.0

    def time_stdev(self) -> float:
        return statistics.stdev(self.response_times) if len(self.response_times) > 1 else 0.0

    def length_median(self) -> float:
        return statistics.median(self.body_lengths) if self.body_lengths else 0.0

    def length_iqr(self) -> float:
        if len(self.body_lengths) < 4:
            return 0.0
        s = sorted(self.body_lengths)
        n = len(s)
        return float(s[3 * n // 4] - s[n // 4])

    def time_median(self) -> float:
        return statistics.median(self.response_times) if self.response_times else 0.0

    def time_iqr(self) -> float:
        if len(self.response_times) < 4:
            return 0.0
        s = sorted(self.response_times)
        n = len(s)
        return float(s[3 * n // 4] - s[n // 4])

    def modal_status(self) -> int:
        """Most common HTTP status across all baseline probes."""
        if not self.status_codes:
            return 200
        from collections import Counter
        return Counter(self.status_codes).most_common(1)[0][0]

    def is_anomalous_length(self, length: int, sigma: float = 3.0) -> bool:
        if len(self.body_lengths) < 3:
            return False
        iqr = self.length_iqr()
        if iqr > 0:
            # IQR/1.35 ≈ σ for a normal distribution; robust against outlier baseline probes
            return abs(length - self.length_median()) > sigma * (iqr / 1.35)
        std = self.length_stdev()
        if std == 0:
            return abs(length - self.length_mean()) > 200
        return abs(length - self.length_mean()) > sigma * std

    def is_anomalous_time(self, elapsed: float, sigma: float = 3.0) -> bool:
        if len(self.response_times) < 3:
            return False
        iqr = self.time_iqr()
        if iqr > 0:
            return abs(elapsed - self.time_median()) > sigma * (iqr / 1.35)
        std = self.time_stdev()
        if std == 0:
            return elapsed > self.time_mean() * 3.0
        return elapsed > self.time_mean() + sigma * std

    def summary(self) -> str:
        return (
            f"n={len(self.status_codes)}, "
            f"modal_status={self.modal_status()}, "
            f"length_median={self.length_median():.0f} iqr={self.length_iqr():.0f}, "
            f"time_median={self.time_median()*1000:.0f}ms"
        )

    # ── serialisation ─────────────────────────────────────────────────────────

    def to_dict(self) -> dict:
        return {
            "status_codes":   self.status_codes,
            "body_lengths":   self.body_lengths,
            "response_times": self.response_times,
            "header_counts":  self.header_counts,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "ResponseStats":
        rs = cls()
        rs.status_codes   = d.get("status_codes",   [])
        rs.body_lengths   = d.get("body_lengths",   [])
        rs.response_times = d.get("response_times", [])
        rs.header_counts  = d.get("header_counts",  {})
        return rs


# ── cache ──────────────────────────────────────────────────────────────────────

_cache: dict[str, ResponseStats] = {}
_cache_loaded = False


def _load() -> None:
    global _cache, _cache_loaded
    if _cache_loaded:
        return
    _cache_loaded = True
    if not _CACHE.exists():
        return
    try:
        raw = json.loads(_CACHE.read_text(encoding="utf-8"))
        _cache = {k: ResponseStats.from_dict(v) for k, v in raw.items()}
    except Exception as exc:
        log.debug("Baseline cache load error: %s", exc)


def _save() -> None:
    _CACHE.parent.mkdir(parents=True, exist_ok=True)
    _CACHE.write_text(
        json.dumps({k: v.to_dict() for k, v in _cache.items()}, indent=2),
        encoding="utf-8",
    )


# ── public API ────────────────────────────────────────────────────────────────

def build_baseline(
    base_url: str,
    session: Optional[requests.Session] = None,
    force_rebuild: bool = False,
) -> ResponseStats:
    """
    Return a ResponseStats baseline for the target.
    Uses the on-disk cache unless force_rebuild=True or no cache entry exists.
    """
    _load()
    domain = urlparse(base_url).netloc

    if not force_rebuild and domain in _cache:
        log.debug("Baseline cache hit: %s — %s", domain, _cache[domain].summary())
        return _cache[domain]

    http  = session or requests.Session()
    stats = ResponseStats()
    base  = base_url.rstrip("/")

    for path in _BASELINE_PATHS:
        url = urljoin(base + "/", path.lstrip("/"))
        try:
            limiter.wait(url)
            t0   = time.monotonic()
            resp = http.get(url, headers=_HEADERS, timeout=_TIMEOUT, verify=False,
                            allow_redirects=True)
            elapsed = time.monotonic() - t0
            stats.status_codes.append(resp.status_code)
            stats.body_lengths.append(len(resp.content))
            stats.response_times.append(elapsed)
            for hdr in resp.headers:
                key = hdr.lower()
                stats.header_counts[key] = stats.header_counts.get(key, 0) + 1
        except requests.RequestException as exc:
            log.debug("Baseline probe %s failed: %s", url, exc)

    if not stats.status_codes:
        log.warning("Baseline: no samples collected for %s — target may be down", domain)
        return stats

    _cache[domain] = stats
    _save()
    log.info("Baseline built for %s: %s", domain, stats.summary())
    return stats


def get_cached_baseline(base_url: str) -> Optional[ResponseStats]:
    """Return cached baseline or None if not yet built."""
    _load()
    return _cache.get(urlparse(base_url).netloc)
