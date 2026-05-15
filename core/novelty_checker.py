"""
Novelty Checker
===============
Determines whether a discovered anomaly matches a known CVE or is potentially
novel (not previously documented in public vulnerability databases).

Lookup chain (lowest cost first):

  1. Local file cache — avoid redundant API calls across runs
  2. NVD REST API v2 (https://services.nvd.nist.gov/rest/json/cves/2.0)
     Free, no API key required. Rate limit: 5 requests / 30 sec.
  3. Keyword + Jaccard similarity against CVE descriptions to score match

NoveltyResult fields:
  is_novel      True if no CVE with similarity > NOVELTY_THRESHOLD was found
  closest_cve   The best-matching CVE ID, or None
  similarity    Jaccard score 0.0 – 1.0
  source        "cache" | "nvd" | "no-params" | "api-error"

Novelty does NOT confirm the anomaly is a real vulnerability — it only
indicates that a similar bug hasn't been catalogued yet.
"""

import json
import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

from core.logger import get_logger

log   = get_logger("novelty")
_BASE = Path(__file__).parent.parent

_CACHE_FILE      = _BASE / "db" / "cve_cache.json"
_NVD_API         = "https://services.nvd.nist.gov/rest/json/cves/2.0"
_NVD_MIN_DELAY   = 6.5     # seconds — NVD allows 5 requests per 30 sec without API key
_NOVELTY_THRESHOLD = 0.30  # Jaccard ≥ this → treat as known CVE

_STOPWORDS = frozenset(
    "the a an in on at to for of and or is are was were be been being "
    "have has had do does did will would could should may might must "
    "can cannot this that these those it its with from by via through".split()
)

_cache: dict[str, dict] = {}
_cache_loaded           = False
_last_nvd_ts: float     = 0.0


# ── data model ────────────────────────────────────────────────────────────────

@dataclass
class NoveltyResult:
    is_novel:     bool
    closest_cve:  Optional[str] = None
    match_desc:   Optional[str] = None
    similarity:   float = 0.0
    source:       str   = "unknown"

    def label(self) -> str:
        if self.is_novel:
            return "LIKELY NOVEL — no prior CVE match found"
        return f"Matches {self.closest_cve} (similarity {self.similarity:.0%})"


# ── helpers ───────────────────────────────────────────────────────────────────

def _tokenize(text: str) -> frozenset:
    words = re.findall(r"[a-z0-9_-]{3,}", text.lower())
    return frozenset(w for w in words if w not in _STOPWORDS)


def _jaccard(a: frozenset, b: frozenset) -> float:
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


def _load_cache() -> None:
    global _cache, _cache_loaded
    if _cache_loaded:
        return
    _cache_loaded = True
    if not _CACHE_FILE.exists():
        return
    try:
        _cache = json.loads(_CACHE_FILE.read_text(encoding="utf-8"))
    except Exception as exc:
        log.debug("CVE cache load error: %s", exc)


def _save_cache() -> None:
    _CACHE_FILE.parent.mkdir(parents=True, exist_ok=True)
    _CACHE_FILE.write_text(json.dumps(_cache, indent=2), encoding="utf-8")


def _query_nvd(keywords: str, timeout: int = 15) -> list[dict]:
    """Query NVD CVE API. Returns list of vulnerability dicts."""
    global _last_nvd_ts
    elapsed = time.monotonic() - _last_nvd_ts
    if elapsed < _NVD_MIN_DELAY:
        time.sleep(_NVD_MIN_DELAY - elapsed)

    try:
        resp = requests.get(
            _NVD_API,
            params={"keywordSearch": keywords, "resultsPerPage": 10},
            timeout=timeout,
        )
        _last_nvd_ts = time.monotonic()
        if resp.status_code == 200:
            return resp.json().get("vulnerabilities", [])
        log.debug("NVD API returned HTTP %d", resp.status_code)
    except Exception as exc:
        log.debug("NVD API error: %s", exc)

    _last_nvd_ts = time.monotonic()
    return []


# ── public API ────────────────────────────────────────────────────────────────

def check_novelty(
    description: str,
    vuln_type:   str,
    domain:      str,
) -> NoveltyResult:
    """
    Check whether description matches a known CVE.

    Args:
        description: Plain-English description of the anomaly or finding.
        vuln_type:   Vuln type string (e.g. "ssti", "anomaly-unclassified").
        domain:      Target domain — used as part of the cache key.

    Returns:
        NoveltyResult
    """
    _load_cache()

    # Cache key: coarse-grain (vuln_type + domain), not per-URL, to reduce NVD calls
    cache_key = f"{vuln_type}::{domain}"
    if cache_key in _cache:
        c = _cache[cache_key]
        return NoveltyResult(
            is_novel    = c["is_novel"],
            closest_cve = c.get("cve"),
            match_desc  = c.get("desc"),
            similarity  = c.get("sim", 0.0),
            source      = "cache",
        )

    # Build keyword query — keep it short to avoid NVD stopword stripping
    type_words  = vuln_type.replace("-", " ")
    desc_words  = " ".join(description.split()[:12])
    keywords    = f"{type_words} {desc_words}".strip()

    if not keywords:
        return NoveltyResult(is_novel=True, source="no-params")

    cve_entries = _query_nvd(keywords)
    if not cve_entries:
        result = NoveltyResult(is_novel=True, source="api-error")
        _cache[cache_key] = {"is_novel": True, "cve": None, "desc": None, "sim": 0.0}
        _save_cache()
        return result

    desc_tokens = _tokenize(description)
    best: Optional[tuple[str, str, float]] = None   # (cve_id, cve_desc, similarity)

    for entry in cve_entries:
        cve  = entry.get("cve", {})
        cve_id = cve.get("id", "")
        descs  = cve.get("descriptions", [])
        cve_desc = next((d["value"] for d in descs if d.get("lang") == "en"), "")

        sim = _jaccard(desc_tokens, _tokenize(cve_desc))
        if best is None or sim > best[2]:
            best = (cve_id, cve_desc[:400], sim)

    is_novel = (best is None) or (best[2] < _NOVELTY_THRESHOLD)

    result = NoveltyResult(
        is_novel    = is_novel,
        closest_cve = best[0] if best else None,
        match_desc  = best[1] if best else None,
        similarity  = best[2] if best else 0.0,
        source      = "nvd",
    )

    log.debug(
        "Novelty check [%s/%s]: %s — sim=%.2f cve=%s",
        vuln_type, domain, result.label(), result.similarity, result.closest_cve,
    )

    _cache[cache_key] = {
        "is_novel": result.is_novel,
        "cve":      result.closest_cve,
        "desc":     result.match_desc,
        "sim":      result.similarity,
    }
    _save_cache()
    return result
