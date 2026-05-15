"""
Intelligence Engine
====================
Two systems working together to make every scan smarter than the last:

TechProfiler
  Fingerprints a target's technology stack from HTTP responses and uses
  that profile to prioritise checks.  A Spring Boot application gets actuator
  checks first; a WordPress site gets WP-specific paths; a CDN-backed app
  gets cache poisoning probes.

LearningEngine
  Tracks verified vs false-positive outcomes per check type and adjusts
  confidence scores based on historical accuracy.  Stored in db/intelligence.json.
  After ~10 scans, the engine knows which of your checks are reliable and
  which are noisy — and adjusts confidence deltas accordingly.

Both are lightweight (no ML dependencies) and work from local data only.
"""

import json
import os
import re
from dataclasses import dataclass, field, asdict
from typing import Optional

import requests


# ── Tech Profiler ─────────────────────────────────────────────────────────────

@dataclass
class TechProfile:
    servers:    list  = field(default_factory=list)   # nginx, apache, iis, cloudflare
    frameworks: list  = field(default_factory=list)   # laravel, django, rails, spring-boot
    languages:  list  = field(default_factory=list)   # php, python, ruby, java, node
    cms:        list  = field(default_factory=list)   # wordpress, drupal, shopify
    features:   set   = field(default_factory=set)    # has_graphql, has_oauth, has_file_upload ...

    def to_dict(self) -> dict:
        d = asdict(self)
        d["features"] = list(self.features)
        return d

    def summary(self) -> str:
        parts = []
        if self.cms:        parts.append(f"CMS:{','.join(self.cms)}")
        if self.frameworks: parts.append(f"FW:{','.join(self.frameworks)}")
        if self.languages:  parts.append(f"Lang:{','.join(self.languages)}")
        if self.servers:    parts.append(f"Server:{','.join(self.servers)}")
        if self.features:   parts.append(f"Features:{','.join(sorted(self.features))}")
        return " | ".join(parts) or "unknown"


class TechProfiler:
    """
    Fingerprints the technology stack from an HTTP response.
    Purely passive — reads headers, cookies, and page body.
    """

    def profile(self, resp: requests.Response) -> TechProfile:
        p = TechProfile()
        self._from_headers(resp.headers, p)
        self._from_cookies(resp.cookies, p)
        self._from_body(resp.text[:60_000], p)
        return p

    # ── header signals ──────────────────────────────────────────────────────

    def _from_headers(self, headers: dict, p: TechProfile) -> None:
        h       = {k.lower(): v.lower() for k, v in headers.items()}
        server  = h.get("server", "")
        xpb     = h.get("x-powered-by", "")
        via     = h.get("via", "")
        ct      = h.get("content-type", "")

        # Web servers
        if "nginx"         in server: p.servers.append("nginx")
        if "apache"        in server: p.servers.append("apache")
        if "microsoft-iis" in server: p.servers.append("iis")
        if "litespeed"     in server: p.servers.append("litespeed")
        if "openresty"     in server: p.servers.append("nginx")  # nginx variant
        if "gunicorn"      in server: p.languages.append("python")
        if "werkzeug"      in server:
            p.languages.append("python")
            p.frameworks.append("flask")
        if "jetty"         in server or "tomcat" in server or "apache-coyote" in server:
            p.languages.append("java")

        # CDN / proxy
        if any(k in h for k in ("cf-ray", "cf-cache-status", "cf-request-id")):
            _add(p.servers, "cloudflare"); p.features.add("has_cdn")
        if "x-fastly-request-id"  in h: _add(p.servers, "fastly");     p.features.add("has_cdn")
        if "x-amz-cf-id"          in h: _add(p.servers, "cloudfront"); p.features.add("has_cdn")
        if "x-akamai-request-id"  in h: _add(p.servers, "akamai");     p.features.add("has_cdn")
        if "age"                   in h or "x-cache" in h: p.features.add("has_cache")

        # x-powered-by
        if "php"     in xpb: _add(p.languages, "php")
        if "asp.net" in xpb: _add(p.languages, "dotnet")
        if "express" in xpb: _add(p.languages, "node")
        if "next.js" in xpb: _add(p.frameworks, "nextjs"); _add(p.languages, "node")

        # Spring Boot actuator content-type
        if "vnd.spring-boot.actuator" in ct:
            _add(p.frameworks, "spring-boot")
            p.features.add("has_actuator")

        # Proxy (smuggling surface)
        if via or "x-forwarded-for" in h or "x-real-ip" in h:
            p.features.add("has_proxy")

    # ── cookie signals ──────────────────────────────────────────────────────

    def _from_cookies(self, cookies, p: TechProfile) -> None:
        names = {c.name.lower() for c in cookies}

        if "phpsessid"                       in names: _add(p.languages, "php")
        if "laravel_session"                 in names: _add(p.frameworks, "laravel"); _add(p.languages, "php")
        if "xsrf-token"                      in names: p.features.add("has_csrf_token")
        if "csrftoken"                       in names or "sessionid" in names:
            _add(p.frameworks, "django"); _add(p.languages, "python")
        if any("wordpress" in n or "wp-" in n for n in names):
            _add(p.cms, "wordpress"); _add(p.languages, "php")
        if any("asp.net" in n or ".aspxauth" in n for n in names):
            _add(p.languages, "dotnet")
        if "_rails" in names or "_session_id" in names:
            _add(p.frameworks, "rails"); _add(p.languages, "ruby")

    # ── body signals ────────────────────────────────────────────────────────

    def _from_body(self, body: str, p: TechProfile) -> None:
        bl = body.lower()

        # CMS
        if "wp-content"   in bl or "wp-includes" in bl: _add(p.cms, "wordpress"); _add(p.languages, "php")
        if "/sites/default/"   in bl or "drupal.settings" in bl: _add(p.cms, "drupal")
        if "joomla"             in bl and "generator" in bl: _add(p.cms, "joomla")
        if "shopify"            in bl or "myshopify" in bl: _add(p.cms, "shopify")
        if "squarespace-cdn"    in bl: _add(p.cms, "squarespace")

        # Frameworks / SPA
        if "__next_data__"    in bl: _add(p.frameworks, "nextjs");  _add(p.languages, "node")
        if "__nuxt__"         in bl: _add(p.frameworks, "nuxtjs");  _add(p.languages, "node")
        if "ng-version"       in bl or "angular.min.js" in bl: _add(p.frameworks, "angular")
        if "react.development" in bl or "react-dom"    in bl: _add(p.frameworks, "react")
        if "vue.js"           in bl or "vue.min.js"    in bl: _add(p.frameworks, "vue")
        if "authenticity_token" in bl and "rails" in bl: _add(p.frameworks, "rails"); _add(p.languages, "ruby")
        if "laravel"          in bl and "_token" in bl: _add(p.frameworks, "laravel")
        if "django"           in bl or "csrfmiddlewaretoken" in bl: _add(p.frameworks, "django")

        # Features
        if "graphql"          in bl or "/graphql" in bl: p.features.add("has_graphql")
        if "swagger"          in bl or "openapi"  in bl: p.features.add("has_api_docs")
        if 'type="file"'      in bl: p.features.add("has_file_upload")
        if "oauth"            in bl or "client_id" in bl or "authorization_url" in bl:
            p.features.add("has_oauth")
        if '"_links"'         in bl and "actuator" in bl:
            p.features.add("has_actuator"); _add(p.frameworks, "spring-boot")
        if "xmlrpc.php"       in bl: p.features.add("has_xmlrpc")  # WordPress RPC surface
        if re.search(r'<form[^>]+action=["\'][^"\']*login', bl): p.features.add("has_login_form")
        if re.search(r'<form[^>]+action=["\'][^"\']*reset', bl): p.features.add("has_password_reset")
        if "stripe"           in bl or "paypal.com/sdk" in bl: p.features.add("has_payment")
        if "recaptcha"        in bl or "hcaptcha" in bl: p.features.add("has_captcha")

    # ── check recommender ────────────────────────────────────────────────────

    def recommend_checks(self, p: TechProfile) -> list[str]:
        """
        Return an ordered list of check function names for this tech profile.
        Checks are ordered most-likely-to-find-something first.
        """
        priority: list[str] = []
        standard: list[str] = [
            "check_security_headers", "check_info_disclosure",
            "check_cookies", "check_ssl", "check_cors",
            "check_open_redirect", "check_sensitive_paths",
            "check_directory_listing",
        ]
        extra: list[str] = []

        # High-value stack-specific checks first
        if "has_actuator"     in p.features or "spring-boot" in p.frameworks:
            priority += ["check_exposed_dashboards"]

        if "has_graphql"      in p.features:
            priority += ["check_graphql"]

        if "has_file_upload"  in p.features:
            priority += ["check_file_upload_surface"]

        if "has_oauth"        in p.features:
            priority += ["check_oauth_surface"]

        if "has_api_docs"     in p.features:
            priority += ["check_swagger_openapi"]

        if "has_proxy"        in p.features or "has_cdn" in p.features:
            extra += ["check_http_smuggling_surface", "check_cache_poisoning_surface"]

        if "has_cache"        in p.features:
            extra += ["check_cache_poisoning_surface"]

        # CMS-specific
        if "wordpress" in p.cms:
            extra += ["check_wordpress_paths", "check_sql_error_canary", "check_file_upload_surface"]
        if "drupal" in p.cms:
            extra += ["check_sql_error_canary"]
        if "shopify" in p.cms:
            extra += ["check_oauth_surface"]

        # Language-specific
        if "php"    in p.languages:
            extra += ["check_sensitive_paths", "check_sql_error_canary"]
        if "python" in p.languages:
            extra += ["check_ssti_canary"]
        if "ruby"   in p.languages:
            extra += ["check_ssti_canary"]
        if "java"   in p.languages:
            extra += ["check_exposed_dashboards"]   # Tomcat manager, actuator
        if "node"   in p.languages:
            extra += ["check_package_files", "check_source_maps"]

        # Always run these regardless of stack
        universal = [
            "check_secrets_in_response", "check_kubernetes_api",
            "check_svn_exposure", "check_package_files",
            "check_xss_reflection", "check_ssrf_surface",
            "check_sql_error_canary", "check_ssti_canary",
            "check_crlf_injection", "check_source_maps",
            "check_cache_poisoning_surface",
        ]

        ordered = priority + standard + extra + universal
        return list(dict.fromkeys(ordered))  # deduplicate, preserve order


def _add(lst: list, value: str) -> None:
    """Append to list without duplicates."""
    if value not in lst:
        lst.append(value)


# ── Learning Engine ───────────────────────────────────────────────────────────

class LearningEngine:
    """
    Tracks true-positive / false-positive rates per check type.
    After enough observations, adjusts confidence scores dynamically.

    Data stored in db/intelligence.json — persisted across pipeline runs.
    No ML libraries needed: just arithmetic on running counters.
    """

    _MIN_SAMPLES = 5   # minimum observations before adjusting confidence

    def __init__(self, stats_path: Optional[str] = None):
        if stats_path is None:
            base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            stats_path = os.path.join(base, "db", "intelligence.json")
        self.stats_path = stats_path
        self._stats: dict = self._load()

    def _load(self) -> dict:
        if os.path.exists(self.stats_path):
            try:
                with open(self.stats_path, encoding="utf-8") as fh:
                    return json.load(fh)
            except (json.JSONDecodeError, IOError):
                pass
        return {}

    def _save(self) -> None:
        os.makedirs(os.path.dirname(self.stats_path), exist_ok=True)
        with open(self.stats_path, "w", encoding="utf-8") as fh:
            json.dump(self._stats, fh, indent=2)

    def record(self, vuln_type: str, verified: bool) -> None:
        if vuln_type not in self._stats:
            self._stats[vuln_type] = {"verified": 0, "false_positive": 0}
        key = "verified" if verified else "false_positive"
        self._stats[vuln_type][key] += 1
        self._save()

    def confidence_adjustment(self, vuln_type: str) -> int:
        """
        Return a confidence delta (-30 to +20) based on historical accuracy.
        0 if not enough data yet.
        """
        stats = self._stats.get(vuln_type, {})
        total = stats.get("verified", 0) + stats.get("false_positive", 0)
        if total < self._MIN_SAMPLES:
            return 0

        tp_rate = stats["verified"]       / total
        fp_rate = stats["false_positive"] / total

        if   tp_rate >= 0.85: return +20
        elif tp_rate >= 0.70: return +10
        elif tp_rate >= 0.50: return  +5
        elif fp_rate >= 0.80: return -30
        elif fp_rate >= 0.60: return -15
        elif fp_rate >= 0.40: return -10
        return 0

    def apply_to_finding(self, finding: dict) -> dict:
        """Adjust a raw finding's confidence based on historical rates."""
        adj = self.confidence_adjustment(finding.get("vuln_type", ""))
        if adj:
            finding["confidence"] = max(0, min(99, finding.get("confidence", 50) + adj))
        return finding

    def get_report(self) -> dict:
        """Return a human-readable summary of what the engine has learned."""
        report: dict = {}
        for vuln_type, stats in self._stats.items():
            total = stats["verified"] + stats["false_positive"]
            if total == 0:
                continue
            adj  = self.confidence_adjustment(vuln_type)
            rate = stats["verified"] / total
            verdict = (
                "reliable"     if rate >= 0.70 else
                "noisy"        if rate < 0.30  else
                "mixed"
            )
            report[vuln_type] = {
                "total_fired":          total,
                "verified":             stats["verified"],
                "false_positives":      stats["false_positive"],
                "true_positive_rate":   f"{rate:.0%}",
                "confidence_adjustment":f"{adj:+d}",
                "verdict":              verdict,
            }
        return dict(sorted(report.items(), key=lambda x: x[1]["total_fired"], reverse=True))

    def top_reliable(self, n: int = 5) -> list[str]:
        return [
            k for k, v in sorted(
                self.get_report().items(),
                key=lambda x: float(x[1]["true_positive_rate"].rstrip("%")) / 100,
                reverse=True
            )[:n]
        ]

    def top_noisy(self, n: int = 5) -> list[str]:
        return [
            k for k, v in sorted(
                self.get_report().items(),
                key=lambda x: float(x[1]["true_positive_rate"].rstrip("%")) / 100
            )[:n]
        ]

    def dynamic_threshold(self, vuln_type: str, base: int = 85) -> int:
        """
        Compute a per-vuln-type confidence threshold from historical TP rate.
        High TP rate → lower threshold (more findings pass through).
        Low TP rate  → higher threshold (stricter noise filtering).
        Formula: base - (tp_rate - 0.5) * 20, clamped to [50, 99].
        Falls back to base if fewer than _MIN_SAMPLES observations.
        """
        stats = self._stats.get(vuln_type, {})
        total = stats.get("verified", 0) + stats.get("false_positive", 0)
        if total < self._MIN_SAMPLES:
            return base
        tp_rate = stats["verified"] / total
        adj = int((tp_rate - 0.5) * 20)
        return max(50, min(99, base - adj))

    def get_all_thresholds(self, base: int = 85) -> dict:
        """Return per-vuln-type threshold dict for all tracked check types."""
        return {vt: self.dynamic_threshold(vt, base) for vt in self._stats}


# ── Program Intelligence ──────────────────────────────────────────────────────

# Patterns from tops_by_program analysis — what vulnerability classes
# tend to appear in each type of target based on H1 historical data.

PROGRAM_VULN_PATTERNS: dict[str, list[str]] = {
    "shopify":   ["oauth-misconfiguration", "ssti", "ssrf-surface", "exposed-git",
                  "xss-reflection", "secret-in-response"],
    "gitlab":    ["exposed-git", "ssrf-surface", "file-upload-rce",
                  "sensitive-file-exposure", "xss-reflection"],
    "hackerone": ["graphql-introspection", "cors-misconfiguration",
                  "ssrf-surface", "exposed-api-docs"],
    "paypal":    ["xss-reflection", "cors-misconfiguration", "sql-error-canary",
                  "web-cache-poisoning", "oauth-misconfiguration"],
    "snapchat":  ["exposed-jenkins", "exposed-kubernetes-api", "exposed-grafana",
                  "secret-in-response", "ci-token-exposure"],
    "twitter":   ["crlf-injection", "oauth-misconfiguration",
                  "subdomain-takeover", "ssti"],
    "uber":      ["ssti", "exposed-git", "ssrf-surface", "oauth-misconfiguration"],
    "valve":     ["sql-error-canary", "xss-reflection", "sensitive-file-exposure"],
    "starbucks": ["exposed-git", "sql-error-canary", "file-upload-rce",
                  "secret-in-response"],
}

# Vulnerability classes by tech stack — from tops_by_bug_type analysis
STACK_VULN_PATTERNS: dict[str, list[str]] = {
    "wordpress": ["sql-error-canary", "xss-reflection", "sensitive-file-exposure",
                  "file-upload-rce", "exposed-api-docs"],          # wp-json
    "spring-boot": ["exposed-spring-actuator", "exposed-api-docs",
                    "ssrf-surface", "xss-reflection"],
    "django":    ["ssti", "exposed-admin", "sql-error-canary"],
    "rails":     ["ssti", "exposed-git", "cors-misconfiguration"],
    "laravel":   ["sensitive-file-exposure", "sql-error-canary",
                  "xss-reflection", "exposed-git"],
    "php":       ["sql-error-canary", "file-upload-rce", "sensitive-file-exposure"],
    "node":      ["package-confusion", "source-map-exposure", "ssti",
                  "exposed-api-docs", "ssrf-surface"],
    "graphql":   ["graphql-introspection", "cors-misconfiguration", "ssrf-surface"],
    "cloudflare":["web-cache-poisoning", "http-request-smuggling"],
    "nginx":     ["http-request-smuggling", "web-cache-poisoning"],
    "apache":    ["directory-listing", "sensitive-file-exposure"],
}


# ── module-level singletons ───────────────────────────────────────────────────

_profiler = TechProfiler()
_learner  = LearningEngine()


def profile_target(resp: requests.Response) -> TechProfile:
    return _profiler.profile(resp)


def recommend_checks(profile: TechProfile) -> list[str]:
    return _profiler.recommend_checks(profile)


def apply_learning(finding: dict) -> dict:
    return _learner.apply_to_finding(finding)


def record_outcome(vuln_type: str, verified: bool) -> None:
    _learner.record(vuln_type, verified)


def get_intelligence_report() -> dict:
    return _learner.get_report()
