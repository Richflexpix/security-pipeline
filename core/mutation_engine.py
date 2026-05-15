"""
Mutation Engine
===============
Generates intelligent HTTP request mutations for anomaly-based discovery.

Five mutation strategies (in ascending compute cost):

  1. Boundary value  — empty string, null byte, very long values, negative
                       integers, float overflow, JSON primitives
  2. Type confusion  — send integer where string expected, object for scalar
  3. Encoding        — URL-encode, double-encode, Unicode-normalise param values
  4. Header injection — test X-Forwarded-For, X-Original-URL, Host override
  5. Evolutionary    — keep mutations that produced anomalies; breed from them

All mutations are safe probe strings — no shell-command payloads, no write
operations attempted, no destructive SQL.
"""

import random
import re
import string
import urllib.parse
from typing import Callable
from urllib.parse import parse_qs, urlparse, urlencode


# ── boundary value library ────────────────────────────────────────────────────

_BOUNDARY: list[str] = [
    # Empty / whitespace
    "",
    " ",
    "\t",
    # Null / control
    "\x00",
    "%00",
    # Long strings (buffer edge cases)
    "A" * 1024,
    "A" * 8192,
    # Integer boundaries
    "0",
    "-1",
    "2147483647",     # INT32_MAX
    "-2147483648",    # INT32_MIN
    "9223372036854775807",   # INT64_MAX
    # Float
    "1.7976931348623157e+308",
    "NaN",
    "Infinity",
    # JSON primitives as strings
    "null",
    "true",
    "false",
    "[]",
    "{}",
    # Path traversal (non-destructive — won't write, just probe read path)
    "../../../etc/passwd",
    "..%2F..%2F..%2Fetc%2Fpasswd",
    # SSRF probe hosts (safe — not cloud metadata; used only to detect URL-fetching behaviour)
    "http://127.0.0.1/",
    "http://localhost/",
    # Template engine canaries (arithmetic only — see SSTI check)
    "{{7*7}}",
    "${7*7}",
    "<%= 7*7 %>",
    # Format string (safe — no %n)
    "%s%s%s",
    "%d%d%d",
    # SQL comment injection (safe read-only)
    "' OR '1'='1",
    "1' --",
    "1; SELECT 1--",
    # XML special characters
    "<foo>&bar;</foo>",
    "]]>",
    "<!--",
    # CRLF
    "value\r\nX-Injected: yes",
    "value%0d%0aX-Injected: yes",
    # Large number for quantity/amount fields
    "999999999",
    "-999",
    "0.001",
]


# ── encoding variants ─────────────────────────────────────────────────────────

def _url_encode(v: str) -> str:
    return urllib.parse.quote(v, safe="")

def _double_encode(v: str) -> str:
    return urllib.parse.quote(urllib.parse.quote(v, safe=""), safe="")

def _unicode_brackets(v: str) -> str:
    return (
        v.replace("<", "＜")    # ＜ FULLWIDTH LESS-THAN SIGN
         .replace(">", "＞")    # ＞ FULLWIDTH GREATER-THAN SIGN
         .replace("'", "’")    # ' RIGHT SINGLE QUOTATION MARK
    )

def _hex_encode(v: str) -> str:
    return "".join(f"%{b:02x}" for b in v.encode("utf-8"))

_ENCODERS: list[Callable[[str], str]] = [
    _url_encode,
    _double_encode,
    _unicode_brackets,
    _hex_encode,
]


# ── high-value attack surface paths ──────────────────────────────────────────
# These paths are disproportionately represented in top-paid H1 reports.

_HIGH_VALUE_PATHS: list[str] = [
    # GraphQL (blind introspection, batching abuse, field suggestion)
    "/graphql", "/api/graphql", "/graphql/console", "/v1/graphql",
    "/query", "/graphiql", "/playground", "/_graphql",
    # File upload surface
    "/upload", "/api/upload", "/file/upload", "/media/upload",
    "/import", "/api/files", "/files/upload", "/api/import",
    # SSO / OAuth callbacks (open redirect, CSRF, token leakage)
    "/callback", "/oauth/callback", "/auth/callback", "/saml/acs",
    "/oauth2/callback", "/.well-known/openid-configuration",
    "/signin-oidc", "/auth/saml/callback", "/sso/callback",
    # API version discovery
    "/api/v1/", "/api/v2/", "/api/v3/", "/rest/v1/", "/v1/", "/v2/",
    # Admin / internal APIs
    "/api/admin", "/admin/api", "/_admin", "/_api", "/api/internal",
    "/internal/", "/private/",
    # Debug / metrics (Spring Boot, Django, Rails, Node)
    "/debug", "/debug/vars", "/metrics", "/health", "/status", "/ping",
    "/__debug__", "/_debug", "/console", "/debug_toolbar/",
    # Spring Boot actuator — heap dump, env vars, bean names
    "/actuator/env", "/actuator/beans", "/actuator/mappings",
    "/actuator/heapdump", "/actuator/threaddump", "/actuator/logfile",
    # OpenAPI/Swagger schema endpoints
    "/openapi.json", "/openapi.yaml", "/openapi.v3.json",
    "/swagger.json", "/api-docs", "/api-docs.json",
    # Kubernetes / cloud metadata
    "/api/v1/namespaces", "/.well-known/", "/livez", "/readyz",
]


def mutate_high_value_endpoints(base_url: str) -> list[str]:
    """
    Return URLs targeting high-value attack surface paths.
    No query parameters — just path probing to detect unexpected exposure.
    """
    base = base_url.rstrip("/")
    return [base + path for path in _HIGH_VALUE_PATHS]


def mutate_from_swagger(base_url: str, param_names: list[str]) -> list[str]:
    """
    Generate targeted boundary-value mutations for parameter names discovered
    in an OpenAPI/Swagger spec.  Uses the most crash-prone boundary values.
    """
    if not param_names:
        return []
    base = base_url.rstrip("/")
    # Subset of _BOUNDARY most likely to reveal type confusion / overflow bugs
    targeted = ["", "\x00", "-1", "0", "2147483647", "9223372036854775807",
                "NaN", "null", "A" * 1024, "' OR '1'='1", "{{7*7}}"]
    mutations: list[str] = []
    for name in param_names[:10]:
        for value in targeted:
            encoded = urllib.parse.quote(str(value), safe="")
            mutations.append(f"{base}?{urllib.parse.quote(name, safe='')}={encoded}")
    return mutations[:100]


# ── URL parameter mutations ────────────────────────────────────────────────────

def mutate_url_params(
    url: str,
    max_params: int = 5,
    max_boundary: int = 25,
) -> list[str]:
    """
    Return a list of mutated URLs.
    For each parameter: boundary values + encoding variants of the original value.
    Capped at max_params × (max_boundary + len(encoders)) mutations.
    """
    parsed = urlparse(url)
    params = parse_qs(parsed.query, keep_blank_values=True)
    if not params:
        return []

    mutations: list[str] = []

    for param_name in list(params.keys())[:max_params]:
        original = (params[param_name] or [""])[0]

        # Boundary values
        for value in _BOUNDARY[:max_boundary]:
            mutated = dict(params)
            mutated[param_name] = [value]
            mutations.append(
                parsed._replace(query=urlencode(mutated, doseq=True)).geturl()
            )

        # Encoding variants of the original value
        for encoder in _ENCODERS:
            try:
                encoded = encoder(original)
                mutated = dict(params)
                mutated[param_name] = [encoded]
                mutations.append(
                    parsed._replace(query=urlencode(mutated, doseq=True)).geturl()
                )
            except Exception:
                pass

        # Remove the parameter entirely
        mutated = {k: v for k, v in params.items() if k != param_name}
        mutations.append(
            parsed._replace(query=urlencode(mutated, doseq=True)).geturl()
        )

    return mutations


# ── path mutations ────────────────────────────────────────────────────────────

def mutate_path(url: str) -> list[str]:
    """
    Generate path-level mutations:
    - Append known extensions to the last path segment
    - Add traversal sequences
    - Replace numeric path segments with boundary values
    """
    parsed  = urlparse(url)
    path    = parsed.path.rstrip("/") or "/"
    base    = f"{parsed.scheme}://{parsed.netloc}"

    mutations: list[str] = []

    # Append backup/debug extensions
    for ext in (".bak", ".old", ".orig", ".tmp", "~", ".swp", ".php.bak",
                ".php~", ".config", ".log", ".txt", ".json", ".xml"):
        mutations.append(base + path + ext + (f"?{parsed.query}" if parsed.query else ""))

    # Traversal on the last segment
    for seq in ("../", "..%2f", "%2e%2e/", "..%252f"):
        mutations.append(base + path + "/" + seq + "etc/passwd")

    # Replace numeric segments
    def replace_num(segment: str) -> list[str]:
        return [re.sub(r"\d+", v, segment) for v in ("0", "-1", "9999999", "1337")]

    parts = path.split("/")
    for i, part in enumerate(parts):
        if re.search(r"\d+", part):
            for new_part in replace_num(part):
                new_parts    = list(parts)
                new_parts[i] = new_part
                mutations.append(base + "/".join(new_parts))

    return mutations[:40]


# ── header mutations ──────────────────────────────────────────────────────────

_HEADER_INJECTIONS: dict[str, list[str]] = {
    "X-Forwarded-For":     ["127.0.0.1", "0.0.0.0", "10.0.0.1"],
    "X-Forwarded-Host":    ["evil.example.com", "127.0.0.1"],
    "X-Original-URL":      ["/admin", "/%2fadmin", "/../../admin"],
    "X-Rewrite-URL":       ["/admin", "/debug"],
    "X-Custom-IP-Routing": ["127.0.0.1"],
    "X-Host":              ["evil.example.com"],
    "Transfer-Encoding":   ["chunked", "identity", "gzip"],
    "Content-Length":      ["0", "-1"],
    "Expect":              ["100-continue"],
}

_BASE_HEADERS = {
    "User-Agent": "SecurityAuditBot/1.0 (authorized-scan; contact=security@yourdomain.com)"
}


def header_mutation_sets() -> list[dict]:
    """
    Return a list of header dicts — each adds/overrides one injection header
    on top of the base scanner headers.
    """
    mutations = []
    for header, values in _HEADER_INJECTIONS.items():
        for value in values:
            h = dict(_BASE_HEADERS)
            h[header] = value
            mutations.append(h)
    return mutations


# ── evolutionary mutator ──────────────────────────────────────────────────────

class EvolutionaryMutator:
    """
    Keeps a scored population of mutated URLs. Mutations that triggered
    anomalies ("survivors") are further mutated in the next generation,
    focusing the search on the most anomaly-prone parameter space.
    """

    def __init__(self, elite_size: int = 10):
        self._elite_size = elite_size
        self._survivors: list[tuple[str, float]] = []   # (url, fitness)

    def record_anomaly(self, url: str, score: float) -> None:
        self._survivors.append((url, score))
        self._survivors.sort(key=lambda x: x[1], reverse=True)
        self._survivors = self._survivors[: self._elite_size]

    def breed(self, count: int = 20) -> list[str]:
        """Generate offspring by re-mutating the top survivors."""
        offspring: list[str] = []
        for url, _ in self._survivors[:5]:
            for child in mutate_url_params(url, max_params=3, max_boundary=5)[:count]:
                offspring.append(child)
                if len(offspring) >= count:
                    return offspring
        return offspring

    @property
    def has_survivors(self) -> bool:
        return bool(self._survivors)
