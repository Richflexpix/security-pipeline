"""
Token-bucket rate limiter — one instance per domain.
Default: 8 requests / 10 seconds, with a burst cap of 8.
This keeps us well within "polite" thresholds for any target.
"""

import time
import threading
from collections import defaultdict
from urllib.parse import urlparse


class TokenBucket:
    def __init__(self, rate: float = 0.8, capacity: int = 8):
        """
        rate     – tokens added per second
        capacity – maximum burst size
        """
        self._rate = rate
        self._capacity = capacity
        self._tokens = float(capacity)
        self._last = time.monotonic()
        self._lock = threading.Lock()

    def acquire(self, tokens: int = 1) -> None:
        with self._lock:
            now = time.monotonic()
            elapsed = now - self._last
            self._last = now
            self._tokens = min(self._capacity, self._tokens + elapsed * self._rate)
            if self._tokens < tokens:
                wait = (tokens - self._tokens) / self._rate
                time.sleep(wait)
                self._tokens = 0.0
            else:
                self._tokens -= tokens


class DomainRateLimiter:
    """One TokenBucket per (registered domain, source-type) pair."""

    def __init__(self, rate: float = 0.8, capacity: int = 8):
        self._rate = rate
        self._capacity = capacity
        self._buckets: dict[str, TokenBucket] = defaultdict(
            lambda: TokenBucket(self._rate, self._capacity)
        )
        self._lock = threading.Lock()

    @staticmethod
    def _key(url_or_domain: str) -> str:
        if url_or_domain.startswith("http"):
            parsed = urlparse(url_or_domain)
            host = parsed.hostname or url_or_domain
        else:
            host = url_or_domain
        # strip subdomains to the registered domain (naïve but sufficient)
        parts = host.split(".")
        return ".".join(parts[-2:]) if len(parts) >= 2 else host

    def wait(self, url_or_domain: str, tokens: int = 1) -> None:
        key = self._key(url_or_domain)
        with self._lock:
            bucket = self._buckets[key]
        bucket.acquire(tokens)


# Module-level singleton used by all agents
limiter = DomainRateLimiter(rate=0.8, capacity=8)
