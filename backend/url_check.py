"""
Helpers for the public URL check endpoint (POST /api/check).

Kept free of FastAPI and database imports so the logic can be unit tested
on its own. The ETL stores url_hash as sha256 of the stripped URL string,
so lookups here hash candidate strings the same way.
"""
import hashlib
import threading
import time
from collections import defaultdict, deque
from typing import Deque, Dict, List, Tuple
from urllib.parse import urlsplit

MAX_URL_LENGTH = 2048


class InvalidUrl(ValueError):
    """Raised when user input cannot be turned into a checkable URL."""


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _split_scheme(url: str) -> Tuple[str, str]:
    """Returns (scheme_or_empty, rest_after_scheme)."""
    if "://" in url:
        scheme, rest = url.split("://", 1)
        return scheme.lower(), rest
    return "", url


def build_candidates(raw: str) -> List[str]:
    """
    Turns what a person typed into the exact strings worth hashing, in
    priority order and without duplicates.

    Variants tried:
      - scheme as typed (lowercased), or both http and https if none typed
      - host as typed, then host lowercased (path and query are never altered)
      - with and without a trailing slash on bare-host URLs
    """
    url = (raw or "").strip()
    if not url:
        raise InvalidUrl("Enter a URL to check.")
    if len(url) > MAX_URL_LENGTH:
        raise InvalidUrl(f"URL is longer than {MAX_URL_LENGTH} characters.")
    if any(ch.isspace() or ord(ch) < 32 for ch in url):
        raise InvalidUrl("URL must not contain spaces or control characters.")

    scheme, rest = _split_scheme(url)
    if scheme and scheme not in ("http", "https"):
        raise InvalidUrl("Only http and https URLs are tracked.")

    schemes = [scheme] if scheme else ["https", "http"]

    try:
        parts = urlsplit("//" + rest)
        host = parts.hostname
    except ValueError:
        raise InvalidUrl("That does not look like a valid URL.")
    if not host or "." not in host:
        raise InvalidUrl("That does not look like a valid URL.")

    # Locate the host inside `rest` so only the host part is lowercased.
    netloc_end = len(rest)
    for sep in ("/", "?", "#"):
        idx = rest.find(sep)
        if idx != -1:
            netloc_end = min(netloc_end, idx)
    netloc, tail = rest[:netloc_end], rest[netloc_end:]

    rests = [rest]
    lowered = netloc.lower() + tail
    if lowered != rest:
        rests.append(lowered)

    candidates: List[str] = []
    for r in rests:
        for s in schemes:
            candidates.append(f"{s}://{r}")
            if r.endswith("/") and tail == "/":
                candidates.append(f"{s}://{r[:-1]}")
            elif tail == "":
                candidates.append(f"{s}://{r}/")

    seen = set()
    unique = []
    for c in candidates:
        if c not in seen:
            seen.add(c)
            unique.append(c)
    return unique


def canonical_url(raw: str) -> str:
    """
    Returns the canonical scheme + lowercased host + original path/query/fragment
    for storing a newly reported malicious URL.
    """
    url = (raw or "").strip()
    scheme, rest = _split_scheme(url)
    effective_scheme = scheme if scheme in ("http", "https") else "https"
    netloc_end = len(rest)
    for sep in ("/", "?", "#"):
        idx = rest.find(sep)
        if idx != -1:
            netloc_end = min(netloc_end, idx)
    netloc, tail = rest[:netloc_end], rest[netloc_end:]
    return f"{effective_scheme}://{netloc.lower()}{tail}"


def defang(url: str) -> str:
    """
    Makes a URL safe to display: http becomes hxxp and dots in the host
    become [.]. Path and query are left readable.
    """
    scheme, rest = _split_scheme(url)
    netloc_end = len(rest)
    for sep in ("/", "?", "#"):
        idx = rest.find(sep)
        if idx != -1:
            netloc_end = min(netloc_end, idx)
    netloc, tail = rest[:netloc_end], rest[netloc_end:]
    netloc = netloc.replace(".", "[.]")
    if scheme:
        scheme = scheme.replace("http", "hxxp", 1)
        return f"{scheme}://{netloc}{tail}"
    return f"{netloc}{tail}"


class SlidingWindowLimiter:
    """
    Small in-memory limiter, per key (client IP). State lives in one process,
    so with several workers each worker enforces its own limit.
    """

    def __init__(self, max_calls: int, window_seconds: int):
        self.max_calls = max_calls
        self.window = window_seconds
        self._hits: Dict[str, Deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str, now: float = None) -> Tuple[bool, int]:
        """Returns (allowed, retry_after_seconds)."""
        now = time.monotonic() if now is None else now
        with self._lock:
            hits = self._hits[key]
            while hits and now - hits[0] >= self.window:
                hits.popleft()
            if len(hits) >= self.max_calls:
                retry = int(self.window - (now - hits[0])) + 1
                return False, max(retry, 1)
            hits.append(now)
            return True, 0
