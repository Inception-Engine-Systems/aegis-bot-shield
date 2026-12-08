"""Agentic velocity, ARTEX iterative-retry, and headless coherence detector."""

from __future__ import annotations

import hashlib
import re
import threading
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Mapping, Sequence

ARTEX_ERROR_CODES = {401, 403, 404, 422}

_HEADLESS_UA_TOKENS = (
    "artex-auth-pentest",
    "headlesschrome",
    "playwright",
    "puppeteer",
    "selenium",
    "phantomjs",
)
_MUTATION_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
_AUTH_OR_API_RE = re.compile(r"^/(?:api|auth|login|token|graphql|v\d+)/", re.IGNORECASE)


def compute_payload_simhash(payload: bytes | str) -> int:
    """Compute a fast 64-bit token-shingle SimHash over request payloads."""
    text = payload.decode("utf-8", errors="ignore") if isinstance(payload, (bytes, bytearray)) else str(payload)
    tokens = re.findall(r"[A-Za-z0-9_]{2,}", text.lower())
    if not tokens:
        return 0
    shingles = [f"{tokens[i]}:{tokens[i + 1]}" for i in range(len(tokens) - 1)] or tokens
    bits = [0] * 64
    for shingle in shingles:
        digest = hashlib.blake2b(shingle.encode("utf-8"), digest_size=8).digest()
        val = int.from_bytes(digest, "big")
        for idx in range(64):
            bits[idx] += 1 if (val >> idx) & 1 else -1
    out = 0
    for idx, acc in enumerate(bits):
        if acc >= 0:
            out |= 1 << idx
    return out


def hamming_distance(a: int, b: int) -> int:
    """Count differing bits between two 64-bit integers."""
    return (a ^ b).bit_count()


def ip_prefix(ip_addr: str) -> str:
    """Normalize client IP into a /24 (IPv4) or /48 (IPv6) prefix."""
    ip_addr = (ip_addr or "0.0.0.0").strip()
    if "." in ip_addr:
        parts = ip_addr.split(".")
        if len(parts) == 4:
            return ".".join(parts[:3]) + ".0/24"
    if ":" in ip_addr:
        parts = ip_addr.split(":")
        return ":".join(parts[:3]) + "::/48"
    return ip_addr


@dataclass(frozen=True)
class CoherenceResult:
    """Result of headless/Playwright header and navigation-graph inspection."""

    suspicious: bool
    score: int
    reasons: list[str] = field(default_factory=list)


def inspect_request_coherence(
    headers: Mapping[str, str],
    method: str,
    path: str,
    prior_routes: Sequence[str] = (),
) -> CoherenceResult:
    """Detect ARTEX/headless automation signatures and navigation-graph anomalies."""
    norm = {k.lower(): v for k, v in headers.items()}
    ua = norm.get("user-agent", "")
    ua_lower = ua.lower()
    score = 0
    reasons: list[str] = []

    for marker in _HEADLESS_UA_TOKENS:
        if marker in ua_lower:
            score += 65 if marker == "artex-auth-pentest" else 45
            reasons.append(f"automation_user_agent:{marker}")
            break

    is_browser_ua = "mozilla/5.0" in ua_lower or "chrome/" in ua_lower or "safari/" in ua_lower
    if is_browser_ua:
        if "accept-language" not in norm:
            score += 20
            reasons.append("browser_ua_missing_accept_language")
        sec_mode = norm.get("sec-fetch-mode", "").lower()
        if sec_mode == "navigate" and method.upper() in _MUTATION_METHODS:
            score += 25
            reasons.append("sec_fetch_mode_method_mismatch")

    # Navigation-graph coherence: direct mutation POST to deep API/auth path with zero prior GETs
    if (
        method.upper() in _MUTATION_METHODS
        and _AUTH_OR_API_RE.match(path)
        and is_browser_ua
        and len(prior_routes) == 0
        and not norm.get("referer")
    ):
        score += 25
        reasons.append("cold_mutation_without_navigation_graph")

    return CoherenceResult(
        suspicious=score >= 45,
        score=min(100, score),
        reasons=reasons,
    )


@dataclass(frozen=True)
class _RetryEvent:
    ts: float
    status_code: int
    simhash: int
    raw_hash: bytes


@dataclass(frozen=True)
class VelocityAssessment:
    """Decision emitted by sliding-window mutation-loop detector."""

    blocked: bool
    reason: str
    retry_count: int
    distinct_mutations: int
    bucket_key: tuple[str, str, str]


class VelocityTracker:
    """Sliding-window (ip_prefix, session, route, payload_simhash) ARTEX detector."""

    def __init__(
        self,
        *,
        window_seconds: float = 5.0,
        max_retries_in_window: int = 5,
        min_mutation_variants: int = 3,
        max_simhash_distance: int = 24,
    ) -> None:
        self.window_seconds = window_seconds
        self.max_retries_in_window = max_retries_in_window
        self.min_mutation_variants = min_mutation_variants
        self.max_simhash_distance = max_simhash_distance
        self._lock = threading.Lock()
        self._events: dict[tuple[str, str, str], deque[_RetryEvent]] = defaultdict(deque)
        self._nav_history: dict[str, deque[str]] = defaultdict(lambda: deque(maxlen=16))

    def record_navigation(self, session_id: str, route: str) -> None:
        with self._lock:
            self._nav_history[session_id].append(route)

    def get_navigation_history(self, session_id: str) -> list[str]:
        with self._lock:
            return list(self._nav_history.get(session_id, ()))

    def observe(
        self,
        *,
        client_ip: str,
        session_id: str,
        route: str,
        payload: bytes | str,
        status_code: int,
        now: float | None = None,
    ) -> VelocityAssessment:
        """Record an error retry and flag rapid 1-5s ARTEX iterative mutation loops."""
        ts = time.monotonic() if now is None else now
        bucket = (ip_prefix(client_ip), session_id or "anon", route)

        if status_code not in ARTEX_ERROR_CODES:
            return VelocityAssessment(
                blocked=False,
                reason="ok",
                retry_count=0,
                distinct_mutations=0,
                bucket_key=bucket,
            )

        simhash = compute_payload_simhash(payload)
        raw_hash = hashlib.blake2b(
            payload.encode("utf-8") if isinstance(payload, str) else payload,
            digest_size=8,
        ).digest()

        with self._lock:
            dq = self._events[bucket]
            dq.append(_RetryEvent(ts=ts, status_code=status_code, simhash=simhash, raw_hash=raw_hash))
            cutoff = ts - self.window_seconds
            while dq and dq[0].ts < cutoff:
                dq.popleft()

            count = len(dq)
            distinct_raw = len({ev.raw_hash for ev in dq})
            near_mutations = 0
            if count >= 2:
                anchor = dq[0].simhash
                for ev in list(dq)[1:]:
                    if ev.raw_hash != dq[0].raw_hash and hamming_distance(anchor, ev.simhash) <= self.max_simhash_distance:
                        near_mutations += 1

            blocked = count >= self.max_retries_in_window and (
                distinct_raw >= self.min_mutation_variants or near_mutations >= 2
            )
            reason = "artex_iterative_mutation_loop" if blocked else "within_threshold"
            return VelocityAssessment(
                blocked=blocked,
                reason=reason,
                retry_count=count,
                distinct_mutations=distinct_raw,
                bucket_key=bucket,
            )
