"""Short-lived HMAC-SHA256 agent passports (TTL <= 300s) with jti anti-replay."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import threading
import time
from dataclasses import dataclass

MAX_PASSPORT_TTL_SECONDS = 300


class PassportError(ValueError):
    """Raised when an agent passport fails minting or verification."""


@dataclass(frozen=True)
class PassportClaims:
    """Verified short-lived agent passport claims."""

    aud: str
    scope: str
    iat: int
    exp: int
    jti: str


class ReplayCache:
    """Thread-safe anti-replay cache tracking consumed jti identifiers until exp."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._seen: dict[str, int] = {}

    def check_and_record(self, jti: str, exp: int, now: int | None = None) -> bool:
        """Return True if jti is fresh and record it; False if already replayed."""
        ts = int(time.time()) if now is None else int(now)
        with self._lock:
            expired = [k for k, v in self._seen.items() if v < ts]
            for k in expired:
                del self._seen[k]
            if jti in self._seen:
                return False
            self._seen[jti] = int(exp)
            return True


def _b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64u_decode(text: str) -> bytes:
    pad = "=" * ((4 - len(text) % 4) % 4)
    return base64.urlsafe_b64decode(text + pad)


def mint_passport(
    *,
    secret: str,
    aud: str,
    scope: str,
    ttl_seconds: int = 120,
    jti: str | None = None,
    now: int | None = None,
) -> str:
    """Mint a short-lived HMAC-SHA256 agent passport with TTL <= 300s."""
    if not secret:
        raise PassportError("secret must be non-empty")
    if ttl_seconds <= 0 or ttl_seconds > MAX_PASSPORT_TTL_SECONDS:
        raise PassportError(f"ttl_seconds must be between 1 and {MAX_PASSPORT_TTL_SECONDS}")
    if not aud or not scope:
        raise PassportError("aud and scope are required")

    iat = int(time.time()) if now is None else int(now)
    claims = {
        "aud": aud,
        "scope": scope,
        "iat": iat,
        "exp": iat + int(ttl_seconds),
        "jti": jti or secrets.token_urlsafe(16),
    }
    payload_b64 = _b64u_encode(json.dumps(claims, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    sig = hmac.new(secret.encode("utf-8"), payload_b64.encode("ascii"), hashlib.sha256).digest()
    return f"{payload_b64}.{_b64u_encode(sig)}"


def verify_passport(
    token: str,
    *,
    secret: str,
    required_aud: str | None = None,
    required_scope: str | None = None,
    replay_cache: ReplayCache | None = None,
    now: int | None = None,
) -> PassportClaims:
    """Verify passport signature, <=300s TTL window, audience, scope, and jti anti-replay."""
    if not token or "." not in token:
        raise PassportError("malformed passport token")

    try:
        payload_b64, sig_b64 = token.split(".", 1)
    except ValueError as exc:
        raise PassportError("malformed passport token") from exc

    expected_sig = _b64u_encode(
        hmac.new(secret.encode("utf-8"), payload_b64.encode("ascii"), hashlib.sha256).digest()
    )
    if not hmac.compare_digest(expected_sig, sig_b64):
        raise PassportError("invalid passport signature")

    try:
        data = json.loads(_b64u_decode(payload_b64).decode("utf-8"))
    except Exception as exc:
        raise PassportError("invalid passport payload") from exc

    for key in ("aud", "scope", "iat", "exp", "jti"):
        if key not in data:
            raise PassportError(f"missing claim: {key}")

    iat = int(data["iat"])
    exp = int(data["exp"])
    if exp <= iat or (exp - iat) > MAX_PASSPORT_TTL_SECONDS:
        raise PassportError("passport TTL exceeds 300s maximum")

    ts = int(time.time()) if now is None else int(now)
    if ts >= exp:
        raise PassportError("passport expired")

    if required_aud and data["aud"] != required_aud:
        raise PassportError("passport audience mismatch")

    if required_scope:
        granted = set(str(data["scope"]).split())
        if required_scope not in granted:
            raise PassportError("insufficient passport scope")

    jti = str(data["jti"])
    if replay_cache is not None and not replay_cache.check_and_record(jti, exp, now=ts):
        raise PassportError("passport jti replay detected")

    return PassportClaims(
        aud=str(data["aud"]),
        scope=str(data["scope"]),
        iat=iat,
        exp=exp,
        jti=jti,
    )
