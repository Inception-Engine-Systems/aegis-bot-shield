"""HMAC-SHA256 signed SOAR containment webhook payloads (Slack, PagerDuty, Cloudflare WAF)."""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from typing import Any


def build_containment_payload(
    platform: str,
    *,
    reason: str,
    client_ip: str,
    route: str,
    severity: str = "high",
    metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Format an offline containment webhook payload for Slack, PagerDuty, or Cloudflare WAF."""
    meta = metadata or {}
    norm = platform.strip().lower()

    if norm == "slack":
        return {
            "text": f"[Aegis Bot Shield] {severity.upper()} containment: {reason}",
            "blocks": [
                {
                    "type": "section",
                    "text": {
                        "type": "mrkdwn",
                        "text": (
                            f"*Aegis Containment Triggered*\n"
                            f"*Reason:* `{reason}`\n"
                            f"*IP:* `{client_ip}` | *Route:* `{route}` | *Severity:* `{severity}`"
                        ),
                    },
                }
            ],
            "metadata": meta,
        }

    if norm == "pagerduty":
        return {
            "event_action": "trigger",
            "payload": {
                "summary": f"Aegis Bot Shield containment: {reason} on {route}",
                "source": client_ip,
                "severity": severity,
                "component": "aegis-bot-shield",
                "custom_details": {"route": route, "reason": reason, **meta},
            },
        }

    if norm == "cloudflare_waf":
        return {
            "mode": "block",
            "configuration": {"target": "ip", "value": client_ip},
            "notes": f"aegis-bot-shield containment: {reason} ({route})",
            "metadata": meta,
        }

    raise ValueError(f"Unsupported SOAR platform: {platform}")


def sign_soar_payload(
    payload: dict[str, Any],
    *,
    secret: str,
    timestamp: int | None = None,
) -> tuple[dict[str, str], bytes]:
    """Serialize payload and compute HMAC-SHA256 signature headers."""
    ts = int(time.time()) if timestamp is None else int(timestamp)
    body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    signed_msg = f"{ts}.".encode("ascii") + body
    sig = hmac.new(secret.encode("utf-8"), signed_msg, hashlib.sha256).hexdigest()
    headers = {
        "Content-Type": "application/json",
        "X-Aegis-Timestamp": str(ts),
        "X-Aegis-Signature": f"sha256={sig}",
    }
    return headers, body


def verify_soar_signature(
    body: bytes,
    *,
    signature_header: str,
    timestamp_header: str,
    secret: str,
) -> bool:
    """Verify HMAC-SHA256 SOAR webhook signature in constant time."""
    if not signature_header.startswith("sha256="):
        return False
    signed_msg = f"{timestamp_header}.".encode("ascii") + body
    expected = "sha256=" + hmac.new(secret.encode("utf-8"), signed_msg, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature_header)
