"""Drop-in pure-ASGI 3.0 middleware integrating Passport, Velocity/ARTEX, Prompt Filter, and SOAR."""

from __future__ import annotations

import json
from typing import Any, Awaitable, Callable, Sequence

from .passport import PassportError, ReplayCache, verify_passport
from .prompt_filter import inspect_prompt_or_tool_payload
from .soar import build_containment_payload, sign_soar_payload
from .velocity import VelocityTracker, inspect_request_coherence

ASGIApp = Callable[[dict[str, Any], Callable[[], Awaitable[dict[str, Any]]], Callable[[dict[str, Any]], Awaitable[None]]], Awaitable[None]]
SoarCallback = Callable[[dict[str, str], bytes], None]


async def _send_json_error(send: Callable[[dict[str, Any]], Awaitable[None]], status: int, detail: dict[str, Any]) -> None:
    body = json.dumps(detail, separators=(",", ":")).encode("utf-8")
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode("ascii")),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body, "more_body": False})


class AegisBotShieldMiddleware:
    """Zero-dependency ASGI middleware for FastAPI, Starlette, or raw ASGI servers."""

    def __init__(
        self,
        app: ASGIApp,
        *,
        passport_secret: str = "",
        protected_prefixes: Sequence[str] = (),
        required_aud: str | None = None,
        required_scope: str | None = None,
        velocity_tracker: VelocityTracker | None = None,
        soar_secret: str = "",
        soar_platform: str = "cloudflare_waf",
        soar_callback: SoarCallback | None = None,
    ) -> None:
        self.app = app
        self.passport_secret = passport_secret
        self.protected_prefixes = tuple(protected_prefixes)
        self.required_aud = required_aud
        self.required_scope = required_scope
        self.replay_cache = ReplayCache()
        self.velocity_tracker = velocity_tracker or VelocityTracker()
        self.soar_secret = soar_secret
        self.soar_platform = soar_platform
        self.soar_callback = soar_callback

    def _emit_soar(self, reason: str, client_ip: str, path: str, meta: dict[str, Any]) -> None:
        if not self.soar_callback or not self.soar_secret:
            return
        payload = build_containment_payload(
            self.soar_platform,
            reason=reason,
            client_ip=client_ip,
            route=path,
            metadata=meta,
        )
        headers, body = sign_soar_payload(payload, secret=self.soar_secret)
        self.soar_callback(headers, body)

    async def __call__(
        self,
        scope: dict[str, Any],
        receive: Callable[[], Awaitable[dict[str, Any]]],
        send: Callable[[dict[str, Any]], Awaitable[None]],
    ) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        method = str(scope.get("method", "GET")).upper()
        path = str(scope.get("path", "/"))
        raw_headers = {
            k.decode("latin-1").lower(): v.decode("latin-1")
            for k, v in scope.get("headers", [])
        }
        client = scope.get("client")
        client_ip = str(client[0]) if isinstance(client, (list, tuple)) and client else "0.0.0.0"
        session_id = raw_headers.get("x-session-id", client_ip)

        # 1. Coherence & ARTEX automation header check
        prior = self.velocity_tracker.get_navigation_history(session_id)
        coherence = inspect_request_coherence(raw_headers, method, path, prior_routes=prior)
        if coherence.suspicious:
            self._emit_soar("artex_coherence_block", client_ip, path, {"reasons": coherence.reasons})
            await _send_json_error(
                send,
                403,
                {"error": "aegis_coherence_blocked", "reasons": coherence.reasons},
            )
            return

        # 2. Short-lived Agent Passport check on protected prefixes
        if self.protected_prefixes and any(path.startswith(p) for p in self.protected_prefixes):
            auth_header = raw_headers.get("authorization", "")
            token = auth_header[7:].strip() if auth_header.lower().startswith("bearer ") else raw_headers.get("x-agent-passport", "")
            try:
                verify_passport(
                    token,
                    secret=self.passport_secret,
                    required_aud=self.required_aud,
                    required_scope=self.required_scope,
                    replay_cache=self.replay_cache,
                )
            except PassportError as exc:
                self._emit_soar("passport_rejected", client_ip, path, {"detail": str(exc)})
                await _send_json_error(send, 401, {"error": "invalid_agent_passport", "detail": str(exc)})
                return

        # 3. Buffer request body for prompt-injection filter & velocity tracking
        body_chunks: list[bytes] = []
        more_body = True
        while more_body:
            msg = await receive()
            if msg.get("type") == "http.request":
                body_chunks.append(msg.get("body", b""))
                more_body = bool(msg.get("more_body", False))
            else:
                more_body = False
        body_bytes = b"".join(body_chunks)

        if body_bytes:
            content_type = raw_headers.get("content-type", "").lower()
            if "json" in content_type or "text" in content_type or not content_type:
                pf = inspect_prompt_or_tool_payload(body_bytes.decode("utf-8", errors="ignore"))
                if pf.blocked:
                    self._emit_soar("prompt_injection_blocked", client_ip, path, {"detections": pf.detections})
                    await _send_json_error(
                        send,
                        403,
                        {"error": "aegis_prompt_injection_blocked", "detections": pf.detections},
                    )
                    return

        if method == "GET":
            self.velocity_tracker.record_navigation(session_id, path)

        body_sent = False

        async def replay_receive() -> dict[str, Any]:
            nonlocal body_sent
            if not body_sent:
                body_sent = True
                return {"type": "http.request", "body": body_bytes, "more_body": False}
            return {"type": "http.disconnect"}

        blocked_response_sent = False

        async def capture_send(message: dict[str, Any]) -> None:
            nonlocal blocked_response_sent
            if blocked_response_sent:
                return
            if message.get("type") == "http.response.start":
                response_status = int(message.get("status", 200))
                assessment = self.velocity_tracker.observe(
                    client_ip=client_ip,
                    session_id=session_id,
                    route=path,
                    payload=body_bytes,
                    status_code=response_status,
                )
                if assessment.blocked:
                    blocked_response_sent = True
                    self._emit_soar(
                        assessment.reason,
                        client_ip,
                        path,
                        {"retries": assessment.retry_count, "variants": assessment.distinct_mutations},
                    )
                    await _send_json_error(
                        send,
                        429,
                        {"error": "aegis_velocity_blocked", "reason": assessment.reason},
                    )
                    return
            await send(message)

        await self.app(scope, replay_receive, capture_send)
