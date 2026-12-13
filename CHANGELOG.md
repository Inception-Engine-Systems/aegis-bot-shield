# Changelog

## v1.1.0 - 2026-12-13

- **SAF-MCP Detection Rule & Measured Evaluation (`saf_mcp/`)**: Added `saf_mcp/detection-rule.yml` (`SAF-MCP-AEGIS-001`), `saf_mcp/test_detection_rule.py`, and measured benchmark results in `saf_mcp/test-results.json` for `saf-mcp #245/#246`.

## v0.1.0 - 2026-12-09

- **Sub-2ms Prompt-Smuggling & MCP Filter (`aegis_bot_shield.prompt_filter` + `edge/cloudflare_worker.ts`)**: Strips invisible Unicode Tag Plane (`U+E0000..U+E007F`), zero-width/bidi overrides, hidden HTML/Markdown instruction overrides, and poisoned MCP tool schemas (`0.083ms` avg benchmark).
- **Agentic Iterative-Retry Detector (`aegis_bot_shield.velocity`)**: Sliding-window `(ip_prefix, session, route, payload_simhash)` mutation-loop and headless browser coherence detector.
- **Short-Lived HMAC-SHA256 Agent Passports (`aegis_bot_shield.passport` + `asgi.py`)**: Enforces `<=300s` scoped tokens (`aud`, `scope`, `iat`, `exp`, `jti` anti-replay cache) and signed containment webhooks (`soar.py`).
- **100% Client-Side Optical Unicode X-Ray & Passport Lab (`docs/index.html`)**: Zero-login GitHub Pages micro-app decoding hidden Tag Plane payloads inline and minting/verifying WebCrypto HMAC-SHA256 passports.
- **Marketplace Composite GitHub Action (`action.yml`)**: Reusable PR & issue behavioral/prompt-smuggling gate.
