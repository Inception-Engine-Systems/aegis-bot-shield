# aegis-bot-shield

[![GitHub Marketplace](https://img.shields.io/badge/Marketplace-Aegis_Bot_Shield_PR_and_Prompt_Gate-0f0f11?style=flat-square&logo=githubactions&logoColor=dafa9c)](https://github.com/marketplace/actions/aegis-bot-shield-pr-and-prompt-gate) [![Live Unicode X-Ray](https://img.shields.io/badge/HF_Space-Aegis_Bot_Shield_X--Ray-34d399?style=flat-square&logo=huggingface&logoColor=black)](https://huggingface.co/spaces/inception-Engine-Systems/aegis-bot-shield-xray) [![DOI](https://img.shields.io/badge/DOI-10.5281%2Fzenodo.25301477-1f6f50?style=flat-square)](https://doi.org/10.5281/zenodo.25301477) [![Benchmark](https://img.shields.io/badge/Benchmark-108_vectors-ffcc4d?style=flat-square&logo=huggingface&logoColor=black)](https://huggingface.co/datasets/inception-Engine-Systems/aegis-bot-shield-bench) [![MCP Registry](https://img.shields.io/badge/MCP_Registry-systems.inceptionengine-2563eb?style=flat-square)](https://registry.modelcontextprotocol.io/v0/servers?search=aegis-bot-shield) [![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/Inception-Engine-Systems/aegis-bot-shield/badge)](https://securityscorecards.dev/viewer/?uri=github.com/Inception-Engine-Systems/aegis-bot-shield) [![Software Heritage](https://archive.softwareheritage.org/badge/origin/https://github.com/Inception-Engine-Systems/aegis-bot-shield/)](https://archive.softwareheritage.org/browse/origin/?origin_url=https://github.com/Inception-Engine-Systems/aegis-bot-shield) [![License](https://img.shields.io/badge/License-Apache_2.0-1f6f50?style=flat-square)](LICENSE)

**Drop-in ARTEX-era and agentic defense toolkit for GitHub repositories, Python ASGI/FastAPI applications, and Cloudflare Workers.**

Built by **Inception Engine Systems** to cover the operational gaps where generic web bot fight modes and proof-of-work gates do not reach.

- **GitHub Actions Marketplace:** https://github.com/marketplace/actions/aegis-bot-shield-pr-and-prompt-gate
- **Interactive Hugging Face X-Ray Space:** https://huggingface.co/spaces/inception-Engine-Systems/aegis-bot-shield-xray
- **Live Optical Unicode X-Ray & Passport Lab (Zero Login, 100% Client-Side):** https://inception-engine-systems.github.io/aegis-bot-shield/
- **Archival Release (CERN Zenodo):** https://doi.org/10.5281/zenodo.25301477 (record: https://zenodo.org/records/25301477)
- **UNESCO Software Heritage Code Vault:** https://archive.softwareheritage.org/browse/origin/?origin_url=https://github.com/Inception-Engine-Systems/aegis-bot-shield
- **Official MCP Registry Entry:** https://registry.modelcontextprotocol.io/v0/servers?search=aegis-bot-shield
- **Benchmark Dataset (Hugging Face, 108 adversarial and positive vectors):** https://huggingface.co/datasets/inception-Engine-Systems/aegis-bot-shield-bench
- **Security Policy:** [SECURITY.md](SECURITY.md)
- **Drop-In GitHub Action:** `uses: Inception-Engine-Systems/aegis-bot-shield@v1.1.0`

## Four Defensive Modules

1. **GitHub PR & Issue AI-Slop / Sybil Bot Gate** (`aegis_bot_shield.github_gate` + `github-action/bot-shield.yml`):
   - Behavioral scoring across PR burst velocity, boilerplate diff-to-test ratio, ghost/copycat commit metadata, and optional offline HMAC-salted contributor verification.
2. **Agentic Velocity & Iterative-Retry Detector** (`aegis_bot_shield.velocity`):
   - Detects the FBI `I-120526-PSA` ARTEX fingerprint: sliding-window `(ip_prefix, session, route, payload_simhash)` mutation-loop tracking across rapid `1-5s` `401/403/404/422` retries, plus headless/Playwright header and navigation-graph coherence checks (`artex-auth-pentest` and spoofed User-Agents).
3. **Sub-2ms Indirect Prompt-Injection & MCP Tool-Call Edge Filter** (`aegis_bot_shield.prompt_filter` + `edge/cloudflare_worker.ts`):
   - Strips Unicode Tags (`U+E0000..U+E007F`), zero-width and bidi override smuggling, hidden HTML/Markdown instruction overrides, and poisoned MCP tool-description payloads in under 2ms with zero external calls.
4. **Short-Lived Agent Passports & Signed SOAR Containment** (`aegis_bot_shield.passport`, `aegis_bot_shield.soar`, `aegis_bot_shield.asgi`):
   - Pure ASGI middleware enforcing `<=300s` HMAC-SHA256 scoped machine passports (`aud`, `scope`, `exp`, `jti` anti-replay cache) and emitting `HMAC-SHA256` signed containment webhooks formatted for Slack, PagerDuty, and Cloudflare WAF.

## Zero-Egress Guarantee

- Pure Python 3.11+ standard library with zero external runtime dependencies.
- Zero telemetry, zero external API calls during inspection, works completely offline in CI, ASGI apps, or Cloudflare edge workers.

## Quick Start (ASGI / FastAPI)

```python
from aegis_bot_shield import AegisBotShieldMiddleware, mint_passport

# Wrap any ASGI / FastAPI app
app = AegisBotShieldMiddleware(
    app,
    passport_secret="replace-with-runtime-secret",
    protected_prefixes=("/api/agent/",),
    soar_secret="replace-with-soar-hmac-secret",
    soar_callback=lambda headers, body: None,
)

# Mint a short-lived 120s agent passport (hard cap: 300s)
token = mint_passport(
    secret="replace-with-runtime-secret",
    aud="billing-agent",
    scope="orders:write",
    ttl_seconds=120,
)
```

## SAFE-MCP Detection Rule Quickstart

Import `saf_mcp/detection-rule.yml` into any SAFE-MCP compatible scanner to flag Unicode tag-character smuggling in MCP tool descriptions and memory retrievals. Validate it against the 108-vector benchmark linked above.

## Live Verification API & MCP Server (10 Free Calls | x402 USDC | Pro API Key)

The local Python middleware and CLI operate completely offline with zero egress. When your CI pipeline or AI agent also wants optional remote SHA-256 bot-syndicate threat checks, deterministic constraint verification, or static CWE preflight, connect to the hosted verification gateway at `https://x402.inceptionengine.systems`:

1. **10 Free Trial Calls (Zero Signup):** Add `X-Trial-Mode: true` on `/x402/bot-reputation` or `/x402/constraint-verify`.

```bash
curl -X POST https://x402.inceptionengine.systems/x402/bot-reputation \
  -H "Content-Type: application/json" \
  -H "X-Trial-Mode: true" \
  -d '{"github_login": "example-contributor"}'
```

2. **Pro API Key ($49/mo via Stripe):** Subscribe at [Stripe Checkout](https://buy.stripe.com/7sY4gBd5n0el8u93dJ3cc00), redeem your key at `POST https://x402.inceptionengine.systems/v1/keys/redeem`, and pass `X-API-Key: <key>` across all verification tiers including `/x402/oracle`.
3. **Autonomous x402 USDC (Base Mainnet):** Pay per call on Base (`eip155:8453`, USDC `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`) to `0x0A1238eCCA70C38D679680F353160D9Fd2dcEEd0` using `PAYMENT-SIGNATURE` or `X-PAYMENT` (`$0.01` bot-reputation, `$0.05` constraint-verify, `$0.23` static CWE preflight).

**Discovery Manifests:**
- x402 Spec: `https://x402.inceptionengine.systems/.well-known/x402.json`
- MCP Manifest: `https://x402.inceptionengine.systems/.well-known/mcp.json`
- Bazaar Catalog: `https://x402.inceptionengine.systems/x402/bazaar.json`
- LLM Index: `https://x402.inceptionengine.systems/llms.txt`

## Citation

If you use this software or benchmark, please cite it using [CITATION.cff](CITATION.cff) (DOI `10.5281/zenodo.25301477`, version 1.1.0).

## License

Apache-2.0 - see [LICENSE](LICENSE).
