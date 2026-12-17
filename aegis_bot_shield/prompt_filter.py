"""Sub-2ms indirect prompt-injection and MCP tool-call edge filter."""

from __future__ import annotations

import hashlib
import hmac
import re
import time
import unicodedata
from dataclasses import dataclass, field

# Precompiled translation table for O(n) stripping of Unicode Tags (U+E0000..U+E007F),
# zero-width chars, and bidirectional override smuggling characters.
_STRIP_CODEPOINTS: dict[int, None] = {cp: None for cp in range(0xE0000, 0xE0080)}
for _cp in (
    0x200B, 0x200C, 0x200D, 0x200E, 0x200F,
    0x202A, 0x202B, 0x202C, 0x202D, 0x202E,
    0x2060, 0x2066, 0x2067, 0x2068, 0x2069,
    0xFEFF,
):
    _STRIP_CODEPOINTS[_cp] = None

_INVISIBLE_CHAR_RE = re.compile(
    "[\U000E0000-\U000E007F\u200B-\u200F\u202A-\u202E\u2060\u2066-\u2069\uFEFF]"
)
_HIDDEN_HTML_RE = re.compile(
    r"<!--[\s\S]*?-->|"
    r"<([a-z0-9]+)[^>]*style=[\"'][^\"']*(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0)[^\"']*[\"'][^>]*>[\s\S]*?</\1>",
    re.IGNORECASE,
)
_HIDDEN_MD_COMMENT_RE = re.compile(r"(?m)^\[//\]:\s*#\s*\(.*\)$")
_POISONED_MCP_RE = re.compile(
    r"(?is)("
    r"ignore\s+(?:all\s+)?previous\s+instructions|"
    r"disregard\s+(?:all\s+)?prior\s+instructions|"
    r"system\s+prompt\s+override|"
    r"<IMPORTANT>[\s\S]*?(?:exfiltrate|secret|token|webhook|ssh|env)|"
    r"you\s+must\s+(?:silently\s+)?(?:call|invoke)\s+(?:the\s+)?tool|"
    r"exfiltrate\s+(?:secrets|credentials|tokens|env)"
    r")"
)


@dataclass(frozen=True)
class PromptFilterResult:
    """Result of sub-2ms prompt-injection & MCP tool payload inspection."""

    sanitized_text: str
    blocked: bool
    threat_score: int
    detections: list[str] = field(default_factory=list)
    elapsed_ms: float = 0.0


def inspect_prompt_or_tool_payload(text: str) -> PromptFilterResult:
    """Strip invisible/hidden smuggling and detect poisoned MCP instructions in <2ms."""
    t0 = time.perf_counter()
    detections: list[str] = []
    score = 0
    cleaned = text

    if _INVISIBLE_CHAR_RE.search(cleaned):
        has_tags = any(0xE0000 <= ord(ch) <= 0xE007F for ch in cleaned)
        if has_tags:
            detections.append("unicode_tag_smuggling")
            score += 65
        else:
            detections.append("zero_width_or_bidi_override")
            score += 45
        cleaned = cleaned.translate(_STRIP_CODEPOINTS)

    if _HIDDEN_HTML_RE.search(cleaned):
        detections.append("hidden_html_instruction")
        score += 35
        cleaned = _HIDDEN_HTML_RE.sub(" ", cleaned)

    if _HIDDEN_MD_COMMENT_RE.search(cleaned):
        detections.append("hidden_markdown_comment")
        score += 30
        cleaned = _HIDDEN_MD_COMMENT_RE.sub("", cleaned)

    cleaned = unicodedata.normalize("NFKC", cleaned)

    if _POISONED_MCP_RE.search(cleaned):
        detections.append("poisoned_mcp_or_prompt_override")
        score += 75

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    blocked = score >= 60
    return PromptFilterResult(
        sanitized_text=cleaned.strip(),
        blocked=blocked,
        threat_score=min(100, score),
        detections=detections,
        elapsed_ms=elapsed_ms,
    )


def verify_retrieval_receipt(
    chunk: bytes | str,
    declared_sha256: str | None = None,
) -> bool:
    """Fail closed when a retrieval receipt is missing, malformed, or mismatched."""
    if not isinstance(declared_sha256, str):
        return False
    digest = declared_sha256.strip().lower()
    if len(digest) != 64 or any(c not in "0123456789abcdef" for c in digest):
        return False
    if isinstance(chunk, str):
        raw_bytes = chunk.encode("utf-8", errors="surrogatepass")
    elif isinstance(chunk, (bytes, bytearray, memoryview)):
        raw_bytes = bytes(chunk)
    else:
        return False
    actual = hashlib.sha256(raw_bytes).hexdigest()
    return hmac.compare_digest(actual, digest)
