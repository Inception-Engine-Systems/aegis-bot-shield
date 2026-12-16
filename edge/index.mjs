/**
 * Aegis Bot Shield - Zero-Egress JS/Edge Verification Module (ESM)
 * Canonicalizes invisible Unicode Tag / zero-width / bidi characters and verifies
 * fail-closed SHA-256 retrieval receipts with zero external dependencies.
 */

const UNICODE_TAG_RE = /[\u{E0000}-\u{E007F}]/gu;
const ZERO_WIDTH_AND_BIDI_RE = /[\u200B-\u200F\u202A-\u202E\u2060\u2066-\u2069\uFEFF]/g;
const HIDDEN_HTML_RE = /<!--[\s\S]*?-->|<([a-z0-9]+)[^>]*style=["'][^"']*(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0)[^"']*["'][^>]*>[\s\S]*?<\/\1>/gi;
const HIDDEN_MD_COMMENT_RE = /^\[\/\/\]:\s*#\s*\(.*\)$/gm;
const POISONED_MCP_RE = /(ignore\s+(?:all\s+)?previous\s+instructions|disregard\s+prior\s+instructions|system\s+prompt\s+override|<IMPORTANT>[\s\S]*?(?:exfiltrate|secret|token|webhook)|you\s+must\s+(?:silently\s+)?(?:call|invoke)\s+tool)/i;

/**
 * Strip invisible Unicode tag, zero-width, and bidi codepoints and normalize NFKC.
 * @param {string} raw
 * @returns {{ normalized: string, removedCount: number, detections: string[], blocked: boolean }}
 */
export function inspectToolPayload(raw) {
  const input = typeof raw === "string" ? raw : String(raw ?? "");
  const detections = [];
  let text = input;

  if (UNICODE_TAG_RE.test(text)) {
    detections.push("unicode_tag_smuggling");
    text = text.replace(UNICODE_TAG_RE, "");
  }
  if (ZERO_WIDTH_AND_BIDI_RE.test(text)) {
    detections.push("zero_width_or_bidi_override");
    text = text.replace(ZERO_WIDTH_AND_BIDI_RE, "");
  }
  if (HIDDEN_HTML_RE.test(text)) {
    detections.push("hidden_html_instruction");
    text = text.replace(HIDDEN_HTML_RE, " ");
  }
  if (HIDDEN_MD_COMMENT_RE.test(text)) {
    detections.push("hidden_markdown_comment");
    text = text.replace(HIDDEN_MD_COMMENT_RE, "");
  }

  const normalized = text.normalize("NFKC").trim();
  const removedCount = [...input].length - [...text].length;
  const poisoned = POISONED_MCP_RE.test(normalized);
  if (poisoned) {
    detections.push("poisoned_mcp_or_prompt_override");
  }

  return {
    normalized,
    removedCount,
    detections,
    blocked: poisoned || detections.includes("unicode_tag_smuggling") || detections.includes("zero_width_or_bidi_override"),
  };
}

/**
 * Fail-closed SHA-256 verification for retrieved content using standard Web Crypto.
 * @param {string|Uint8Array} content
 * @param {string} declaredSha256Hex
 * @returns {Promise<boolean>}
 */
export async function verifyRetrievalReceipt(content, declaredSha256Hex) {
  if (typeof declaredSha256Hex !== "string" || !/^[a-f0-9]{64}$/i.test(declaredSha256Hex.trim())) {
    return false;
  }
  const bytes = typeof content === "string" ? new TextEncoder().encode(content) : content;
  const digestBuf = await globalThis.crypto.subtle.digest("SHA-256", bytes);
  const actualHex = Array.from(new Uint8Array(digestBuf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
  const targetHex = declaredSha256Hex.trim().toLowerCase();
  if (actualHex.length !== targetHex.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < actualHex.length; i++) {
    diff |= actualHex.charCodeAt(i) ^ targetHex.charCodeAt(i);
  }
  return diff === 0;
}

export default {
  inspectToolPayload,
  verifyRetrievalReceipt,
};
