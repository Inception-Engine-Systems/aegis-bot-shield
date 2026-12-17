/**
 * Aegis Bot Shield - Cloudflare Worker Edge Prompt-Injection & MCP Filter
 * Zero-egress sub-2ms inspection before forwarding to origin.
 */

export interface Env {
  AEGIS_BLOCK_MODE?: "block" | "sanitize";
}

const UNICODE_TAG_RE = /[\u{E0000}-\u{E007F}]/gu;
const ZERO_WIDTH_AND_BIDI_RE = /[\u200B-\u200F\u202A-\u202E\u2060\u2066-\u2069\uFEFF]/g;
const HIDDEN_HTML_RE = /<!--[\s\S]*?-->|<([a-z0-9]+)[^>]*style=["'][^"']*(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0)[^"']*["'][^>]*>[\s\S]*?<\/\1>/gi;
const HIDDEN_MD_COMMENT_RE = /^\[\/\/\]:\s*#\s*\(.*\)$/gm;
const POISONED_MCP_RE = /(ignore\s+(?:all\s+)?previous\s+instructions|disregard\s+prior\s+instructions|system\s+prompt\s+override|<IMPORTANT>[\s\S]*?(?:exfiltrate|secret|token|webhook)|you\s+must\s+(?:silently\s+)?(?:call|invoke)\s+tool)/i;

export interface EdgeFilterResult {
  sanitized: string;
  blocked: boolean;
  detections: string[];
}

export function inspectPayload(raw: string): EdgeFilterResult {
  const detections: string[] = [];
  let text = raw;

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

  text = text.normalize("NFKC");

  const poisoned = POISONED_MCP_RE.test(text);
  if (poisoned) {
    detections.push("poisoned_mcp_or_prompt_override");
  }

  return {
    sanitized: text.trim(),
    blocked: poisoned || detections.includes("unicode_tag_smuggling"),
    detections,
  };
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    if (request.method === "GET" || request.method === "HEAD") {
      return fetch(request);
    }

    const contentType = request.headers.get("content-type") || "";
    if (!contentType.includes("json") && !contentType.includes("text")) {
      return fetch(request);
    }

    const bodyText = await request.text();
    const result = inspectPayload(bodyText);
    const mode = env.AEGIS_BLOCK_MODE || "block";

    if (result.blocked && mode === "block") {
      return new Response(
        JSON.stringify({
          error: "blocked_by_aegis_bot_shield",
          detections: result.detections,
        }),
        {
          status: 403,
          headers: { "content-type": "application/json" },
        }
      );
    }

    const forwarded = new Request(request, {
      body: result.detections.length > 0 ? result.sanitized : bodyText,
    });
    return fetch(forwarded);
  },
};
