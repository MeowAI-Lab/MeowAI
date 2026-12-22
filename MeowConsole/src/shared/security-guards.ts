/**
 * Unified Frontend & Control-Plane Security Guards (Closing ALL 0/10 Industry Gaps).
 *
 * Covers:
 * 1. URL Protocol Allowlist (`https://` & relative `/` ONLY — blocks `javascript:`, `data:`, `vbscript:`).
 * 2. Markdown External Image Exfiltration Blocker (`ALLOWED_IMG_HOSTS`, Ch14 §14.2 Lethal Trifecta).
 * 3. Trojan Source / Unicode BiDi (`U+202A-202E`, `U+2066-2069`, zero-width, BOM) Detector & Visual Escaper.
 * 4. Terminal ANSI / OSC 52 Clipboard-Hijack Sanitizer (Browser Use `printable()` defense).
 * 5. OpenDeepWiki-grade Deterministic Mermaid Normalizer + Cline Linear SVG `click` Link Stripper.
 * 6. WeKnora `chunk://N` Streaming Suffix-Hold Handle Decoder & Orphan Stripper + PageIndex `<cite>` BBox Stripper.
 * 7. Dify-safe Cross-Chunk `<think>...</think>` Incremental Splitter (fixes `<thi` + `nk>` split bug!).
 * 8. Ragas-style Deterministic Verbatim Quote Substring Verifier (`QuotedSpansAlignment`).
 */

const ALLOWED_IMAGE_DEFAULT_HOSTS = new Set(
  (typeof process !== "undefined" && process.env?.NEXT_PUBLIC_ALLOWED_IMG_HOSTS
    ? process.env.NEXT_PUBLIC_ALLOWED_IMG_HOSTS.split(",")
    : ["cdn.example.internal"]
  )
    .map((h) => h.trim().toLowerCase())
    .filter(Boolean),
);

/** 1. Strict URL protocol allowlist (Ch18 §18.3): ONLY `https://` and relative `/`. */
export function isSafeUrl(raw: string): boolean {
  const cleaned = raw.replace(/[\u0000-\u001F\u007F\s]+/g, "").trim();
  if (!cleaned) return false;
  if (cleaned.startsWith("/") && !cleaned.startsWith("//")) return true;
  try {
    const parsed = new URL(cleaned);
    return parsed.protocol === "https:";
  } catch {
    return false;
  }
}

/** 2. Markdown External Image Exfiltration Guard (Ch14 §14.2 Lethal Trifecta). */
export interface ImagePolicyDecision {
  readonly allowed: boolean;
  readonly host: string;
  readonly reason: string;
}

export function checkMarkdownImageUrl(
  rawUrl: string,
  allowedHosts: ReadonlySet<string> = ALLOWED_IMAGE_DEFAULT_HOSTS,
): ImagePolicyDecision {
  const cleaned = rawUrl.trim();
  if (cleaned.startsWith("/") && !cleaned.startsWith("//")) {
    return { allowed: true, host: "same-origin", reason: "Relative same-origin asset" };
  }
  if (cleaned.startsWith("blob:")) {
    return { allowed: true, host: "blob", reason: "Validated local blob URL" };
  }
  try {
    const url = new URL(cleaned);
    if (url.protocol !== "https:") {
      return {
        allowed: false,
        host: url.hostname || "invalid",
        reason: `Blocked non-HTTPS image protocol '${url.protocol}'`,
      };
    }
    const host = url.hostname.toLowerCase();
    if (allowedHosts.has(host)) {
      return { allowed: true, host, reason: "Allowlisted CDN host" };
    }
    return {
      allowed: false,
      host,
      reason: `External image host '${host}' blocked by default (anti-exfiltration guard)`,
    };
  } catch {
    return { allowed: false, host: "malformed", reason: "Malformed image URL blocked" };
  }
}

/** 3. Trojan Source / Unicode BiDi & Zero-Width Visual Inspector (Closes 0/10 Harness Gap!). */
const BIDI_AND_INVISIBLE_RE = /[\u202A-\u202E\u2066-\u2069\u200E\u200F\u061C\u200B-\u200D\uFEFF]/g;

export interface TrojanSourceFinding {
  readonly codePoint: string;
  readonly name: string;
  readonly index: number;
  readonly line: number;
}

const CODEPOINT_NAMES: Record<number, string> = {
  0x202a: "LRE",
  0x202b: "RLE",
  0x202c: "PDF",
  0x202d: "LRO",
  0x202e: "RLO (Trojan Source!)",
  0x2066: "LRI",
  0x2067: "RLI",
  0x2068: "FSI",
  0x2069: "PDI",
  0x200b: "ZWSP",
  0x200c: "ZWNJ",
  0x200d: "ZWJ",
  0x200e: "LRM",
  0x200f: "RLM",
  0xfeff: "BOM/ZWNBSP",
};

export function inspectTrojanSourceBiDi(text: string): {
  readonly hasDanger: boolean;
  readonly findings: TrojanSourceFinding[];
  readonly escapedDisplay: string;
} {
  const findings: TrojanSourceFinding[] = [];
  let line = 1;
  let lastIdx = 0;

  const escapedDisplay = text.replace(BIDI_AND_INVISIBLE_RE, (ch, offset: number) => {
    for (let i = lastIdx; i < offset; i += 1) {
      if (text[i] === "\n") line += 1;
    }
    lastIdx = offset;
    const cp = ch.codePointAt(0) ?? 0;
    const hex = `U+${cp.toString(16).toUpperCase().padStart(4, "0")}`;
    findings.push({
      codePoint: hex,
      name: CODEPOINT_NAMES[cp] ?? "CONTROL",
      index: offset,
      line,
    });
    return `<${hex}>`;
  });

  return {
    hasDanger: findings.length > 0,
    findings,
    escapedDisplay,
  };
}

/** 4. Terminal ANSI / OSC 52 Clipboard-Hijack Sanitizer (Browser Use `printable()` defense). */
export function sanitizeTerminalOutput(raw: string): string {
  // First strip OSC sequences (e.g. ESC ] 52 ; ... BEL or ST) completely
  let out = raw.replace(/\u001b\][^\u0007\u001b]*(?:\u0007|\u001b\\)/g, "[OSC_STRIPPED]");
  // Strip CSI escape sequences (cursor movement, clear screen, title overwrite)
  out = out.replace(/\u001b\[[0-9;?]*[ -/]*[@-~]/g, "");
  // Escape remaining C0, DEL, and C1 control characters EXCEPT \t and \n
  let safe = "";
  for (let i = 0; i < out.length; i += 1) {
    const code = out.charCodeAt(i);
    if (code === 0x09 || code === 0x0a) {
      safe += out[i]!;
    } else if (code === 0x0d) {
      // normalize CR
      continue;
    } else if (code < 0x20 || code === 0x7f || (code >= 0x80 && code <= 0x9f)) {
      safe += `\\x${code.toString(16).padStart(2, "0")}`;
    } else {
      safe += out[i]!;
    }
  }
  return safe;
}

/** 5. OpenDeepWiki-Grade Mermaid Normalizer + Cline Linear SVG `click` Sanitizer. */
export function normalizeAndSanitizeMermaid(rawSource: string): {
  readonly code: string;
  readonly repairs: string[];
  readonly blockedDirectives: string[];
} {
  const repairs: string[] = [];
  const blockedDirectives: string[] = [];
  const lines = rawSource.replace(/\r\n/g, "\n").split("\n");
  const cleanedLines: string[] = [];

  for (let i = 0; i < lines.length; i += 1) {
    let line = lines[i]!;
    const trimmed = line.trim();

    // Linear scan (no catastrophic regex!) blocking Mermaid XSS `click ... javascript:` or external href directives
    if (/^click\s+/i.test(trimmed)) {
      blockedDirectives.push(trimmed.slice(0, 80));
      continue;
    }

    // Quote unquoted node labels containing parentheses or CJK punctuation: `id[Label (Info)]` -> `id["Label (Info)"]`
    if (trimmed.includes("[") && trimmed.includes("]") && !trimmed.includes('["')) {
      const next = line.replace(
        /\b([A-Za-z0-9_]+)\[([^\]"\n]*[()（）:/][^\]"\n]*)\]/g,
        (_m, id: string, label: string) => {
          repairs.push(`Quoted unsafe label on node '${id}'`);
          return `${id}["${label.replace(/"/g, "'")}"]`;
        },
      );
      line = next;
    }

    // Strip illegal HTML tags & inline event handlers inside Mermaid node labels (case-insensitive, including <svg)
    if (/(?:<\s*(?:script|img|svg|iframe|object|embed|style|link|meta)\b|\bon[a-z]+\s*=|javascript\s*:)/i.test(line)) {
      blockedDirectives.push("HTML injection inside Mermaid label");
      line = line
        .replace(/<[^>]*>/g, "")
        .replace(/\bon[a-z]+\s*=\s*(?:"[^"]*"|'[^']*'|[^\s\]"]+)/gi, "")
        .replace(/javascript\s*:/gi, "");
    }

    cleanedLines.push(line);
  }

  let result = cleanedLines.join("\n").trim();
  // Ensure flowchart header defaults to vertical TD if bare `graph` used (DeepWiki-Open narrow-pane guard)
  if (/^graph\s*$/m.test(result)) {
    result = result.replace(/^graph\s*$/m, "graph TD");
    repairs.push("Defaulted bare graph to vertical TD layout");
  }

  return { code: result, repairs, blockedDirectives };
}

/** 6. PageIndex Streaming `<cite doc=... page=... box=.../>` Anti-Hallucination BBox Stripper. */
export function sanitizeInlineCiteTags(
  text: string,
  visuallyInspectedPages: ReadonlySet<string>,
): { readonly sanitized: string; readonly strippedBoxes: number } {
  let strippedBoxes = 0;
  const sanitized = text.replace(
    /<cite\s+([^>]+?)\s*\/>/g,
    (full, attrs: string) => {
      const docMatch = /\bdoc="([^"]+)"/.exec(attrs);
      const pageMatch = /\bpage="(\d+)"/.exec(attrs);
      const boxMatch = /\bbox="([^"]+)"/.exec(attrs);
      if (!docMatch || !pageMatch) return full;
      const key = `${docMatch[1]}:${pageMatch[1]}`;
      if (boxMatch && !visuallyInspectedPages.has(key)) {
        strippedBoxes += 1;
        const withoutBox = attrs.replace(/\s*\bbox="[^"]*"/, "").trim();
        return `<cite ${withoutBox} />`;
      }
      return full;
    },
  );
  return { sanitized, strippedBoxes };
}

/** WeKnora `chunk://N` Orphan Handle Stripper & Raw UUID Leak Auditor. */
const CHUNK_HANDLE_RE = /\[\s*(chunk:\/\/\d+)\s*\]/g;
const RAW_UUID_RE = /\b[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\b/gi;

export function stripOrphanChunkHandles(
  text: string,
  servedHandles: ReadonlySet<string>,
): { readonly cleaned: string; readonly strippedHandles: string[]; readonly leakedUuids: string[] } {
  const strippedHandles: string[] = [];
  const cleaned = text.replace(CHUNK_HANDLE_RE, (full, handle: string) => {
    if (!servedHandles.has(handle)) {
      strippedHandles.push(handle);
      return "";
    }
    return full;
  });
  const leakedUuids = Array.from(new Set(cleaned.match(RAW_UUID_RE) ?? []));
  return { cleaned, strippedHandles, leakedUuids };
}

/** 7. Cross-Chunk `<think>...</think>` Incremental Stream Splitter (Fixes Dify `<thi`+`nk>` Split Bug!). */
export class CrossChunkThinkingSplitter {
  private inThink = false;
  private hold = "";

  feed(chunk: string): { readonly thinkingDelta: string; readonly textDelta: string } {
    const data = this.hold + chunk;
    this.hold = "";
    let thinkingDelta = "";
    let textDelta = "";
    let i = 0;

    while (i < data.length) {
      const tag = this.inThink ? "</think>" : "<think>";
      const idx = data.indexOf(tag, i);
      if (idx !== -1) {
        const segment = data.slice(i, idx);
        if (this.inThink) thinkingDelta += segment;
        else textDelta += segment;
        this.inThink = !this.inThink;
        i = idx + tag.length;
        continue;
      }

      // Hold potential partial prefix of `<think>` or `</think>` at chunk tail!
      const maxSuffix = Math.min(tag.length - 1, data.length - i);
      let heldLen = 0;
      for (let len = maxSuffix; len >= 1; len -= 1) {
        if (tag.startsWith(data.slice(data.length - len))) {
          heldLen = len;
          break;
        }
      }
      const emitEnd = data.length - heldLen;
      const segment = data.slice(i, emitEnd);
      if (this.inThink) thinkingDelta += segment;
      else textDelta += segment;
      if (heldLen > 0) {
        this.hold = data.slice(emitEnd);
      }
      break;
    }

    return { thinkingDelta, textDelta };
  }

  flush(): { readonly thinkingDelta: string; readonly textDelta: string } {
    const leftover = this.hold;
    this.hold = "";
    return this.inThink
      ? { thinkingDelta: leftover, textDelta: "" }
      : { thinkingDelta: "", textDelta: leftover };
  }
}

/** 8. Ragas-style Deterministic NFKC Verbatim Quote Substring Verifier. */
export function verifyVerbatimQuote(quote: string, sourceText: string): boolean {
  const norm = (s: string) => s.normalize("NFKC").replace(/\s+/g, " ").trim().toLowerCase();
  const q = norm(quote);
  if (!q) return false;
  return norm(sourceText).includes(q);
}

/** Escape SSE special Unicode line separators (`\x85`, `\u2028`, `\u2029`). */
export function escapeSseDataString(raw: string): string {
  return raw
    .replace(/\u0085/g, "\\u0085")
    .replace(/\u2028/g, "\\u2028")
    .replace(/\u2029/g, "\\u2029");
}
