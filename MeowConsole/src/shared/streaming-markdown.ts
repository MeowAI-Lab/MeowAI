/**
 * Incomplete-AST Streaming Markdown Parser (Pure React-Ready AST — ZERO `dangerouslySetInnerHTML`).
 *
 * Handles:
 * - Auto-closing incomplete fenced code blocks during live streaming (with fence-injection guard)
 * - Auto-closing incomplete GFM tables during streaming
 * - Headings, blockquotes, unordered/ordered lists, horizontal rules, Mermaid blocks, Math blocks
 * - Inline tokens: bold, italic, code, safe links (`isSafeUrl`), external-image policy (`checkMarkdownImageUrl`),
 *   clickable `[chunk://N]` / `[1]` citations, and Obsidian `[[wikilink]]` / `[[target|alias]]`!
 */

import {
  checkMarkdownImageUrl,
  isSafeUrl,
  normalizeAndSanitizeMermaid,
  type ImagePolicyDecision,
} from "./security-guards";

export type InlineToken =
  | { readonly kind: "text"; readonly value: string }
  | { readonly kind: "bold"; readonly value: string }
  | { readonly kind: "italic"; readonly value: string }
  | { readonly kind: "code"; readonly value: string }
  | { readonly kind: "math_inline"; readonly value: string }
  | { readonly kind: "link"; readonly label: string; readonly href: string; readonly blocked: boolean }
  | {
      readonly kind: "image";
      readonly alt: string;
      readonly src: string;
      readonly policy: ImagePolicyDecision;
    }
  | { readonly kind: "citation"; readonly handle: string; readonly label: string }
  | { readonly kind: "wikilink"; readonly target: string; readonly alias: string };

export type MarkdownBlock =
  | { readonly kind: "heading"; readonly level: 1 | 2 | 3 | 4; readonly tokens: InlineToken[] }
  | { readonly kind: "paragraph"; readonly tokens: InlineToken[] }
  | { readonly kind: "code"; readonly language: string; readonly code: string; readonly unclosed: boolean }
  | {
      readonly kind: "mermaid";
      readonly code: string;
      readonly repairs: string[];
      readonly blockedDirectives: string[];
      readonly unclosed: boolean;
    }
  | { readonly kind: "math_block"; readonly latex: string; readonly unclosed: boolean }
  | { readonly kind: "blockquote"; readonly tokens: InlineToken[] }
  | { readonly kind: "list"; readonly ordered: boolean; readonly items: InlineToken[][] }
  | { readonly kind: "table"; readonly headers: InlineToken[][]; readonly rows: InlineToken[][][] }
  | { readonly kind: "hr" };

const INLINE_PATTERN =
  /(!\[[^\]]*\]\([^)]+\)|\[[^\]]+\]\([^)]+\)|\[\[\s*[^\]|]+(?:\|[^\]]+)?\s*\]\]|\[\s*chunk:\/\/\d+\s*\]|`[^`\n]+`|\*\*[^*\n]+\*\*|\$[^$\n]+\$|\*[^*\n]+\*)/g;

export function parseInlineTokens(
  raw: string,
  allowedImageHosts?: ReadonlySet<string>,
): InlineToken[] {
  const tokens: InlineToken[] = [];
  let lastIndex = 0;
  let match: RegExpExecArray | null;
  INLINE_PATTERN.lastIndex = 0;

  while ((match = INLINE_PATTERN.exec(raw)) !== null) {
    if (match.index > lastIndex) {
      tokens.push({ kind: "text", value: raw.slice(lastIndex, match.index) });
    }
    const seg = match[0];
    if (seg.startsWith("![")) {
      const imgMatch = /^!\[([^\]]*)\]\(([^)]+)\)$/.exec(seg);
      if (imgMatch) {
        const alt = imgMatch[1] ?? "";
        const src = (imgMatch[2] ?? "").trim();
        tokens.push({
          kind: "image",
          alt,
          src,
          policy: checkMarkdownImageUrl(src, allowedImageHosts),
        });
      } else {
        tokens.push({ kind: "text", value: seg });
      }
    } else if (seg.startsWith("[[") && seg.endsWith("]]")) {
      const inner = seg.slice(2, -2).trim();
      const [target = "", alias] = inner.split("|");
      tokens.push({
        kind: "wikilink",
        target: target.trim(),
        alias: (alias ?? target).trim(),
      });
    } else if (/^\[\s*chunk:\/\/\d+\s*\]$/.test(seg)) {
      const handle = seg.slice(1, -1).trim();
      tokens.push({ kind: "citation", handle, label: handle });
    } else if (seg.startsWith("[")) {
      const linkMatch = /^\[([^\]]+)\]\(([^)]+)\)$/.exec(seg);
      if (linkMatch) {
        const label = linkMatch[1] ?? "";
        const href = (linkMatch[2] ?? "").trim();
        tokens.push({
          kind: "link",
          label,
          href,
          blocked: !isSafeUrl(href),
        });
      } else {
        tokens.push({ kind: "text", value: seg });
      }
    } else if (seg.startsWith("`") && seg.endsWith("`")) {
      tokens.push({ kind: "code", value: seg.slice(1, -1) });
    } else if (seg.startsWith("**") && seg.endsWith("**")) {
      tokens.push({ kind: "bold", value: seg.slice(2, -2) });
    } else if (seg.startsWith("$") && seg.endsWith("$")) {
      tokens.push({ kind: "math_inline", value: seg.slice(1, -1) });
    } else if (seg.startsWith("*") && seg.endsWith("*")) {
      tokens.push({ kind: "italic", value: seg.slice(1, -1) });
    } else {
      tokens.push({ kind: "text", value: seg });
    }
    lastIndex = match.index + seg.length;
  }

  if (lastIndex < raw.length) {
    tokens.push({ kind: "text", value: raw.slice(lastIndex) });
  }
  return tokens;
}

function splitTableRow(line: string): string[] {
  const trimmed = line.trim().replace(/^\|/, "").replace(/\|$/, "");
  return trimmed.split("|").map((c) => c.trim());
}

function isTableSeparator(line: string): boolean {
  return /^\s*\|?(\s*:?-{3,}:?\s*\|)+\s*:?-{3,}:?\s*\|?\s*$/.test(line);
}

/**
 * Parse streaming Markdown into safe React-ready AST blocks.
 * Auto-closes incomplete code fences, math blocks, and GFM tables cleanly during streaming!
 */
export function parseStreamingMarkdown(
  raw: string,
  allowedImageHosts?: ReadonlySet<string>,
): MarkdownBlock[] {
  const lines = raw.replace(/\r\n/g, "\n").split("\n");
  const blocks: MarkdownBlock[] = [];
  let i = 0;

  while (i < lines.length) {
    const line = lines[i]!;
    const trimmed = line.trim();

    if (!trimmed) {
      i += 1;
      continue;
    }

    // 1. Fenced Code / Mermaid Block (auto-closes if still streaming!)
    const fenceMatch = /^(`{3,}|~{3,})\s*([a-zA-Z0-9_-]*)\s*$/.exec(trimmed);
    if (fenceMatch) {
      const fenceMarker = fenceMatch[1]!;
      const lang = (fenceMatch[2] ?? "").toLowerCase();
      const bodyLines: string[] = [];
      let closed = false;
      i += 1;
      while (i < lines.length) {
        const cur = lines[i]!;
        if (cur.trim().startsWith(fenceMarker) && cur.trim().length >= fenceMarker.length) {
          closed = true;
          i += 1;
          break;
        }
        bodyLines.push(cur);
        i += 1;
      }
      const code = bodyLines.join("\n");
      if (lang === "mermaid") {
        const norm = normalizeAndSanitizeMermaid(code);
        blocks.push({
          kind: "mermaid",
          code: norm.code,
          repairs: norm.repairs,
          blockedDirectives: norm.blockedDirectives,
          unclosed: !closed,
        });
      } else {
        blocks.push({ kind: "code", language: lang || "text", code, unclosed: !closed });
      }
      continue;
    }

    // 2. Display Math Block `$$ ... $$`
    if (trimmed.startsWith("$$")) {
      const mathLines: string[] = [];
      let closed = false;
      const singleLine = trimmed.slice(2);
      if (singleLine.endsWith("$$") && singleLine.length >= 2) {
        blocks.push({ kind: "math_block", latex: singleLine.slice(0, -2).trim(), unclosed: false });
        i += 1;
        continue;
      }
      if (singleLine.trim()) mathLines.push(singleLine.trim());
      i += 1;
      while (i < lines.length) {
        const cur = lines[i]!;
        if (cur.trim().endsWith("$$")) {
          const prefix = cur.trim().slice(0, -2).trim();
          if (prefix) mathLines.push(prefix);
          closed = true;
          i += 1;
          break;
        }
        mathLines.push(cur);
        i += 1;
      }
      blocks.push({ kind: "math_block", latex: mathLines.join("\n").trim(), unclosed: !closed });
      continue;
    }

    // 3. Horizontal Rule
    if (/^(-{3,}|\*{3,}|_{3,})$/.test(trimmed)) {
      blocks.push({ kind: "hr" });
      i += 1;
      continue;
    }

    // 4. Headings (# .. ####)
    const headingMatch = /^(#{1,4})\s+(.+)$/.exec(trimmed);
    if (headingMatch) {
      const level = headingMatch[1]!.length as 1 | 2 | 3 | 4;
      blocks.push({
        kind: "heading",
        level,
        tokens: parseInlineTokens(headingMatch[2]!, allowedImageHosts),
      });
      i += 1;
      continue;
    }

    // 5. Blockquote
    if (trimmed.startsWith(">")) {
      const quoteLines: string[] = [];
      while (i < lines.length && lines[i]!.trim().startsWith(">")) {
        quoteLines.push(lines[i]!.trim().replace(/^>\s?/, ""));
        i += 1;
      }
      blocks.push({
        kind: "blockquote",
        tokens: parseInlineTokens(quoteLines.join(" "), allowedImageHosts),
      });
      continue;
    }

    // 6. GFM Table (handles incomplete streaming rows cleanly!)
    if (
      trimmed.includes("|") &&
      i + 1 < lines.length &&
      isTableSeparator(lines[i + 1]!)
    ) {
      const headers = splitTableRow(trimmed).map((h) => parseInlineTokens(h, allowedImageHosts));
      i += 2;
      const rows: InlineToken[][][] = [];
      while (i < lines.length && lines[i]!.trim().includes("|") && lines[i]!.trim() !== "") {
        const rawCells = splitTableRow(lines[i]!);
        // Pad incomplete streaming trailing cells cleanly
        while (rawCells.length < headers.length) rawCells.push("");
        rows.push(rawCells.slice(0, headers.length).map((c) => parseInlineTokens(c, allowedImageHosts)));
        i += 1;
      }
      blocks.push({ kind: "table", headers, rows });
      continue;
    }

    // 7. Lists (- / * / 1.)
    const ulMatch = /^[-*+]\s+(.+)$/.exec(trimmed);
    const olMatch = /^\d+\.\s+(.+)$/.exec(trimmed);
    if (ulMatch || olMatch) {
      const ordered = Boolean(olMatch);
      const items: InlineToken[][] = [];
      while (i < lines.length) {
        const cur = lines[i]!.trim();
        const m = ordered ? /^\d+\.\s+(.+)$/.exec(cur) : /^[-*+]\s+(.+)$/.exec(cur);
        if (!m) break;
        items.push(parseInlineTokens(m[1]!, allowedImageHosts));
        i += 1;
      }
      blocks.push({ kind: "list", ordered, items });
      continue;
    }

    // 8. Paragraph (coalesce contiguous lines)
    const paraLines: string[] = [trimmed];
    i += 1;
    while (i < lines.length) {
      const next = lines[i]!.trim();
      if (
        !next ||
        /^(`{3,}|~{3,})/.test(next) ||
        next.startsWith("$$") ||
        /^#{1,4}\s+/.test(next) ||
        next.startsWith(">") ||
        /^[-*+]\s+/.test(next) ||
        /^\d+\.\s+/.test(next) ||
        (next.includes("|") && i + 1 < lines.length && isTableSeparator(lines[i + 1]!))
      ) {
        break;
      }
      paraLines.push(next);
      i += 1;
    }
    blocks.push({
      kind: "paragraph",
      tokens: parseInlineTokens(paraLines.join("\n"), allowedImageHosts),
    });
  }

  return blocks;
}
