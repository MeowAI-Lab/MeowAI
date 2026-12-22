"use client";

/**
 * Zero-`dangerouslySetInnerHTML` Streaming Markdown Renderer.
 *
 * Renders pure React AST nodes from `parseStreamingMarkdown` with:
 * - Blocked External Image Exfiltration Consent Card (`ALLOWED_IMG_HOSTS`, Ch14 §14.2)
 * - Blocked Unsafe URL Protocol Indicator (`javascript:` / `data:`)
 * - Clickable `[chunk://N]` Citation Badges & `[[wikilink]]` Navigation Chips
 * - Hardened Mermaid Diagram Previewer (auto-repair report + blocked `click` XSS alert + raw toggle)
 * - Terminal ANSI/OSC 52 sanitized code blocks
 */

import React, { useMemo, useState } from "react";
import { AlertTriangle, BookOpen, ExternalLink, GitBranch, ShieldAlert } from "lucide-react";
import { sanitizeTerminalOutput } from "@/shared/security-guards";
import {
  parseStreamingMarkdown,
  type InlineToken,
  type MarkdownBlock,
} from "@/shared/streaming-markdown";

interface SafeMarkdownProps {
  readonly markdown: string;
  readonly onSelectCitation?: (handle: string) => void;
  readonly onSelectWikilink?: (slug: string) => void;
}

function isHttpsImageUrl(rawUrl: string): boolean {
  try {
    const parsed = new URL(rawUrl.trim());
    return parsed.protocol === "https:";
  } catch {
    return false;
  }
}

function ExternalImageGuard({
  alt,
  src,
  host,
  reason,
}: {
  readonly alt: string;
  readonly src: string;
  readonly host: string;
  readonly reason: string;
}) {
  const [consented, setConsented] = useState(false);
  const canConsent = isHttpsImageUrl(src);

  if (consented && canConsent) {
    return (
      <span className="my-2 inline-flex flex-col gap-1 rounded-lg border border-amber-500/40 bg-amber-950/30 p-2 text-xs">
        <span className="text-amber-300">已由用户手动放行外链图片 ({host})</span>
        {/* eslint-disable-next-line @next/next/no-img-element */}
        <img src={src} alt={alt} referrerPolicy="no-referrer" className="max-h-48 rounded" />
      </span>
    );
  }

  return (
    <span
      data-testid="blocked-external-image"
      className="my-1.5 inline-flex flex-wrap items-center gap-2 rounded-lg border border-rose-500/40 bg-rose-950/30 px-2.5 py-1.5 text-xs text-rose-200"
    >
      <ShieldAlert className="h-3.5 w-3.5 shrink-0 text-rose-400" aria-hidden="true" />
      <span>
        <strong>外链图片已拦截（防数据外泄）</strong> · Host: <code>{host}</code>
      </span>
      <span className="text-rose-300/80">({reason})</span>
      {canConsent && (
        <button
          type="button"
          onClick={() => setConsented(true)}
          className="rounded border border-rose-400/50 px-2 py-0.5 text-[11px] font-medium text-rose-100 hover:bg-rose-900/50"
        >
          信任并加载
        </button>
      )}
    </span>
  );
}

function MermaidSafeCard({
  code,
  repairs,
  blockedDirectives,
  unclosed,
}: {
  readonly code: string;
  readonly repairs: string[];
  readonly blockedDirectives: string[];
  readonly unclosed: boolean;
}) {
  const [showRaw, setShowRaw] = useState(false);
  const edges = useMemo(() => {
    const out: Array<{ from: string; to: string }> = [];
    for (const ln of code.split("\n")) {
      const m = /^\s*([A-Za-z0-9_]+(?:\[[^\]]+\])?)\s*-->\s*([A-Za-z0-9_]+(?:\[[^\]]+\])?)/.exec(ln);
      if (m) out.push({ from: m[1]!, to: m[2]! });
    }
    return out;
  }, [code]);

  return (
    <div
      data-testid="mermaid-safe-card"
      className="my-3 rounded-xl border border-slate-700 bg-slate-900/80 p-3 text-xs"
    >
      <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-1.5 font-semibold text-sky-300">
          <GitBranch className="h-3.5 w-3.5" aria-hidden="true" />
          <span>Mermaid 架构图（已安全规范化）</span>
          {unclosed && <span className="rounded bg-sky-500/20 px-1.5 py-0.5 text-[10px]">流式绘制中…</span>}
        </div>
        <button
          type="button"
          onClick={() => setShowRaw((v) => !v)}
          className="rounded border border-slate-600 px-2 py-0.5 text-[11px] text-slate-300 hover:bg-slate-800"
        >
          {showRaw ? "图形预览" : "查看源码"}
        </button>
      </div>

      {repairs.length > 0 && (
        <div className="mb-2 rounded bg-sky-950/50 px-2 py-1 text-[11px] text-sky-200">
          自动语法修复：{repairs.join("；")}
        </div>
      )}
      {blockedDirectives.length > 0 && (
        <div
          data-testid="mermaid-xss-blocked"
          className="mb-2 flex items-center gap-1.5 rounded bg-rose-950/60 px-2 py-1 text-[11px] text-rose-200"
        >
          <ShieldAlert className="h-3.5 w-3.5 shrink-0 text-rose-400" aria-hidden="true" />
          <span>已拦截危险 Mermaid `click`/HTML 指令（防 XSS）：{blockedDirectives.join(", ")}</span>
        </div>
      )}

      {showRaw || edges.length === 0 ? (
        <pre className="overflow-x-auto rounded-lg bg-slate-950 p-2.5 font-mono text-[11px] text-slate-200">
          {code}
        </pre>
      ) : (
        <div className="flex flex-col gap-1.5 rounded-lg bg-slate-950/80 p-3">
          {edges.map((e, idx) => (
            <div key={idx} className="flex flex-wrap items-center gap-2">
              <span className="rounded-md border border-sky-500/40 bg-sky-950/50 px-2 py-1 text-sky-100">
                {e.from}
              </span>
              <span className="text-slate-400" aria-hidden="true">→</span>
              <span className="rounded-md border border-emerald-500/40 bg-emerald-950/50 px-2 py-1 text-emerald-100">
                {e.to}
              </span>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

function renderInline(
  tokens: InlineToken[],
  onSelectCitation?: (handle: string) => void,
  onSelectWikilink?: (slug: string) => void,
): React.ReactNode[] {
  return tokens.map((tok, idx) => {
    switch (tok.kind) {
      case "text":
        return <React.Fragment key={idx}>{tok.value}</React.Fragment>;
      case "bold":
        return (
          <strong key={idx} className="font-semibold text-slate-100">
            {tok.value}
          </strong>
        );
      case "italic":
        return (
          <em key={idx} className="italic text-slate-200">
            {tok.value}
          </em>
        );
      case "code":
        return (
          <code
            key={idx}
            className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[12px] text-sky-200"
          >
            {tok.value}
          </code>
        );
      case "math_inline":
        return (
          <code
            key={idx}
            className="rounded bg-indigo-950/70 px-1.5 py-0.5 font-mono text-[12px] text-indigo-200"
          >
            {tok.value}
          </code>
        );
      case "citation":
        return (
          <button
            key={idx}
            type="button"
            data-testid={`citation-badge-${tok.handle}`}
            onClick={() => onSelectCitation?.(tok.handle)}
            className="mx-0.5 inline-flex items-center gap-1 rounded-full border border-emerald-500/50 bg-emerald-950/60 px-2 py-0.5 text-[11px] font-medium text-emerald-200 hover:bg-emerald-900/70"
          >
            <BookOpen className="h-3 w-3" aria-hidden="true" />
            <span>{tok.label}</span>
          </button>
        );
      case "wikilink":
        return (
          <button
            key={idx}
            type="button"
            onClick={() => onSelectWikilink?.(tok.target)}
            className="mx-0.5 inline-flex items-center gap-1 rounded border border-violet-500/50 bg-violet-950/50 px-1.5 py-0.5 text-[11px] font-medium text-violet-200 hover:bg-violet-900/60"
          >
            <span>[[{tok.alias}]]</span>
          </button>
        );
      case "link":
        if (tok.blocked) {
          return (
            <span
              key={idx}
              data-testid="blocked-unsafe-link"
              className="mx-0.5 inline-flex items-center gap-1 rounded border border-rose-500/50 bg-rose-950/50 px-1.5 py-0.5 text-[11px] text-rose-200"
            >
              <AlertTriangle className="h-3 w-3 text-rose-400" aria-hidden="true" />
              <span>已拦截危险协议链接 ({tok.label})</span>
            </span>
          );
        }
        return (
          <a
            key={idx}
            href={tok.href}
            target={tok.href.startsWith("https://") ? "_blank" : undefined}
            rel={tok.href.startsWith("https://") ? "noopener noreferrer nofollow" : undefined}
            className="inline-flex items-center gap-0.5 text-sky-400 underline decoration-sky-400/50 hover:text-sky-300"
          >
            <span>{tok.label}</span>
            {tok.href.startsWith("https://") && <ExternalLink className="h-3 w-3" aria-hidden="true" />}
          </a>
        );
      case "image":
        if (!tok.policy.allowed) {
          return (
            <ExternalImageGuard
              key={idx}
              alt={tok.alt}
              src={tok.src}
              host={tok.policy.host}
              reason={tok.policy.reason}
            />
          );
        }
        return (
          // eslint-disable-next-line @next/next/no-img-element
          <img
            key={idx}
            src={tok.src}
            alt={tok.alt}
            referrerPolicy="no-referrer"
            className="my-2 max-h-56 rounded-lg border border-slate-700"
          />
        );
    }
  });
}

function renderBlock(
  block: MarkdownBlock,
  idx: number,
  onSelectCitation?: (handle: string) => void,
  onSelectWikilink?: (slug: string) => void,
): React.ReactNode {
  switch (block.kind) {
    case "heading": {
      const cls =
        block.level === 1
          ? "mt-3 mb-2 text-lg font-bold text-white"
          : block.level === 2
            ? "mt-3 mb-1.5 text-base font-bold text-slate-100"
            : "mt-2.5 mb-1 text-sm font-semibold text-sky-200";
      return (
        <div key={idx} role="heading" aria-level={block.level} className={cls}>
          {renderInline(block.tokens, onSelectCitation, onSelectWikilink)}
        </div>
      );
    }
    case "paragraph":
      return (
        <p key={idx} className="my-1.5 whitespace-pre-wrap text-sm leading-relaxed text-slate-200">
          {renderInline(block.tokens, onSelectCitation, onSelectWikilink)}
        </p>
      );
    case "blockquote":
      return (
        <blockquote
          key={idx}
          className="my-2 border-l-2 border-sky-500/70 bg-slate-900/60 px-3 py-1.5 text-xs leading-relaxed text-slate-300"
        >
          {renderInline(block.tokens, onSelectCitation, onSelectWikilink)}
        </blockquote>
      );
    case "list": {
      const Tag = block.ordered ? "ol" : "ul";
      return (
        <Tag
          key={idx}
          className={`my-1.5 space-y-1 pl-5 text-sm text-slate-200 ${block.ordered ? "list-decimal" : "list-disc"}`}
        >
          {block.items.map((item, i) => (
            <li key={i} className="leading-relaxed">
              {renderInline(item, onSelectCitation, onSelectWikilink)}
            </li>
          ))}
        </Tag>
      );
    }
    case "table":
      return (
        <div key={idx} className="my-2.5 overflow-x-auto rounded-lg border border-slate-700">
          <table className="w-full border-collapse text-left text-xs">
            <thead className="bg-slate-800/80 text-slate-200">
              <tr>
                {block.headers.map((h, i) => (
                  <th key={i} className="border-b border-slate-700 px-3 py-2 font-semibold">
                    {renderInline(h, onSelectCitation, onSelectWikilink)}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800 text-slate-300">
              {block.rows.map((row, ri) => (
                <tr key={ri} className="hover:bg-slate-800/40">
                  {row.map((cell, ci) => (
                    <td key={ci} className="px-3 py-2">
                      {renderInline(cell, onSelectCitation, onSelectWikilink)}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      );
    case "code":
      return (
        <div key={idx} className="my-2 overflow-hidden rounded-lg border border-slate-700 bg-slate-950">
          <div className="flex items-center justify-between border-b border-slate-800 bg-slate-900 px-3 py-1 text-[11px] text-slate-400">
            <span>{block.language}</span>
            {block.unclosed && <span className="text-sky-400">流式输出中…</span>}
          </div>
          <pre className="overflow-x-auto p-3 font-mono text-xs text-slate-200">
            {sanitizeTerminalOutput(block.code)}
          </pre>
        </div>
      );
    case "mermaid":
      return (
        <MermaidSafeCard
          key={idx}
          code={block.code}
          repairs={block.repairs}
          blockedDirectives={block.blockedDirectives}
          unclosed={block.unclosed}
        />
      );
    case "math_block":
      return (
        <pre
          key={idx}
          className="my-2 overflow-x-auto rounded-lg border border-indigo-500/30 bg-indigo-950/40 p-3 font-mono text-xs text-indigo-100"
        >
          {block.latex}
        </pre>
      );
    case "hr":
      return <hr key={idx} className="my-3 border-slate-800" />;
  }
}

export function SafeMarkdown({
  markdown,
  onSelectCitation,
  onSelectWikilink,
}: SafeMarkdownProps) {
  const blocks = useMemo(() => parseStreamingMarkdown(markdown), [markdown]);
  return (
    <div className="meow-markdown">
      {blocks.map((b, i) => renderBlock(b, i, onSelectCitation, onSelectWikilink))}
    </div>
  );
}
