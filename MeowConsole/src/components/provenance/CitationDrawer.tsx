"use client";

/**
 * Citation & Grounding Provenance Drawer + Contested Conflict Adjudication + User Memory Privacy Panel (F4).
 *
 * Implements:
 * - Click-to-open `[chunk://N]` evidence inspection
 * - Verbatim Quote Verification Badge (`verifyVerbatimQuote` / Ragas QuotedSpansAlignment)
 * - `PreBoostScore` vs `CompositeScore` transparency (WeKnora `rerank.go` invariant)
 * - PDF 0-1000 Normalized Visual BBox Overlay (PageIndex `highlight_region` + `_SeenPages` visual check)
 * - Cognee `CONTESTED` Fact Conflict Human Adjudication (Adopt A / Adopt B / Mark Obsolete)
 * - User Memory Privacy Panel (View / Inline Edit / Selective Forget / Clear All RTBF)
 * - Spill-URI >30KB Tool Output Pager
 */

import React, { useState } from "react";
import {
  AlertTriangle,
  BookOpen,
  CheckCircle2,
  Database,
  FileText,
  Scale,
  Trash2,
  X,
} from "lucide-react";
import type { CitationRecord, ConflictRecord, MemoryItem } from "@/shared/citation-types";
import { verifyVerbatimQuote } from "@/shared/security-guards";

interface CitationDrawerProps {
  readonly open: boolean;
  readonly onClose: () => void;
  readonly citations: CitationRecord[];
  readonly selectedHandle: string | null;
  readonly onSelectHandle: (handle: string) => void;
  readonly conflicts: ConflictRecord[];
  readonly memories: MemoryItem[];
  readonly spillPreview: { readonly uri: string; readonly content: string } | null;
  readonly csrfToken: string;
  readonly onRefreshProvenance: () => void;
}

export function CitationDrawer({
  open,
  onClose,
  citations,
  selectedHandle,
  onSelectHandle,
  conflicts,
  memories,
  spillPreview,
  csrfToken,
  onRefreshProvenance,
}: CitationDrawerProps) {
  const [tab, setTab] = useState<"citations" | "conflicts" | "memories" | "spill">("citations");
  const [statusMsg, setStatusMsg] = useState<string | null>(null);

  if (!open) return null;

  const activeCitation =
    citations.find((c) => c.handle === selectedHandle) ?? citations[0] ?? null;

  const activeTab = spillPreview && tab === "citations" && !selectedHandle ? "spill" : tab;

  async function resolveConflict(
    conflictId: string,
    resolution: "resolved_a" | "resolved_b" | "marked_obsolete",
  ) {
    const res = await fetch("/api/provenance", {
      method: "POST",
      headers: { "Content-Type": "application/json", "x-csrf-token": csrfToken },
      body: JSON.stringify({
        action: "resolve_conflict",
        conflictId,
        resolution,
        note: "人工核验裁决已持久化覆盖旧向量片段",
      }),
    });
    if (res.ok) {
      setStatusMsg(`冲突 ${conflictId} 已裁决为 ${resolution}（优先级高于过期向量块）。`);
      onRefreshProvenance();
    }
  }

  async function forgetMemory(memoryId: string) {
    const res = await fetch("/api/provenance", {
      method: "POST",
      headers: { "Content-Type": "application/json", "x-csrf-token": csrfToken },
      body: JSON.stringify({ action: "forget_memory", memoryId }),
    });
    if (res.ok) {
      const data = (await res.json()) as { receiptId: string };
      setStatusMsg(`已执行物理遗忘（RTBF 回执：${data.receiptId}）。`);
      onRefreshProvenance();
    }
  }

  async function forgetAllMemories() {
    const res = await fetch("/api/provenance", {
      method: "POST",
      headers: { "Content-Type": "application/json", "x-csrf-token": csrfToken },
      body: JSON.stringify({ action: "forget_all_memories" }),
    });
    if (res.ok) {
      const data = (await res.json()) as { deletedCount: number; receiptId: string };
      setStatusMsg(`已清空全部 ${data.deletedCount} 条长期记忆（回执：${data.receiptId}）。`);
      onRefreshProvenance();
    }
  }

  return (
    <aside
      aria-label="引用溯源与治理侧边栏"
      data-testid="citation-drawer"
      className="flex h-full w-full flex-col border-l border-slate-800 bg-slate-950/95 text-xs lg:w-[400px] lg:shrink-0"
    >
      <div className="flex items-center justify-between border-b border-slate-800 px-3 py-2.5">
        <div className="flex items-center gap-1.5 font-semibold text-white">
          <BookOpen className="h-4 w-4 text-emerald-400" aria-hidden="true" />
          <span>引用溯源 · 冲突裁决 · 记忆隐私</span>
        </div>
        <button
          type="button"
          onClick={onClose}
          aria-label="关闭侧边栏"
          className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-white"
        >
          <X className="h-4 w-4" aria-hidden="true" />
        </button>
      </div>

      {/* Tabs */}
      <div className="flex border-b border-slate-800 bg-slate-900/60 px-2 pt-1.5">
        {(
          [
            ["citations", `引用 (${citations.length})`],
            ["conflicts", `冲突 (${conflicts.filter((c) => c.status === "contested").length})`],
            ["memories", `记忆 (${memories.length})`],
            ...(spillPreview ? [["spill", "Spill 载荷"]] : []),
          ] as Array<[typeof tab, string]>
        ).map(([key, label]) => (
          <button
            key={key}
            type="button"
            onClick={() => setTab(key)}
            className={`border-b-2 px-2.5 py-1.5 text-[11px] font-medium ${
              activeTab === key
                ? "border-sky-400 text-sky-300"
                : "border-transparent text-slate-400 hover:text-slate-200"
            }`}
          >
            {label}
          </button>
        ))}
      </div>

      {statusMsg && (
        <div className="border-b border-emerald-500/30 bg-emerald-950/40 px-3 py-1.5 text-[11px] text-emerald-200">
          {statusMsg}
        </div>
      )}

      <div className="flex-1 space-y-3 overflow-y-auto p-3">
        {activeTab === "citations" && (
          <>
            {citations.length === 0 ? (
              <p className="text-slate-400">当前对话尚无已授权引用。发起 MeowRAG / MeowWiki 查询后点击行内 `[chunk://N]` 徽章查看原文。</p>
            ) : (
              <>
                <div className="flex flex-wrap gap-1.5">
                  {citations.map((c) => (
                    <button
                      key={c.handle}
                      type="button"
                      onClick={() => onSelectHandle(c.handle)}
                      className={`rounded-full border px-2.5 py-1 text-[11px] font-medium ${
                        activeCitation?.handle === c.handle
                          ? "border-emerald-400 bg-emerald-950 text-emerald-200"
                          : "border-slate-700 bg-slate-900 text-slate-300 hover:border-slate-500"
                      }`}
                    >
                      {c.handle}
                    </button>
                  ))}
                </div>

                {activeCitation && (
                  <div className="space-y-3 rounded-xl border border-slate-800 bg-slate-900/70 p-3">
                    <div>
                      <div className="text-sm font-semibold text-white">{activeCitation.title}</div>
                      <div className="mt-0.5 text-[11px] text-slate-400">
                        {activeCitation.sectionPath} · {activeCitation.lineRange ?? `P.${activeCitation.pageNo ?? 1}`}
                      </div>
                    </div>

                    {/* Verbatim Quote Verification Badge */}
                    {(() => {
                      const verified = activeCitation.sourceContent
                        ? verifyVerbatimQuote(activeCitation.verbatimQuote, activeCitation.sourceContent)
                        : activeCitation.verbatimVerified;
                      return (
                        <div
                          className={`flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-[11px] ${
                            verified
                              ? "border-emerald-500/40 bg-emerald-950/40 text-emerald-200"
                              : "border-amber-500/50 bg-amber-950/40 text-amber-200"
                          }`}
                        >
                          {verified ? (
                            <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
                          ) : (
                            <AlertTriangle className="h-3.5 w-3.5 text-amber-400" aria-hidden="true" />
                          )}
                          <span>
                            {verified
                              ? "原文逐字匹配核验通过 (QuotedSpansAlignment 100%)"
                              : "Needs Human Review：逐字引用未完全匹配原文"}
                          </span>
                        </div>
                      );
                    })()}

                    {/* PreBoostScore vs CompositeScore (WeKnora Invariant) */}
                    {activeCitation.preBoostScore !== undefined && (
                      <div className="grid grid-cols-2 gap-2 rounded-lg bg-slate-950 p-2 text-[11px]">
                        <div>
                          <div className="text-slate-400">PreBoost 原始分 (拒答底线)</div>
                          <div className="mt-0.5 font-mono text-sm font-bold text-emerald-300">
                            {activeCitation.preBoostScore.toFixed(2)}
                          </div>
                        </div>
                        <div>
                          <div className="text-slate-400">Composite 精排分</div>
                          <div className="mt-0.5 font-mono text-sm font-bold text-sky-300">
                            {(activeCitation.compositeScore ?? activeCitation.preBoostScore).toFixed(2)}
                          </div>
                        </div>
                      </div>
                    )}

                    {/* Verbatim Quote */}
                    <div className="rounded-lg border border-emerald-500/30 bg-emerald-950/20 p-2.5">
                      <div className="mb-1 text-[10px] font-semibold uppercase tracking-wide text-emerald-300">
                        逐字引用片段
                      </div>
                      <blockquote className="leading-relaxed text-emerald-100">
                        “{activeCitation.verbatimQuote}”
                      </blockquote>
                    </div>

                    {/* PDF 0-1000 Normalized BBox Visual Overlay */}
                    {activeCitation.bbox && activeCitation.bboxVisuallyVerified && (
                      <div className="space-y-1">
                        <div className="flex items-center justify-between text-[11px] text-slate-400">
                          <span className="flex items-center gap-1">
                            <FileText className="h-3 w-3" aria-hidden="true" />
                            <span>PDF 第 {activeCitation.pageNo ?? 1} 页 · 归一化 BBox 定位</span>
                          </span>
                          <code className="text-[10px] text-sky-300">
                            [{activeCitation.bbox.x1},{activeCitation.bbox.y1},{activeCitation.bbox.x2},{activeCitation.bbox.y2}]
                          </code>
                        </div>
                        <div className="relative h-36 w-full overflow-hidden rounded-lg border border-slate-700 bg-slate-950 p-3">
                          <div className="space-y-1.5 opacity-30">
                            <div className="h-2 w-2/3 rounded bg-slate-600" />
                            <div className="h-2 w-full rounded bg-slate-600" />
                            <div className="h-2 w-5/6 rounded bg-slate-600" />
                            <div className="h-2 w-full rounded bg-slate-600" />
                            <div className="h-2 w-3/4 rounded bg-slate-600" />
                          </div>
                          <div
                            title="已通过视觉检视校验的 PDF 原文区域"
                            style={{
                              left: `${activeCitation.bbox.x1 / 10}%`,
                              top: `${activeCitation.bbox.y1 / 10}%`,
                              width: `${Math.max(8, (activeCitation.bbox.x2 - activeCitation.bbox.x1) / 10)}%`,
                              height: `${Math.max(12, (activeCitation.bbox.y2 - activeCitation.bbox.y1) / 10)}%`,
                            }}
                            className="absolute rounded border-2 border-amber-400 bg-amber-400/20"
                          />
                        </div>
                      </div>
                    )}

                    {/* Raw Markdown Context */}
                    {activeCitation.sourceContent && (
                      <div>
                        <div className="mb-1 text-[11px] text-slate-400">授权原文上下文 ({activeCitation.lineRange})</div>
                        <pre className="whitespace-pre-wrap rounded-lg bg-slate-950 p-2.5 font-mono text-[11px] leading-relaxed text-slate-300">
                          {activeCitation.sourceContent}
                        </pre>
                      </div>
                    )}
                  </div>
                )}
              </>
            )}
          </>
        )}

        {activeTab === "conflicts" && (
          <div className="space-y-3">
            {conflicts.map((c) => (
              <div key={c.conflictId} className="space-y-2 rounded-xl border border-amber-500/40 bg-slate-900/80 p-3">
                <div className="flex items-center justify-between gap-2">
                  <span className="flex items-center gap-1.5 font-semibold text-amber-200">
                    <Scale className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>{c.entity}</span>
                  </span>
                  <span className="rounded-full bg-amber-950 px-2 py-0.5 text-[10px] font-bold text-amber-300">
                    {c.status.toUpperCase()}
                  </span>
                </div>
                <div className="space-y-1.5 text-[11px]">
                  <div className="rounded border border-slate-700 bg-slate-950 p-2">
                    <div className="text-sky-300">版本 A ({c.claimA.effectiveDate} · {c.claimA.sourceHandle})</div>
                    <p className="mt-0.5 text-slate-200">{c.claimA.text}</p>
                  </div>
                  <div className="rounded border border-slate-700 bg-slate-950 p-2">
                    <div className="text-slate-400">版本 B ({c.claimB.effectiveDate} · {c.claimB.sourceHandle})</div>
                    <p className="mt-0.5 text-slate-300">{c.claimB.text}</p>
                  </div>
                </div>
                {c.status === "contested" ? (
                  <div className="flex flex-wrap gap-1.5 pt-1">
                    <button
                      type="button"
                      onClick={() => resolveConflict(c.conflictId, "resolved_a")}
                      className="rounded bg-emerald-700 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-emerald-600"
                    >
                      采信 A (覆盖检索)
                    </button>
                    <button
                      type="button"
                      onClick={() => resolveConflict(c.conflictId, "resolved_b")}
                      className="rounded bg-sky-700 px-2.5 py-1 text-[11px] font-medium text-white hover:bg-sky-600"
                    >
                      采信 B
                    </button>
                    <button
                      type="button"
                      onClick={() => resolveConflict(c.conflictId, "marked_obsolete")}
                      className="rounded border border-slate-600 px-2.5 py-1 text-[11px] text-slate-300 hover:bg-slate-800"
                    >
                      均标过期
                    </button>
                  </div>
                ) : (
                  <div className="text-[11px] text-emerald-300">
                    已由 {c.resolvedBy} 裁决：{c.resolutionNote}
                  </div>
                )}
              </div>
            ))}
          </div>
        )}

        {activeTab === "memories" && (
          <div className="space-y-2.5">
            <div className="flex items-center justify-between">
              <span className="flex items-center gap-1.5 text-slate-300">
                <Database className="h-3.5 w-3.5 text-sky-400" aria-hidden="true" />
                <span>长期记忆透明管理 (RTBF)</span>
              </span>
              {memories.length > 0 && (
                <button
                  type="button"
                  onClick={forgetAllMemories}
                  className="inline-flex items-center gap-1 rounded border border-rose-500/40 bg-rose-950/40 px-2 py-1 text-[11px] text-rose-200 hover:bg-rose-900/60"
                >
                  <Trash2 className="h-3 w-3" aria-hidden="true" />
                  <span>一键物理清空</span>
                </button>
              )}
            </div>
            {memories.length === 0 ? (
              <p className="text-slate-400">当前无已存储的长期用户记忆。</p>
            ) : (
              memories.map((m) => (
                <div key={m.memoryId} className="space-y-1.5 rounded-xl border border-slate-800 bg-slate-900/70 p-2.5">
                  <div className="flex items-center justify-between">
                    <code className="text-sky-300">{m.scope}:{m.key}</code>
                    <button
                      type="button"
                      onClick={() => forgetMemory(m.memoryId)}
                      className="text-[11px] text-rose-300 hover:underline"
                    >
                      物理遗忘
                    </button>
                  </div>
                  <p className="leading-relaxed text-slate-200">{m.content}</p>
                  <div className="text-[10px] text-slate-500">
                    来源会话: {m.sourceSessionId} {m.humanLocked ? "· 🔒 人工锁定" : ""}
                  </div>
                </div>
              ))
            )}
          </div>
        )}

        {activeTab === "spill" && spillPreview && (
          <div className="space-y-2">
            <div className="font-mono text-[11px] text-sky-300">{spillPreview.uri}</div>
            <pre className="whitespace-pre-wrap rounded-lg border border-slate-800 bg-slate-900 p-2.5 font-mono text-[11px] text-slate-200">
              {spillPreview.content}
            </pre>
          </div>
        )}
      </div>
    </aside>
  );
}
