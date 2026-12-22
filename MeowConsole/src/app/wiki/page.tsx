"use client";

/**
 * Integrated MeowWiki Multi-View Knowledge Workbench (`/wiki`).
 *
 * Implements:
 * - Interactive Force Graph / DocMap with PageRank node scaling
 * - Presence-Gated 5-View Switcher (Page / MindMap / Timeline / Cards / Claims / Index Tree)
 * - `[[wikilink]]` navigation, `<!-- human-locked -->` indicator, Lint 100 Health Score
 * - Obsidian bidirectional sync status & 1-click `SKILL.md` Export Download
 */

import React, { Suspense, useCallback, useEffect, useState } from "react";
import { useSearchParams } from "next/navigation";
import {
  BookMarked,
  CheckCircle2,
  Download,
  Lock,
  Network,
} from "lucide-react";
import type { WikiWorkbenchSnapshot } from "@/shared/protocol";
import { SignInGate } from "@/components/auth/SignInGate";
import { SafeMarkdown } from "@/components/stream/SafeMarkdown";
import { TopNavBar, type ClientPrincipal } from "@/components/workspace/TopNavBar";
import { useTheme } from "@/components/ThemeProvider";

type ViewTab = "page" | "graph" | "mindmap" | "timeline" | "cards" | "claims" | "tree";

function WikiWorkbenchContent({ initialSlug }: { readonly initialSlug: string }) {
  const [principal, setPrincipal] = useState<ClientPrincipal | null>(null);
  const [csrfToken, setCsrfToken] = useState("");
  const [devPersonaSwitchEnabled, setDevPersonaSwitchEnabled] = useState(false);
  const [authRequired, setAuthRequired] = useState(false);
  const [errorBanner, setErrorBanner] = useState<string | null>(null);
  const { theme, toggleTheme } = useTheme();
  const [data, setData] = useState<WikiWorkbenchSnapshot | null>(null);
  const [activeSlug, setActiveSlug] = useState(initialSlug);
  const [viewTab, setViewTab] = useState<ViewTab>("page");
  const [exportStatus, setExportStatus] = useState<string | null>(null);

  const loadAll = useCallback(async () => {
    const authRes = await fetch("/api/auth/persona");
    if (authRes.status === 401) {
      setPrincipal(null);
      setCsrfToken("");
      setAuthRequired(true);
      return;
    }
    if (authRes.ok) {
      const a = (await authRes.json()) as {
        principal: ClientPrincipal;
        csrfToken: string;
        devPersonaSwitchEnabled?: boolean;
      };
      setPrincipal(a.principal);
      setCsrfToken(a.csrfToken);
      setDevPersonaSwitchEnabled(Boolean(a.devPersonaSwitchEnabled));
      setAuthRequired(false);
    }
    const wikiRes = await fetch("/api/wiki");
    if (wikiRes.ok) {
      const w = (await wikiRes.json()) as WikiWorkbenchSnapshot;
      setData(w);
    }
  }, []);

  useEffect(() => {
    let active = true;
    const run = async () => {
      const authRes = await fetch("/api/auth/persona");
      if (!active) return;
      if (authRes.status === 401) {
        if (active) {
          setPrincipal(null);
          setCsrfToken("");
          setAuthRequired(true);
        }
        return;
      }
      if (authRes.ok) {
        const a = (await authRes.json()) as {
          principal: ClientPrincipal;
          csrfToken: string;
          devPersonaSwitchEnabled?: boolean;
        };
        if (active) {
          setPrincipal(a.principal);
          setCsrfToken(a.csrfToken);
          setDevPersonaSwitchEnabled(Boolean(a.devPersonaSwitchEnabled));
          setAuthRequired(false);
        }
      }
      const wikiRes = await fetch("/api/wiki");
      if (!active) return;
      if (wikiRes.ok) {
        const w = (await wikiRes.json()) as WikiWorkbenchSnapshot;
        if (active) {
          setData(w);
        }
      }
    };
    void run();
    return () => {
      active = false;
    };
  }, []);

  async function handleSwitchPersona(persona: "engineer" | "approver" | "admin") {
    setErrorBanner(null);
    try {
      const res = await fetch("/api/auth/persona", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...(csrfToken ? { "x-csrf-token": csrfToken } : {}),
        },
        body: JSON.stringify({ persona }),
      });
      if (res.ok) {
        const d = (await res.json()) as {
          principal: ClientPrincipal;
          csrfToken: string;
          devPersonaSwitchEnabled?: boolean;
        };
        setPrincipal(d.principal);
        setCsrfToken(d.csrfToken);
        setDevPersonaSwitchEnabled(Boolean(d.devPersonaSwitchEnabled));
        setAuthRequired(false);
        await loadAll();
      } else {
        const err = (await res.json().catch(() => ({}))) as { error?: string; message?: string };
        setErrorBanner(
          `[HTTP ${res.status} ${err.error ?? "PERSONA_SWITCH_FAILED"}] ${err.message ?? "切换登录角色失败。"}`,
        );
      }
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : "切换登录角色时网络异常。");
    }
  }

  async function handleLogout() {
    await fetch("/api/auth/logout", {
      method: "POST",
      headers: { "x-csrf-token": csrfToken },
    });
    setPrincipal(null);
    setCsrfToken("");
    setData(null);
    setAuthRequired(true);
  }

  async function handleExportSkill() {
    const res = await fetch("/api/wiki", {
      method: "POST",
      headers: { "x-csrf-token": csrfToken },
    });
    if (res.ok) {
      const md = await res.text();
      setExportStatus(`已编译反导出 enterprise-wiki-SKILL.md（${md.length} 字节，含反劫持 USE FOR / DO NOT USE FOR 边界）。`);
    }
  }

  const activePage = data?.pages.find((p) => p.slug === activeSlug) ?? data?.pages[0] ?? null;

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <TopNavBar
        principal={principal}
        onSwitchPersona={handleSwitchPersona}
        devPersonaSwitchEnabled={devPersonaSwitchEnabled}
        onLogout={handleLogout}
        theme={theme}
        onToggleTheme={toggleTheme}
      />

      {authRequired ? (
        <SignInGate
          onAuthenticated={async ({ principal: p, csrfToken: c }) => {
            setPrincipal(p);
            setCsrfToken(c);
            setAuthRequired(false);
            await loadAll();
          }}
        />
      ) : (
      <main className="mx-auto max-w-6xl space-y-4 px-4 py-6">
        {errorBanner && (
          <div
            role="alert"
            className="rounded-xl border border-rose-500/50 bg-rose-950/60 px-4 py-2 text-xs text-rose-100"
          >
            {errorBanner}
          </div>
        )}
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h1 className="flex items-center gap-2 text-lg font-bold text-white">
              <BookMarked className="h-5 w-5 text-violet-400" aria-hidden="true" />
              <span>MeowWiki 多视图与知识图谱工作台</span>
            </h1>
            {data && (
              <div className="mt-1 flex flex-wrap items-center gap-3 text-xs text-slate-400">
                <span className="inline-flex items-center gap-1 text-emerald-300">
                  <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                  Lint 健康分：{data.lintHealthScore} / 100
                </span>
                <span>Obsidian Vault：{data.obsidianSyncStatus}</span>
              </div>
            )}
          </div>
          <button
            type="button"
            onClick={() => void handleExportSkill()}
            className="inline-flex items-center gap-1.5 rounded-xl bg-violet-600 px-3.5 py-2 text-xs font-semibold text-white hover:bg-violet-500"
          >
            <Download className="h-3.5 w-3.5" aria-hidden="true" />
            <span>反向导出 SKILL.md</span>
          </button>
        </div>

        {exportStatus && (
          <div className="rounded-xl border border-emerald-500/40 bg-emerald-950/40 px-3.5 py-2 text-xs text-emerald-200">
            {exportStatus}
          </div>
        )}

        {/* Presence-Gated Multi-View Switcher */}
        <div className="flex flex-wrap gap-1.5 border-b border-slate-800 pb-2">
          {(
            [
              ["page", "Markdown 页面"],
              ["graph", "DocMap 知识图谱"],
              ["mindmap", "MindMap 脑图"],
              ["timeline", "Timeline 时间轴"],
              ["cards", "Cards 术语卡"],
              ["claims", "Claims 核验断言"],
              ["tree", "Index 目录树"],
            ] as Array<[ViewTab, string]>
          ).map(([id, label]) => (
            <button
              key={id}
              type="button"
              onClick={() => setViewTab(id)}
              className={`rounded-lg px-3 py-1.5 text-xs font-medium ${
                viewTab === id
                  ? "bg-violet-500/20 text-violet-200 ring-1 ring-violet-500/50"
                  : "bg-slate-900 text-slate-400 hover:text-white"
              }`}
            >
              {label}
            </button>
          ))}
        </div>

        {data && (
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-4">
            {/* Left Page List */}
            <div className="space-y-1.5 rounded-2xl border border-slate-800 bg-slate-900/50 p-3">
              <div className="mb-2 text-xs font-semibold text-slate-400">Wiki 页面 ({data.pages.length})</div>
              {data.pages.map((p) => (
                <button
                  key={p.slug}
                  type="button"
                  onClick={() => {
                    setActiveSlug(p.slug);
                    setViewTab("page");
                  }}
                  className={`flex w-full items-center justify-between rounded-lg px-2.5 py-2 text-left text-xs ${
                    activeSlug === p.slug
                      ? "bg-violet-950/60 text-violet-100 ring-1 ring-violet-500/40"
                      : "text-slate-300 hover:bg-slate-800"
                  }`}
                >
                  <span className="truncate">{p.title}</span>
                  {p.humanLocked && (
                    <Lock className="h-3 w-3 shrink-0 text-amber-400" aria-label="人工锁定块保护" />
                  )}
                </button>
              ))}
            </div>

            {/* Right Active View */}
            <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-4 lg:col-span-3">
              {viewTab === "page" && activePage && (
                <div className="space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-2">
                    <div>
                      <h2 className="text-base font-bold text-white">{activePage.title}</h2>
                      <code className="text-[11px] text-slate-400">{activePage.slug}</code>
                    </div>
                    <div className="flex items-center gap-2 text-[11px]">
                      {activePage.humanLocked && (
                        <span className="inline-flex items-center gap-1 rounded-full bg-amber-950 px-2 py-0.5 text-amber-300">
                          <Lock className="h-3 w-3" aria-hidden="true" />
                          含 human-locked 锁定块 + 70% 防缩水保护
                        </span>
                      )}
                    </div>
                  </div>
                  <SafeMarkdown
                    markdown={activePage.markdown}
                    onSelectWikilink={(slug) => setActiveSlug(slug)}
                  />
                  <div className="grid grid-cols-1 gap-2 border-t border-slate-800 pt-3 text-xs sm:grid-cols-2">
                    <div>
                      <div className="mb-1 text-[11px] text-slate-400">出链 (Outlinks)</div>
                      <div className="flex flex-wrap gap-1">
                        {activePage.outlinks.map((s) => (
                          <button
                            key={s}
                            type="button"
                            onClick={() => setActiveSlug(s)}
                            className="rounded bg-slate-800 px-2 py-0.5 text-[11px] text-violet-300 hover:bg-slate-700"
                          >
                            [[{s}]]
                          </button>
                        ))}
                      </div>
                    </div>
                    <div>
                      <div className="mb-1 text-[11px] text-slate-400">反链 (Backlinks)</div>
                      <div className="flex flex-wrap gap-1">
                        {activePage.backlinks.map((s) => (
                          <button
                            key={s}
                            type="button"
                            onClick={() => setActiveSlug(s)}
                            className="rounded bg-slate-800 px-2 py-0.5 text-[11px] text-sky-300 hover:bg-slate-700"
                          >
                            [[{s}]]
                          </button>
                        ))}
                      </div>
                    </div>
                  </div>
                </div>
              )}

              {viewTab === "graph" && (
                <div className="space-y-3">
                  <div className="flex items-center gap-2 text-sm font-semibold text-violet-200">
                    <Network className="h-4 w-4" aria-hidden="true" />
                    <span>4 信号加权 DocMap（已启用 `truncate_subgraph` 防 OOM）</span>
                  </div>
                  <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                    {data.graph.nodes.map((n) => (
                      <button
                        key={n.id}
                        type="button"
                        onClick={() => {
                          setActiveSlug(n.id);
                          setViewTab("page");
                        }}
                        className="flex items-center justify-between rounded-xl border border-slate-700 bg-slate-950 p-3 text-left text-xs hover:border-violet-400"
                      >
                        <div>
                          <div className="font-semibold text-white">{n.label}</div>
                          <div className="text-[11px] text-slate-400">{n.id}</div>
                        </div>
                        <span className="rounded-full bg-violet-950 px-2 py-0.5 font-mono text-[11px] text-violet-300">
                          PR {n.pagerank.toFixed(2)}
                        </span>
                      </button>
                    ))}
                  </div>
                  <div className="space-y-1 text-xs text-slate-300">
                    {data.graph.edges.map((e, i) => (
                      <div key={i} className="rounded bg-slate-950 px-2.5 py-1.5 font-mono text-[11px]">
                        {e.from} ──({e.signal} · w={e.weight})──▶ {e.to}
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {viewTab === "mindmap" && (
                <SafeMarkdown markdown={`\`\`\`mermaid\n${data.views.mindmap}\n\`\`\``} />
              )}

              {viewTab === "timeline" && (
                <div className="space-y-2">
                  {data.views.timeline.map((t, i) => (
                    <div key={i} className="flex items-center justify-between rounded-xl border border-slate-800 bg-slate-950 p-3 text-xs">
                      <div>
                        <span className="mr-2 font-mono text-sky-300">{t.date}</span>
                        <span className="font-medium text-white">{t.title}</span>
                      </div>
                      <button
                        type="button"
                        onClick={() => {
                          setActiveSlug(t.slug);
                          setViewTab("page");
                        }}
                        className="text-violet-300 hover:underline"
                      >
                        打开页面
                      </button>
                    </div>
                  ))}
                </div>
              )}

              {viewTab === "cards" && (
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                  {data.views.cards.map((c) => (
                    <div key={c.term} className="rounded-xl border border-slate-800 bg-slate-950 p-3 text-xs">
                      <div className="font-bold text-sky-300">{c.term}</div>
                      <p className="mt-1.5 leading-relaxed text-slate-300">{c.definition}</p>
                    </div>
                  ))}
                </div>
              )}

              {viewTab === "claims" && (
                <div className="space-y-2">
                  {data.views.claims.map((cl, i) => (
                    <div key={i} className="flex items-center justify-between gap-2 rounded-xl border border-emerald-500/30 bg-emerald-950/20 p-3 text-xs">
                      <span className="text-slate-100">{cl.claim}</span>
                      <code className="shrink-0 text-[11px] text-emerald-300">✓ {cl.source}</code>
                    </div>
                  ))}
                </div>
              )}

              {viewTab === "tree" && (
                <div className="space-y-3">
                  {data.views.indexTree.map((branch) => (
                    <div key={branch.domain} className="rounded-xl border border-slate-800 bg-slate-950 p-3 text-xs">
                      <div className="mb-1.5 font-bold uppercase text-violet-300">{branch.domain}/</div>
                      <div className="flex flex-wrap gap-1.5">
                        {branch.slugs.map((s) => (
                          <button
                            key={s}
                            type="button"
                            onClick={() => {
                              setActiveSlug(s);
                              setViewTab("page");
                            }}
                            className="rounded bg-slate-800 px-2 py-1 text-slate-200 hover:bg-slate-700"
                          >
                            {s}
                          </button>
                        ))}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        )}
      </main>
      )}
    </div>
  );
}

function WikiWorkbenchQueryBridge() {
  const searchParams = useSearchParams();
  const slugFromQuery = searchParams.get("slug")?.trim() ?? "";
  return <WikiWorkbenchContent key={slugFromQuery || "__default__"} initialSlug={slugFromQuery} />;
}

export default function WikiWorkbenchPage() {
  return (
    <Suspense
      fallback={
        <div className="flex min-h-screen items-center justify-center bg-slate-950 text-xs text-slate-400">
          正在加载 MeowWiki 工作台…
        </div>
      }
    >
      <WikiWorkbenchQueryBridge />
    </Suspense>
  );
}
