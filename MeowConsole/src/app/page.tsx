"use client";

/**
 * Main Universal Streaming Workspace (80%+ Shared Frontend Shell Across All 7 Backends).
 */

import React, { useCallback, useEffect, useRef, useState } from "react";
import { useRouter } from "next/navigation";
import {
  BookOpen,
  GitFork,
  Plus,
  Send,
  Square,
  ThumbsDown,
  ThumbsUp,
  Trash2,
} from "lucide-react";
import type { CitationRecord, ConflictRecord, MemoryItem } from "@/shared/citation-types";
import type { BackendKind, SessionSummary, UIMessage } from "@/shared/protocol";
import {
  applyCanonicalStreamEvent,
  bumpRunRevision,
  createInitialRunState,
  type StreamingRunState,
} from "@/client/store/stream-reducer";
import { consumeGaplessSseStream } from "@/client/transport/gapless-sse";
import { SignInGate } from "@/components/auth/SignInGate";
import { ApprovalCard } from "@/components/hitl/ApprovalCard";
import { CitationDrawer } from "@/components/provenance/CitationDrawer";
import { SafeMarkdown } from "@/components/stream/SafeMarkdown";
import {
  A2UISurfaceRenderer,
  SubagentStatusRow,
  ThinkingBlockCard,
  ToolCallCard,
} from "@/components/stream/ThinkingAndToolCards";
import { TopNavBar, type ClientPrincipal } from "@/components/workspace/TopNavBar";
import { useTheme } from "@/components/ThemeProvider";

const BACKEND_OPTIONS: Array<{ kind: BackendKind; label: string; portHint: string }> = [
  { kind: "meowrag", label: "MeowRAG", portHint: ":8000" },
  { kind: "meowwiki", label: "MeowWiki", portHint: ":8020" },
  { kind: "meowflow", label: "MeowFlow", portHint: ":8010" },
  { kind: "meowharness", label: "MeowHarness", portHint: ":8090" },
  { kind: "meowgate", label: "MeowGate", portHint: ":8095" },
  { kind: "meowvoice", label: "MeowVoice 音视频", portHint: ":8030" },
  { kind: "meowhub", label: "MeowHub 多Harness", portHint: ":8040" },
];

export default function WorkspacePage() {
  const router = useRouter();
  const [principal, setPrincipal] = useState<ClientPrincipal | null>(null);
  const [csrfToken, setCsrfToken] = useState("");
  const [devPersonaSwitchEnabled, setDevPersonaSwitchEnabled] = useState(false);
  const [authRequired, setAuthRequired] = useState(false);
  const { theme, toggleTheme } = useTheme();
  const [backend, setBackend] = useState<BackendKind>("meowrag");
  const [sessions, setSessions] = useState<SessionSummary[]>([]);
  const [activeSessionId, setActiveSessionId] = useState<string>("");
  const [sessionFilter, setSessionFilter] = useState("");
  const [messages, setMessages] = useState<UIMessage[]>([]);
  const [liveRun, setLiveRun] = useState<StreamingRunState | null>(null);
  const [sseStatus, setSseStatus] = useState<string>("idle");
  const [input, setInput] = useState("");
  const [steerInput, setSteerInput] = useState("");
  const [drawerOpen, setDrawerOpen] = useState(true);
  const [selectedHandle, setSelectedHandle] = useState<string | null>(null);
  const [conflicts, setConflicts] = useState<ConflictRecord[]>([]);
  const [memories, setMemories] = useState<MemoryItem[]>([]);
  const [spillPreview, setSpillPreview] = useState<{ uri: string; content: string } | null>(null);
  const [pendingApprovals, setPendingApprovals] = useState(0);
  const [killSwitchLevel, setKillSwitchLevel] = useState("normal");
  const [totalCostMicroUsd, setTotalCostMicroUsd] = useState("0");
  const [lastCacheRatio, setLastCacheRatio] = useState<number | undefined>(undefined);
  const [errorBanner, setErrorBanner] = useState<string | null>(null);
  const [feedbackSent, setFeedbackSent] = useState<Record<string, "up" | "down">>({});

  const abortCtrlRef = useRef<AbortController | null>(null);
  const liveRunRef = useRef<StreamingRunState | null>(null);
  const scrollEndRef = useRef<HTMLDivElement | null>(null);
  const stickyBottomRef = useRef(true);

  const refreshMetadata = useCallback(async () => {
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
    const [sessRes, provRes, aprRes, opsRes] = await Promise.all([
      fetch("/api/sessions"),
      fetch("/api/provenance"),
      fetch("/api/approvals"),
      fetch("/api/ops/health?detail=1"),
    ]);
    if (sessRes.ok) {
      const s = (await sessRes.json()) as { items: SessionSummary[] };
      setSessions(s.items);
    }
    if (provRes.ok) {
      const p = (await provRes.json()) as { conflicts: ConflictRecord[]; memories: MemoryItem[] };
      setConflicts(p.conflicts);
      setMemories(p.memories);
    }
    if (aprRes.ok) {
      const ap = (await aprRes.json()) as { tickets: Array<{ status: string }> };
      setPendingApprovals(ap.tickets.filter((t) => t.status === "PENDING" || t.status === "INDETERMINATE_RECONCILE_REQUIRED").length);
    }
    if (opsRes.ok) {
      const op = (await opsRes.json()) as {
        ops?: { killSwitchLevel: string; totalServerCostMicroUsd: string };
      };
      if (op.ops) {
        setKillSwitchLevel(op.ops.killSwitchLevel);
        setTotalCostMicroUsd(op.ops.totalServerCostMicroUsd);
      }
    }
  }, []);

  const loadSessionMessages = useCallback(async (sid: string) => {
    const res = await fetch(`/api/sessions/${encodeURIComponent(sid)}`);
    if (res.ok) {
      const d = (await res.json()) as { messages: UIMessage[] };
      setMessages(d.messages);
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
      const [sessRes, provRes, aprRes, opsRes] = await Promise.all([
        fetch("/api/sessions"),
        fetch("/api/provenance"),
        fetch("/api/approvals"),
        fetch("/api/ops/health?detail=1"),
      ]);
      if (!active) return;
      if (sessRes.ok) {
        const s = (await sessRes.json()) as { items: SessionSummary[] };
        if (active) setSessions(s.items);
      }
      if (provRes.ok) {
        const p = (await provRes.json()) as { conflicts: ConflictRecord[]; memories: MemoryItem[] };
        if (active) {
          setConflicts(p.conflicts);
          setMemories(p.memories);
        }
      }
      if (aprRes.ok) {
        const ap = (await aprRes.json()) as { tickets: Array<{ status: string }> };
        if (active) {
          setPendingApprovals(
            ap.tickets.filter(
              (t) => t.status === "PENDING" || t.status === "INDETERMINATE_RECONCILE_REQUIRED",
            ).length,
          );
        }
      }
      if (opsRes.ok) {
        const op = (await opsRes.json()) as {
          ops?: { killSwitchLevel: string; totalServerCostMicroUsd: string };
        };
        if (active && op.ops) {
          setKillSwitchLevel(op.ops.killSwitchLevel);
          setTotalCostMicroUsd(op.ops.totalServerCostMicroUsd);
        }
      }
    };
    void run();
    return () => {
      active = false;
      abortCtrlRef.current?.abort();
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
        setActiveSessionId("");
        setMessages([]);
        await refreshMetadata();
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
    abortCtrlRef.current?.abort();
    await fetch("/api/auth/logout", {
      method: "POST",
      headers: { "x-csrf-token": csrfToken },
    });
    setPrincipal(null);
    setCsrfToken("");
    setSessions([]);
    setMessages([]);
    setActiveSessionId("");
    setAuthRequired(true);
  }

  async function handleStartRun(promptText: string) {
    const trimmed = promptText.trim();
    if (!trimmed) return;
    setErrorBanner(null);

    // Abort any prior SSE consumer cleanly
    abortCtrlRef.current?.abort();
    const ctrl = new AbortController();
    abortCtrlRef.current = ctrl;

    const userMsg: UIMessage = {
      id: `local_u_${Date.now()}`,
      role: "user",
      createdAt: new Date().toISOString(),
      backend,
      parts: [{ type: "text", partId: `u_${Date.now()}`, text: trimmed, phase: "final" }],
      citations: [],
      conflicts: [],
      refused: false,
      reasoningOnlyEmptyAnswer: false,
      needsHumanVerification: false,
      degradedBadges: [],
    };
    setMessages((prev) => [...prev, userMsg]);
    setInput("");

    let startRes: Response;
    try {
      startRes = await fetch("/api/stream/runs", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-csrf-token": csrfToken,
        },
        body: JSON.stringify({
          backend,
          input: trimmed,
          sessionId: activeSessionId || undefined,
        }),
      });
    } catch (err) {
      setMessages((prev) => prev.filter((m) => m.id !== userMsg.id));
      setInput(trimmed);
      setErrorBanner(err instanceof Error ? err.message : "网络错误，启动流式任务失败");
      return;
    }

    if (!startRes.ok) {
      const errData = (await startRes.json().catch(() => ({}))) as {
        error?: string;
        message?: string;
      };
      setMessages((prev) => prev.filter((m) => m.id !== userMsg.id));
      setInput(trimmed);
      setErrorBanner(`[HTTP ${startRes.status} ${errData.error ?? "ERROR"}] ${errData.message ?? "启动流式任务失败"}`);
      return;
    }

    const started = (await startRes.json()) as {
      runId: string;
      sessionId: string;
      traceId: string;
      streamUrl: string;
    };
    setActiveSessionId(started.sessionId);

    const initialState = createInitialRunState({
      runId: started.runId,
      sessionId: started.sessionId,
      backend,
      traceId: started.traceId,
    });
    liveRunRef.current = initialState;
    setLiveRun(initialState);

    try {
      await consumeGaplessSseStream({
        url: started.streamUrl,
        signal: ctrl.signal,
        onStatusChange: (s) => setSseStatus(s),
        onEvent: (ev) => {
          const base = liveRunRef.current ?? initialState;
          const next = applyCanonicalStreamEvent(base, ev);
          liveRunRef.current = next;
          setLiveRun(next);
          if (next.message.usage) {
            setLastCacheRatio(next.message.usage.cacheHitRatio);
          }
          if (stickyBottomRef.current) {
            scrollEndRef.current?.scrollIntoView({ behavior: "smooth" });
          }
        },
      });
    } catch (err) {
      if (!ctrl.signal.aborted) {
        setErrorBanner(err instanceof Error ? err.message : "SSE 连接中断");
      }
    } finally {
      const settled = liveRunRef.current;
      liveRunRef.current = null;
      if (settled) {
        setMessages((prev) => [...prev, settled.message]);
      }
      setLiveRun(null);
      void refreshMetadata();
    }
  }

  async function handleHardAbort() {
    const active = liveRunRef.current ?? liveRun;
    if (!active) return;
    const bumped = bumpRunRevision(active);
    liveRunRef.current = bumped;
    setLiveRun(bumped);
    await fetch(`/api/runs/${encodeURIComponent(active.runId)}/abort`, {
      method: "POST",
      headers: { "x-csrf-token": csrfToken },
    });
    abortCtrlRef.current?.abort();
  }

  async function handleSteer() {
    const active = liveRunRef.current ?? liveRun;
    if (!active || !steerInput.trim()) return;
    const bumped = bumpRunRevision(active);
    liveRunRef.current = bumped;
    setLiveRun(bumped);
    await fetch(`/api/runs/${encodeURIComponent(active.runId)}/steer`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "x-csrf-token": csrfToken },
      body: JSON.stringify({ instruction: steerInput.trim() }),
    });
    setSteerInput("");
  }

  async function handleForkSession(sid: string) {
    const res = await fetch(`/api/sessions/${encodeURIComponent(sid)}/fork`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "x-csrf-token": csrfToken },
      body: JSON.stringify({}),
    });
    if (res.ok) {
      const d = (await res.json()) as { session: SessionSummary };
      await refreshMetadata();
      setActiveSessionId(d.session.sessionId);
      await loadSessionMessages(d.session.sessionId);
    }
  }

  async function handleDeleteSession(sid: string) {
    const res = await fetch(`/api/sessions/${encodeURIComponent(sid)}`, {
      method: "DELETE",
      headers: { "x-csrf-token": csrfToken },
    });
    if (res.ok && activeSessionId === sid) {
      setActiveSessionId("");
      setMessages([]);
    }
    await refreshMetadata();
  }

  async function handleInspectSpill(uri: string) {
    const res = await fetch(`/api/provenance?spillUri=${encodeURIComponent(uri)}`);
    if (res.ok) {
      const d = (await res.json()) as { spillUri: string; content: string };
      setSpillPreview({ uri: d.spillUri, content: d.content });
      setSelectedHandle(null);
      setDrawerOpen(true);
    }
  }

  async function sendFeedback(msg: UIMessage, vote: "up" | "down") {
    await fetch("/api/telemetry/feedback", {
      method: "POST",
      headers: { "Content-Type": "application/json", "x-csrf-token": csrfToken },
      body: JSON.stringify({
        traceId: msg.traceId ?? "0000000000000000",
        runId: msg.runId ?? msg.id,
        kind: "explicit_thumbs",
        score: vote === "up" ? 1 : 0,
      }),
    });
    setFeedbackSent((prev) => ({ ...prev, [msg.id]: vote }));
  }

  const allDisplayMessages: UIMessage[] = liveRun ? [...messages, liveRun.message] : messages;
  const latestCitations: CitationRecord[] = (() => {
    for (let i = allDisplayMessages.length - 1; i >= 0; i -= 1) {
      const c = allDisplayMessages[i]!.citations;
      if (c.length > 0) return c;
    }
    return [];
  })();

  const filteredSessions = sessions.filter(
    (s) =>
      !sessionFilter.trim() ||
      s.title.toLowerCase().includes(sessionFilter.trim().toLowerCase()),
  );

  return (
    <div className="flex h-screen flex-col overflow-hidden bg-slate-950 text-slate-100">
      <TopNavBar
        principal={principal}
        onSwitchPersona={handleSwitchPersona}
        devPersonaSwitchEnabled={devPersonaSwitchEnabled}
        onLogout={handleLogout}
        theme={theme}
        onToggleTheme={toggleTheme}
        totalCostMicroUsd={totalCostMicroUsd}
        cacheHitRatio={lastCacheRatio}
        pendingApprovalCount={pendingApprovals}
        killSwitchLevel={killSwitchLevel}
      />

      {authRequired ? (
        <SignInGate
          onAuthenticated={async ({ principal: p, csrfToken: c }) => {
            setPrincipal(p);
            setCsrfToken(c);
            setAuthRequired(false);
            await refreshMetadata();
          }}
        />
      ) : (
      <div className="flex min-h-0 flex-1 overflow-hidden">
        {/* Left Sidebar: Session Browser (5 primitives + Lossless Fork) */}
        <aside className="hidden w-64 shrink-0 flex-col border-r border-slate-800 bg-slate-950/90 p-3 md:flex">
          <div className="mb-2 flex items-center justify-between">
            <span className="text-xs font-semibold text-slate-300">会话管理 (支持无损 Fork)</span>
            <button
              type="button"
              onClick={() => {
                setActiveSessionId(`sess_${Date.now()}`);
                setMessages([]);
              }}
              className="inline-flex items-center gap-1 rounded-lg bg-sky-600 px-2 py-1 text-[11px] font-medium text-white hover:bg-sky-500"
            >
              <Plus className="h-3 w-3" aria-hidden="true" />
              <span>新建</span>
            </button>
          </div>
          <input
            type="search"
            value={sessionFilter}
            onChange={(e) => setSessionFilter(e.target.value)}
            placeholder="搜索会话标题…"
            className="mb-2 rounded-lg border border-slate-800 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-200 placeholder:text-slate-500"
          />
          <div className="flex-1 space-y-1 overflow-y-auto">
            {filteredSessions.map((s) => (
              <div
                key={s.sessionId}
                className={`group rounded-lg border p-2 text-xs ${
                  activeSessionId === s.sessionId
                    ? "border-sky-500/50 bg-sky-950/40 text-white"
                    : "border-transparent bg-slate-900/40 text-slate-300 hover:bg-slate-900"
                }`}
              >
                <button
                  type="button"
                  onClick={() => {
                    setActiveSessionId(s.sessionId);
                    void loadSessionMessages(s.sessionId);
                  }}
                  className="block w-full truncate text-left font-medium"
                >
                  {s.title}
                </button>
                <div className="mt-1 flex items-center justify-between text-[10px] text-slate-500">
                  <span>{s.parentSessionId ? "⎇ 分支会话" : s.backend}</span>
                  <div className="flex items-center gap-1">
                    <button
                      type="button"
                      title="无损 Fork 分支"
                      onClick={() => void handleForkSession(s.sessionId)}
                      className="rounded p-0.5 text-slate-400 hover:bg-slate-800 hover:text-sky-300"
                    >
                      <GitFork className="h-3 w-3" aria-hidden="true" />
                    </button>
                    <button
                      type="button"
                      title="软删除会话"
                      onClick={() => void handleDeleteSession(s.sessionId)}
                      className="rounded p-0.5 text-slate-400 hover:bg-slate-800 hover:text-rose-300"
                    >
                      <Trash2 className="h-3 w-3" aria-hidden="true" />
                    </button>
                  </div>
                </div>
              </div>
            ))}
          </div>
        </aside>

        {/* Center: Universal Streaming Conversation & Controls */}
        <main className="flex min-w-0 flex-1 flex-col">
          {/* Backend Switcher Bar (80%+ Shared Frontend Shell) */}
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 bg-slate-900/50 px-4 py-2 text-xs">
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-[11px] text-slate-400">后端引擎：</span>
              {BACKEND_OPTIONS.map((opt) => (
                <button
                  key={opt.kind}
                  type="button"
                  data-testid={`backend-tab-${opt.kind}`}
                  onClick={() => setBackend(opt.kind)}
                  className={`rounded-lg border px-2.5 py-1 text-[11px] font-medium transition ${
                    backend === opt.kind
                      ? "border-sky-400 bg-sky-500/20 text-sky-200"
                      : "border-slate-800 bg-slate-900 text-slate-400 hover:text-slate-200"
                  }`}
                >
                  {opt.label} <span className="opacity-60">({opt.portHint})</span>
                </button>
              ))}
            </div>
            <div className="flex items-center gap-2">
              <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-[10px] text-slate-300">
                SSE: {sseStatus}
              </span>
              <button
                type="button"
                onClick={() => setDrawerOpen((v) => !v)}
                className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1 text-[11px] text-slate-200 hover:bg-slate-800"
              >
                <BookOpen className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
                <span>{drawerOpen ? "隐藏溯源抽屉" : "打开溯源抽屉"}</span>
              </button>
            </div>
          </div>

          {errorBanner && (
            <div
              role="alert"
              data-testid="workspace-error-banner"
              className="border-b border-rose-500/50 bg-rose-950/60 px-4 py-2 text-xs text-rose-100"
            >
              {errorBanner}
            </div>
          )}

          {/* Streaming Message Timeline */}
          <div
            aria-live="polite"
            onScroll={(e) => {
              const el = e.currentTarget;
              stickyBottomRef.current = el.scrollHeight - el.scrollTop - el.clientHeight < 64;
            }}
            className="flex-1 space-y-4 overflow-y-auto px-4 py-4"
          >
            {allDisplayMessages.map((msg) => (
              <article
                key={msg.id}
                className={`rounded-2xl border p-4 ${
                  msg.role === "user"
                    ? "ml-auto max-w-2xl border-sky-500/30 bg-sky-950/30"
                    : "border-slate-800 bg-slate-900/60"
                }`}
              >
                <div className="mb-2 flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-400">
                  <div className="flex items-center gap-2">
                    <span className="font-semibold text-slate-200">
                      {msg.role === "user" ? principal?.displayName ?? "用户" : `MeowConsole · ${msg.backend ?? backend}`}
                    </span>
                    {msg.traceId && (
                      <code className="rounded bg-slate-950 px-1.5 py-0.5 text-[10px] text-slate-500">
                        trace:{msg.traceId.slice(0, 10)}
                      </code>
                    )}
                    {msg.degradedBadges.map((b) => (
                      <span key={b} className="rounded bg-amber-950 px-1.5 py-0.5 text-[10px] text-amber-300">
                        {b}
                      </span>
                    ))}
                  </div>
                  {msg.role === "assistant" && (
                    <div className="flex items-center gap-1.5">
                      <button
                        type="button"
                        aria-label="点赞反馈"
                        onClick={() => void sendFeedback(msg, "up")}
                        className={`rounded p-1 hover:bg-slate-800 ${
                          feedbackSent[msg.id] === "up" ? "text-emerald-400" : "text-slate-500"
                        }`}
                      >
                        <ThumbsUp className="h-3.5 w-3.5" aria-hidden="true" />
                      </button>
                      <button
                        type="button"
                        aria-label="点踩反馈"
                        onClick={() => void sendFeedback(msg, "down")}
                        className={`rounded p-1 hover:bg-slate-800 ${
                          feedbackSent[msg.id] === "down" ? "text-rose-400" : "text-slate-500"
                        }`}
                      >
                        <ThumbsDown className="h-3.5 w-3.5" aria-hidden="true" />
                      </button>
                    </div>
                  )}
                </div>

                {msg.reasoningOnlyEmptyAnswer && (
                  <div className="mb-2 rounded-lg border border-amber-500/50 bg-amber-950/40 px-3 py-2 text-xs text-amber-200">
                    诊断提示：模型仅输出了思考链而未产出最终答案（Reasoning-Only 拦截告警）。
                  </div>
                )}

                {msg.parts.map((part, pIdx) => {
                  switch (part.type) {
                    case "thinking":
                      return <ThinkingBlockCard key={pIdx} thinking={part.thinking} />;
                    case "tool":
                      return (
                        <ToolCallCard
                          key={pIdx}
                          tool={part.tool}
                          sessionId={activeSessionId}
                          runId={msg.runId}
                          theme={theme}
                          csrfToken={csrfToken}
                          onInspectSpill={(u) => void handleInspectSpill(u)}
                          onMcpAppTicketCreated={() => void refreshMetadata()}
                        />
                      );
                    case "subagent":
                      return <SubagentStatusRow key={pIdx} subagent={part.subagent} />;
                    case "approval":
                      return (
                        <ApprovalCard
                          key={part.ticket.ticketId}
                          ticket={part.ticket}
                          csrfToken={csrfToken}
                          currentUserId={principal?.userId}
                          onResolved={() => void refreshMetadata()}
                        />
                      );
                    case "a2ui":
                      return <A2UISurfaceRenderer key={pIdx} payload={part.payload} />;
                    case "text":
                      return (
                        <SafeMarkdown
                          key={pIdx}
                          markdown={part.text}
                          onSelectCitation={(h) => {
                            setSelectedHandle(h);
                            setSpillPreview(null);
                            setDrawerOpen(true);
                          }}
                          onSelectWikilink={(slug) => {
                            router.push(slug ? `/wiki?slug=${encodeURIComponent(slug)}` : "/wiki");
                          }}
                        />
                      );
                    case "notice":
                      return (
                        <div
                          key={pIdx}
                          className={`my-2 rounded-lg border px-3 py-2 text-xs ${
                            part.severity === "error"
                              ? "border-rose-500/50 bg-rose-950/40 text-rose-200"
                              : "border-amber-500/40 bg-amber-950/30 text-amber-200"
                          }`}
                        >
                          <strong>[{part.code}]</strong> {part.message}
                        </div>
                      );
                    case "echo-brief":
                      return (
                        <div key={pIdx} className="my-2 rounded-lg border border-sky-500/40 bg-sky-950/30 p-3 text-xs">
                          <div className="font-semibold text-sky-200">Echo Brief 意图确认卡</div>
                          <div className="mt-1 text-slate-300">目标：{part.proposedGoal}</div>
                        </div>
                      );
                  }
                })}
              </article>
            ))}
            <div ref={scrollEndRef} />
          </div>

          {/* Mid-Flight Hard Abort & Interactive Steer Control Strip */}
          {liveRun && (
            <div className="flex flex-wrap items-center gap-2 border-t border-sky-500/30 bg-sky-950/30 px-4 py-2 text-xs">
              <button
                type="button"
                onClick={() => void handleHardAbort()}
                className="inline-flex items-center gap-1 rounded-lg bg-rose-600 px-3 py-1.5 font-semibold text-white hover:bg-rose-500"
              >
                <Square className="h-3 w-3 fill-current" aria-hidden="true" />
                <span>硬中断 (保留已输出)</span>
              </button>
              <input
                type="text"
                value={steerInput}
                onChange={(e) => setSteerInput(e.target.value)}
                placeholder="运行中插话转向 (Mid-Flight Steer)…"
                className="min-w-[200px] flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-1 text-xs text-white"
              />
              <button
                type="button"
                onClick={() => void handleSteer()}
                className="rounded-lg border border-sky-400/50 bg-sky-900/60 px-3 py-1 font-medium text-sky-100 hover:bg-sky-800"
              >
                发送转向
              </button>
            </div>
          )}

          {/* Chat Input */}
          <div className="border-t border-slate-800 bg-slate-950 px-4 py-3">
            <form
              onSubmit={(e) => {
                e.preventDefault();
                void handleStartRun(input);
              }}
              className="flex items-center gap-2"
            >
              <input
                type="text"
                value={input}
                onChange={(e) => setInput(e.target.value)}
                placeholder="输入问题或指令，发送至已选后端服务…"
                className="flex-1 rounded-xl border border-slate-700 bg-slate-900 px-3.5 py-2.5 text-sm text-white placeholder:text-slate-500 focus:border-sky-500 focus:outline-none"
              />
              <button
                type="submit"
                disabled={!input.trim() || Boolean(liveRun)}
                className="inline-flex items-center gap-1.5 rounded-xl bg-sky-600 px-4 py-2.5 text-sm font-semibold text-white hover:bg-sky-500 disabled:opacity-50"
              >
                <Send className="h-4 w-4" aria-hidden="true" />
                <span>发送</span>
              </button>
            </form>
          </div>
        </main>

        {/* Right Sidebar: Citation Drawer + Conflict Adjudication + User Memory Privacy RTBF */}
        <CitationDrawer
          open={drawerOpen}
          onClose={() => setDrawerOpen(false)}
          citations={latestCitations}
          selectedHandle={selectedHandle}
          onSelectHandle={(h) => setSelectedHandle(h)}
          conflicts={conflicts}
          memories={memories}
          spillPreview={spillPreview}
          csrfToken={csrfToken}
          onRefreshProvenance={() => void refreshMetadata()}
        />
      </div>
      )}
    </div>
  );
}
