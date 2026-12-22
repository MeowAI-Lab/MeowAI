"use client";

/**
 * Admin 3-Level Emergency Stop-Loss, 7-Backend Health Matrix, FinOps Cost & OTel Trace Console (`/ops`).
 */

import React, { useCallback, useEffect, useState } from "react";
import { Activity, RefreshCw, ShieldAlert } from "lucide-react";
import { formatMicroUsd, parseFractionOrDecimalToMicroUsd } from "@/shared/cost-math";
import type { KillSwitchLevel } from "@/shared/protocol";
import type { BackendHealthStatus } from "@/server/adapters/backend-adapters";
import type { FeedbackScoreRecord, GenAiSpanRecord } from "@/server/telemetry/otel";
import { SignInGate } from "@/components/auth/SignInGate";
import { TopNavBar, type ClientPrincipal } from "@/components/workspace/TopNavBar";
import { useTheme } from "@/components/ThemeProvider";

interface OpsHealthPayload {
  readonly traceparent: string;
  readonly ops: {
    readonly killSwitchLevel: KillSwitchLevel;
    readonly killSwitchReason: string;
    readonly sheddedTools: string[];
    readonly activePolicyVersion: string;
    readonly spendCapMicroUsd: string;
    readonly totalServerCostMicroUsd: string;
    readonly quotaHardExceeded: boolean;
  };
  readonly backends: BackendHealthStatus[];
  readonly spans: GenAiSpanRecord[];
  readonly feedbacks: FeedbackScoreRecord[];
}

export default function OpsControlPage() {
  const [principal, setPrincipal] = useState<ClientPrincipal | null>(null);
  const [csrfToken, setCsrfToken] = useState("");
  const [devPersonaSwitchEnabled, setDevPersonaSwitchEnabled] = useState(false);
  const [authRequired, setAuthRequired] = useState(false);
  const { theme, toggleTheme } = useTheme();
  const [data, setData] = useState<OpsHealthPayload | null>(null);
  const [probing, setProbing] = useState(false);
  const [capInputUsd, setCapInputUsd] = useState("5.00");
  const [actionMsg, setActionMsg] = useState<string | null>(null);

  const loadAll = useCallback(async (probe = false) => {
    setProbing(probe);
    const authRes = await fetch("/api/auth/persona");
    if (authRes.status === 401) {
      setPrincipal(null);
      setCsrfToken("");
      setAuthRequired(true);
      setProbing(false);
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
    const opsRes = await fetch(`/api/ops/health?${probe ? "probe=1" : "detail=1"}`);
    if (opsRes.ok) {
      const d = (await opsRes.json()) as Partial<OpsHealthPayload>;
      if (d.ops) {
        setData(d as OpsHealthPayload);
      }
    }
    setProbing(false);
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
      const opsRes = await fetch("/api/ops/health?detail=1");
      if (!active) return;
      if (opsRes.ok) {
        const d = (await opsRes.json()) as Partial<OpsHealthPayload>;
        if (active && d.ops) {
          setData(d as OpsHealthPayload);
        }
      }
    };
    void run();
    return () => {
      active = false;
    };
  }, []);

  async function handleSwitchPersona(persona: "engineer" | "approver" | "admin") {
    setActionMsg(null);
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
        await loadAll(false);
      } else {
        const err = (await res.json().catch(() => ({}))) as { error?: string; message?: string };
        setActionMsg(
          `[HTTP ${res.status} ${err.error ?? "PERSONA_SWITCH_FAILED"}] ${err.message ?? "切换登录角色失败。"}`,
        );
      }
    } catch (err) {
      setActionMsg(err instanceof Error ? err.message : "切换登录角色时网络异常。");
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

  async function mutateControl(payload: Record<string, unknown>) {
    setActionMsg(null);
    try {
      const res = await fetch("/api/ops/control", {
        method: "POST",
        headers: { "Content-Type": "application/json", "x-csrf-token": csrfToken },
        body: JSON.stringify(payload),
      });
      const d = (await res.json().catch(() => ({}))) as {
        ok?: boolean;
        error?: string;
        message?: string;
      };
      if (!res.ok) {
        setActionMsg(`[HTTP ${res.status} ${d.error ?? "DENIED"}] ${d.message ?? "无权限或参数非法"}`);
      } else {
        setActionMsg("运维止损策略已秒级生效（含挂起中的 HITL 审批重验门禁）。");
        await loadAll(false);
      }
    } catch (err) {
      setActionMsg(err instanceof Error ? err.message : "运维控制请求失败，请检查网络连接。");
    }
  }

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <TopNavBar
        principal={principal}
        onSwitchPersona={handleSwitchPersona}
        devPersonaSwitchEnabled={devPersonaSwitchEnabled}
        onLogout={handleLogout}
        theme={theme}
        onToggleTheme={toggleTheme}
        totalCostMicroUsd={data?.ops.totalServerCostMicroUsd ?? "0"}
        killSwitchLevel={data?.ops.killSwitchLevel ?? "normal"}
      />

      {authRequired ? (
        <SignInGate
          onAuthenticated={async ({ principal: p, csrfToken: c }) => {
            setPrincipal(p);
            setCsrfToken(c);
            setAuthRequired(false);
            await loadAll(false);
          }}
        />
      ) : (
      <main className="mx-auto max-w-6xl space-y-6 px-4 py-6 text-xs">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h1 className="flex items-center gap-2 text-lg font-bold text-white">
              <Activity className="h-5 w-5 text-rose-400" aria-hidden="true" />
              <span>3 级紧急止损控制面 · FinOps 精确成本 · OTel W3C 追踪</span>
            </h1>
            <p className="mt-1 text-slate-400">
              需要右上角切换至 <strong>运维管理员 (admin)</strong> 角色方可变更止损开关（非 admin 调用返回 HTTP 403）。
            </p>
          </div>
          <button
            type="button"
            disabled={probing}
            onClick={() => void loadAll(true)}
            className="inline-flex items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-900 px-3 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${probing ? "animate-spin" : ""}`} aria-hidden="true" />
            <span>探测 7 大后端实况</span>
          </button>
        </div>

        {actionMsg && (
          <div
            role="status"
            data-testid="ops-action-message"
            className="rounded-xl border border-amber-500/40 bg-amber-950/40 px-4 py-2.5 text-amber-100"
          >
            {actionMsg}
          </div>
        )}

        {data && (
          <>
            {/* 3-Level Kill Switch & Tool Shedding */}
            <section className="grid grid-cols-1 gap-4 lg:grid-cols-2">
              <div className="space-y-3 rounded-2xl border border-rose-500/40 bg-slate-900/70 p-4">
                <div className="flex items-center gap-2 text-sm font-semibold text-rose-200">
                  <ShieldAlert className="h-4 w-4 text-rose-400" aria-hidden="true" />
                  <span>秒级 3 级止损开关 (当前：{data.ops.killSwitchLevel.toUpperCase()})</span>
                </div>
                <div className="flex flex-wrap gap-2">
                  {(["normal", "tool_shedding", "human_fallback", "global_kill"] as KillSwitchLevel[]).map(
                    (lvl) => (
                      <button
                        key={lvl}
                        type="button"
                        data-testid={`killswitch-btn-${lvl}`}
                        onClick={() =>
                          void mutateControl({
                            action: "set_kill_switch",
                            level: lvl,
                            reason: `Admin switched to ${lvl}`,
                          })
                        }
                        className={`rounded-lg px-3 py-1.5 font-semibold ${
                          data.ops.killSwitchLevel === lvl
                            ? "bg-rose-600 text-white"
                            : "border border-slate-700 bg-slate-950 text-slate-300 hover:bg-slate-800"
                        }`}
                      >
                        {lvl}
                      </button>
                    ),
                  )}
                </div>
                <div className="border-t border-slate-800 pt-3">
                  <div className="mb-2 text-slate-400">单工具热降级 (Capability Shedding)：</div>
                  <div className="flex flex-wrap gap-2">
                    {["erp_commit_project_order", "wiki_propose_edit", "workspace_apply_patch"].map((tool) => {
                      const isShed = data.ops.sheddedTools.includes(tool);
                      return (
                        <button
                          key={tool}
                          type="button"
                          onClick={() =>
                            void mutateControl({
                              action: "toggle_tool_shedding",
                              toolName: tool,
                              shed: !isShed,
                            })
                          }
                          className={`rounded-lg border px-2.5 py-1 font-mono text-[11px] ${
                            isShed
                              ? "border-rose-500 bg-rose-950/60 text-rose-200"
                              : "border-slate-700 bg-slate-950 text-slate-300"
                          }`}
                        >
                          {isShed ? "已禁用: " : "运行中: "}
                          {tool}
                        </button>
                      );
                    })}
                  </div>
                </div>
              </div>

              {/* Exact BigInt Spend Cap & Quota Hard Cutoff */}
              <div className="space-y-3 rounded-2xl border border-slate-800 bg-slate-900/70 p-4">
                <div className="text-sm font-semibold text-emerald-300">
                  精确微美元成本预算 & 租户配额 (零浮点漂移)
                </div>
                <div className="grid grid-cols-2 gap-3 rounded-xl bg-slate-950 p-3 font-mono">
                  <div>
                    <div className="text-[11px] text-slate-400">单侧 SERVER 累计成本</div>
                    <div className="mt-1 text-base font-bold text-emerald-300">
                      {formatMicroUsd(BigInt(data.ops.totalServerCostMicroUsd))}
                    </div>
                  </div>
                  <div>
                    <div className="text-[11px] text-slate-400">当前硬上限 (Spend Cap)</div>
                    <div className="mt-1 text-base font-bold text-sky-300">
                      {formatMicroUsd(BigInt(data.ops.spendCapMicroUsd))}
                    </div>
                  </div>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <input
                    type="text"
                    value={capInputUsd}
                    onChange={(e) => setCapInputUsd(e.target.value)}
                    className="w-28 rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 font-mono text-white"
                  />
                  <button
                    type="button"
                    onClick={() => {
                      try {
                        const raw = capInputUsd.trim();
                        if (!raw) {
                          setActionMsg("请输入合法的非负 USD 金额（例如 5.00）。");
                          return;
                        }
                        const micro = parseFractionOrDecimalToMicroUsd(raw);
                        void mutateControl({ action: "update_spend_cap", capMicroUsd: micro.toString() });
                      } catch {
                        setActionMsg("无效 USD 上限格式：请输入非负十进制数字或精确分数（例如 5.00 或 15/2）。");
                      }
                    }}
                    className="rounded-lg bg-sky-600 px-3 py-1.5 font-semibold text-white hover:bg-sky-500"
                  >
                    调整 USD 上限
                  </button>
                  <button
                    type="button"
                    onClick={() =>
                      void mutateControl({
                        action: "set_quota_hard_exceeded",
                        exceeded: !data.ops.quotaHardExceeded,
                      })
                    }
                    className={`rounded-lg border px-3 py-1.5 font-medium ${
                      data.ops.quotaHardExceeded
                        ? "border-rose-500 bg-rose-950 text-rose-200"
                        : "border-slate-700 bg-slate-950 text-slate-300"
                    }`}
                  >
                    {data.ops.quotaHardExceeded ? "解除 100% 硬配额拦截" : "演练 100% 配额截断 (仍放行历史与审批)"}
                  </button>
                </div>
              </div>
            </section>

            {/* 7-Backend Health Probe Matrix */}
            {data.backends.length > 0 && (
              <section className="rounded-2xl border border-slate-800 bg-slate-900/60 p-4">
                <h2 className="mb-3 text-sm font-semibold text-white">7 大兄弟后端实况探针</h2>
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-4">
                  {data.backends.map((b) => (
                    <div
                      key={b.kind}
                      className={`rounded-xl border p-3 ${
                        b.online
                          ? "border-emerald-500/40 bg-emerald-950/20"
                          : "border-slate-800 bg-slate-950"
                      }`}
                    >
                      <div className="font-semibold text-white">{b.kind}</div>
                      <div className="text-[11px] text-slate-400">{b.baseUrl}</div>
                      <div className={`mt-1 font-mono text-[11px] ${b.online ? "text-emerald-300" : "text-slate-500"}`}>
                        {b.online ? `ONLINE (${b.latencyMs}ms)` : "OFFLINE"}
                      </div>
                    </div>
                  ))}
                </div>
              </section>
            )}

            {/* OTel GenAI Spans + Feedbacks */}
            <section className="grid grid-cols-1 gap-4 lg:grid-cols-2">
              <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-4">
                <h2 className="mb-2 text-sm font-semibold text-sky-300">
                  OTel GenAI Spans（metadata_only · 流式 UNSET 不误报）
                </h2>
                <div className="mb-2 font-mono text-[10px] text-slate-500">
                  Current W3C traceparent: {data.traceparent}
                </div>
                <div className="space-y-1.5">
                  {data.spans.length === 0 ? (
                    <p className="text-slate-400">发起一次流式对话后即可在此查看 W3C Span 记录。</p>
                  ) : (
                    data.spans.map((s) => (
                      <div key={s.spanId} className="rounded-lg bg-slate-950 p-2 font-mono text-[11px]">
                        <span className="text-sky-300">{s.operation}</span> [{s.backend}] · status={s.status} ·
                        alert={String(s.alertTriggered)} · cost={formatMicroUsd(BigInt(s.costMicroUsd))} · TTFT={s.ttftMs ?? 0}ms
                      </div>
                    ))
                  )}
                </div>
              </div>

              <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-4">
                <h2 className="mb-2 text-sm font-semibold text-amber-300">
                  评测飞轮反馈采集（显式点赞/踩 + 审批拒绝原因）
                </h2>
                <div className="space-y-1.5">
                  {data.feedbacks.length === 0 ? (
                    <p className="text-slate-400">在工作台点赞/点踩或在审批收件箱拒绝工单后将自动关联 trace_id 入库。</p>
                  ) : (
                    data.feedbacks.map((f, i) => (
                      <div key={i} className="rounded-lg bg-slate-950 p-2 font-mono text-[11px]">
                        [{f.kind}] score={f.score} · trace={f.traceId.slice(0, 10)} · {f.reason ?? "ok"}
                      </div>
                    ))
                  )}
                </div>
              </div>
            </section>
          </>
        )}
      </main>
      )}
    </div>
  );
}
