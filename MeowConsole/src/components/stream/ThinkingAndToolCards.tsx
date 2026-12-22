"use client";

/**
 * Collapsible Thinking Block, Tool Invocation Card (Risk Badge + Spill-URI + MCP App slot),
 * Subagent Timeline (`executorId`/`taskId` keyed), and Validated A2UI Declarative Surface Renderer.
 */

import React, { useState } from "react";
import {
  AlertTriangle,
  Bot,
  Brain,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  FileOutput,
  ShieldCheck,
  Wrench,
  XCircle,
} from "lucide-react";
import { validateAndSanitizeA2UISurface, type A2UINode } from "@/shared/a2ui-validator";
import type {
  SubagentStepView,
  ThinkingBlockView,
  ToolCallView,
} from "@/shared/protocol";
import { sanitizeTerminalOutput } from "@/shared/security-guards";
import { MCPAppHost } from "@/components/mcp-apps/MCPAppHost";

export function ThinkingBlockCard({ thinking }: { readonly thinking: ThinkingBlockView }) {
  const [expanded, setExpanded] = useState(false);
  const durationLabel = thinking.endedAtMs
    ? `${Math.max(1, Math.round((thinking.endedAtMs - thinking.startedAtMs) / 100) / 10)}s`
    : "深度思考中…";

  return (
    <div className="my-2 rounded-xl border border-indigo-500/30 bg-indigo-950/25 text-xs">
      <button
        type="button"
        onClick={() => setExpanded((v) => !v)}
        aria-expanded={expanded}
        className="flex w-full items-center justify-between gap-2 px-3 py-2 text-left text-indigo-200 hover:bg-indigo-950/40"
      >
        <span className="flex items-center gap-2 font-medium">
          <Brain className="h-3.5 w-3.5 text-indigo-400" aria-hidden="true" />
          <span>思考过程：{thinking.summary}</span>
          <span className="rounded-full bg-indigo-500/20 px-2 py-0.5 text-[10px] text-indigo-300">
            {durationLabel}
          </span>
          {thinking.opaqueSignature && (
            <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
              signature preserved
            </span>
          )}
        </span>
        {expanded ? (
          <ChevronDown className="h-3.5 w-3.5" aria-hidden="true" />
        ) : (
          <ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />
        )}
      </button>
      {expanded && (
        <div className="border-t border-indigo-500/20 px-3 py-2 text-indigo-100/90">
          {thinking.redacted ? (
            <p className="italic text-slate-400">
              原始内部推理链已按 Harmony `analysis` 通道策略隔离，仅展示安全摘要。
            </p>
          ) : (
            <p className="whitespace-pre-wrap leading-relaxed">
              {thinking.safeDisplayText || "（正在思考，尚未生成文本摘要）"}
            </p>
          )}
        </div>
      )}
    </div>
  );
}

const RISK_BADGE_STYLES: Record<ToolCallView["riskTier"], { label: string; cls: string }> = {
  L0_READ: { label: "L0 只读", cls: "border-emerald-500/40 bg-emerald-950/50 text-emerald-200" },
  L1_REVERSIBLE_WRITE: { label: "L1 可逆写", cls: "border-sky-500/40 bg-sky-950/50 text-sky-200" },
  L2_HIGH_RISK_WRITE: { label: "L2 高危需批", cls: "border-amber-500/50 bg-amber-950/60 text-amber-200" },
  L3_CRITICAL_RESTRICTED: { label: "L3 受限红线", cls: "border-rose-500/50 bg-rose-950/60 text-rose-200" },
};

export function ToolCallCard({
  tool,
  sessionId,
  runId,
  theme,
  csrfToken,
  onInspectSpill,
  onMcpAppTicketCreated,
}: {
  readonly tool: ToolCallView;
  readonly sessionId: string;
  readonly runId?: string;
  readonly theme: "dark" | "light";
  readonly csrfToken: string;
  readonly onInspectSpill?: (uri: string) => void;
  readonly onMcpAppTicketCreated?: () => void;
}) {
  const [expanded, setExpanded] = useState(Boolean(tool.mcpApp));
  const risk = RISK_BADGE_STYLES[tool.riskTier];
  const isError = tool.state === "output-error" || tool.state === "output-denied";

  return (
    <div className="my-2 rounded-xl border border-slate-700/80 bg-slate-900/70 text-xs">
      <button
        type="button"
        onClick={() => setExpanded((v) => !v)}
        aria-expanded={expanded}
        className="flex w-full flex-wrap items-center justify-between gap-2 px-3 py-2 text-left hover:bg-slate-800/60"
      >
        <span className="flex flex-wrap items-center gap-2">
          <Wrench className="h-3.5 w-3.5 text-sky-400" aria-hidden="true" />
          <code className="font-mono font-semibold text-slate-100">{tool.toolName}</code>
          <span className={`rounded-full border px-2 py-0.5 text-[10px] font-medium ${risk.cls}`}>
            {risk.label}
          </span>
          <span className="inline-flex items-center gap-1 text-[11px] text-slate-300">
            {isError ? (
              <XCircle className="h-3 w-3 text-rose-400" aria-hidden="true" />
            ) : tool.state === "output-available" ? (
              <CheckCircle2 className="h-3 w-3 text-emerald-400" aria-hidden="true" />
            ) : (
              <span className="inline-block h-2 w-2 animate-pulse rounded-full bg-sky-400" />
            )}
            <span>{tool.state}</span>
          </span>
          {tool.durationMs !== undefined && (
            <span className="text-[11px] text-slate-400">{tool.durationMs}ms</span>
          )}
        </span>
        {expanded ? (
          <ChevronDown className="h-3.5 w-3.5 text-slate-400" aria-hidden="true" />
        ) : (
          <ChevronRight className="h-3.5 w-3.5 text-slate-400" aria-hidden="true" />
        )}
      </button>

      {expanded && (
        <div className="space-y-2 border-t border-slate-800 px-3 py-2.5">
          <div>
            <div className="mb-1 text-[11px] font-medium text-slate-400">
              {tool.argsPartialRaw && Object.keys(tool.argsRedacted).length === 0
                ? "入参（流式增量预览）"
                : "入参（已脱敏）"}
            </div>
            <pre
              data-testid={`tool-args-${tool.toolCallId}`}
              className="overflow-x-auto rounded bg-slate-950 p-2 font-mono text-[11px] text-slate-300"
            >
              {tool.argsPartialRaw && Object.keys(tool.argsRedacted).length === 0
                ? sanitizeTerminalOutput(tool.argsPartialRaw)
                : JSON.stringify(tool.argsRedacted, null, 2)}
            </pre>
            {tool.argsPartialRaw && Object.keys(tool.argsRedacted).length > 0 && (
              <pre
                data-testid={`tool-args-partial-${tool.toolCallId}`}
                className="mt-1 overflow-x-auto rounded bg-slate-950/70 p-2 font-mono text-[11px] text-sky-300"
              >
                {sanitizeTerminalOutput(tool.argsPartialRaw)}
              </pre>
            )}
          </div>
          {tool.outputPreview && (
            <div>
              <div className="mb-1 flex items-center justify-between text-[11px] font-medium text-slate-400">
                <span>执行结果摘要</span>
                {tool.truncated && tool.spillUri && (
                  <button
                    type="button"
                    onClick={() => onInspectSpill?.(tool.spillUri!)}
                    className="inline-flex items-center gap-1 rounded border border-sky-500/40 bg-sky-950/50 px-2 py-0.5 text-[11px] text-sky-200 hover:bg-sky-900/60"
                  >
                    <FileOutput className="h-3 w-3" aria-hidden="true" />
                    <span>检视外溢载荷 (Spill-URI)</span>
                  </button>
                )}
              </div>
              <pre className="overflow-x-auto rounded bg-slate-950 p-2 font-mono text-[11px] text-emerald-200">
                {sanitizeTerminalOutput(tool.outputPreview)}
              </pre>
            </div>
          )}
          {tool.selfHealHint && (
            <div className="rounded border border-amber-500/40 bg-amber-950/40 p-2 text-amber-200">
              自愈提示：{tool.selfHealHint}
            </div>
          )}
          {tool.mcpApp && (
            <div className="pt-1">
              <MCPAppHost
                resourceUri={tool.mcpApp.resourceUri}
                title={tool.mcpApp.title}
                expectedSha256={tool.mcpApp.sha256Fingerprint}
                allowedTools={tool.mcpApp.allowedTools}
                sessionId={sessionId}
                runId={runId}
                theme={theme}
                csrfToken={csrfToken}
                onApprovalTicketCreated={onMcpAppTicketCreated}
              />
            </div>
          )}
        </div>
      )}
    </div>
  );
}

export function SubagentStatusRow({ subagent }: { readonly subagent: SubagentStepView }) {
  return (
    <div className="my-1.5 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-cyan-500/30 bg-cyan-950/25 px-3 py-2 text-xs">
      <div className="flex items-center gap-2">
        <Bot className="h-3.5 w-3.5 text-cyan-400" aria-hidden="true" />
        <span className="font-semibold text-cyan-100">{subagent.role}</span>
        <code className="rounded bg-slate-900 px-1.5 py-0.5 text-[10px] text-slate-400">
          {subagent.executorId}
        </code>
        <span className="text-slate-300">{subagent.summary}</span>
      </div>
      <div className="flex items-center gap-2">
        <span
          className={`rounded-full px-2 py-0.5 text-[10px] font-medium ${
            subagent.status === "completed"
              ? "bg-emerald-950 text-emerald-300"
              : subagent.status === "degraded" || subagent.status === "contested"
                ? "bg-amber-950 text-amber-300"
                : "bg-slate-800 text-slate-300"
          }`}
        >
          {subagent.status.toUpperCase()}
        </span>
        <span className="text-[11px] text-slate-400">{subagent.elapsedMs}ms</span>
      </div>
    </div>
  );
}

export function A2UISurfaceRenderer({ payload }: { readonly payload: unknown }) {
  const result = validateAndSanitizeA2UISurface(payload);
  const byId = new Map<string, A2UINode>(result.surface.nodes.map((n) => [n.id, n]));

  const renderNode = (id: string): React.ReactNode => {
    const node = byId.get(id);
    if (!node) return null;
    if (node.type === "stack") {
      return (
        <div key={node.id} className="space-y-2 rounded-xl border border-slate-700 bg-slate-900/80 p-3">
          {node.title && (
            <div className="flex items-center gap-1.5 text-xs font-semibold text-sky-200">
              <ShieldCheck className="h-3.5 w-3.5 text-sky-400" aria-hidden="true" />
              <span>{node.title}</span>
            </div>
          )}
          <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
            {node.children.map((cid) => renderNode(cid))}
          </div>
        </div>
      );
    }
    if (node.type === "metric") {
      const status = String(node.props.status ?? "neutral");
      const cls =
        status === "danger"
          ? "border-rose-500/40 bg-rose-950/40 text-rose-200"
          : status === "good"
            ? "border-emerald-500/40 bg-emerald-950/40 text-emerald-200"
            : "border-slate-700 bg-slate-950 text-slate-100";
      return (
        <div key={node.id} className={`rounded-lg border p-2.5 ${cls}`}>
          <div className="text-[11px] opacity-80">{node.title}</div>
          <div className="mt-1 text-sm font-bold">{String(node.props.value ?? "")}</div>
        </div>
      );
    }
    if (node.type === "callout") {
      return (
        <div
          key={node.id}
          className="col-span-full rounded-lg border border-amber-500/40 bg-amber-950/30 p-2.5 text-xs text-amber-100"
        >
          {node.title && <div className="mb-1 font-semibold">{node.title}</div>}
          <p>{String(node.props.body ?? "")}</p>
        </div>
      );
    }
    return (
      <div
        key={node.id}
        data-testid="a2ui-fallback-card"
        className="col-span-full rounded-lg border border-amber-500/40 bg-slate-950 p-2.5 text-xs text-slate-300"
      >
        <div className="mb-1 flex items-center gap-1.5 font-semibold text-amber-300">
          <AlertTriangle className="h-3.5 w-3.5" aria-hidden="true" />
          <span>{node.title ?? "声明式组件安全降级卡片"}</span>
        </div>
        <pre className="overflow-x-auto font-mono text-[11px]">{JSON.stringify(node.props, null, 2)}</pre>
      </div>
    );
  };

  return (
    <div className="my-2" data-testid="a2ui-surface">
      {renderNode("root")}
    </div>
  );
}
