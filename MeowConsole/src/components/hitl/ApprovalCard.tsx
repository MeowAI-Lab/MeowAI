"use client";

/**
 * Cryptographic HITL Approval Card & Modal Surface (F3).
 *
 * Implements:
 * - Tamper-proof HMAC-SHA256 UI challenge round-trip
 * - Trojan Source / Unicode BiDi (`U+202E` RLO / zero-width) visual diff inspector (0/10 gap closed!)
 * - Need-to-Know PII redaction indicator + Blast radius + Irreversible warning + TTL countdown
 * - 3 Decisions: Approve / Edit-Args & Approve / Reject with Reason
 * - EMILIA Indeterminate-State Safe Reconciliation controls (forbids blind retry!)
 * - Zero optimistic L2 updates + immediate submit lock (`submitting`) + explicit error display
 */

import React, { useEffect, useState } from "react";
import {
  AlertOctagon,
  AlertTriangle,
  CheckCircle2,
  Clock,
  Edit3,
  KeyRound,
  Lock,
  MessageSquareReply,
  RotateCcw,
  ShieldAlert,
  XCircle,
} from "lucide-react";
import type { ApprovalTicketView } from "@/shared/crypto-types";
import { inspectTrojanSourceBiDi } from "@/shared/security-guards";

interface ApprovalCardProps {
  readonly ticket: ApprovalTicketView;
  readonly csrfToken: string;
  readonly currentUserId?: string;
  readonly onResolved?: (updated: ApprovalTicketView) => void;
}

export function ApprovalCard({
  ticket: initialTicket,
  csrfToken,
  currentUserId,
  onResolved,
}: ApprovalCardProps) {
  const [ticket, setTicket] = useState<ApprovalTicketView>(initialTicket);
  const [submitting, setSubmitting] = useState(false);
  const [editMode, setEditMode] = useState(false);
  const [editedValues, setEditedValues] = useState<Record<string, string>>(() => {
    const init: Record<string, string> = {};
    for (const f of initialTicket.editableFields) {
      init[f] = String(initialTicket.proposedArgsRedacted[f] ?? "");
    }
    return init;
  });
  const [rejectReason, setRejectReason] = useState("");
  const [respondMode, setRespondMode] = useState(false);
  const [humanResponseText, setHumanResponseText] = useState("");
  const [feedback, setFeedback] = useState<{
    readonly ok: boolean;
    readonly code?: string;
    readonly message: string;
    readonly receiptSummary?: string;
  } | null>(null);
  const [remainingSec, setRemainingSec] = useState<number>(() =>
    Math.max(0, Math.floor((Date.parse(initialTicket.expiresAt) - Date.now()) / 1000)),
  );

  const [prevInitialTicket, setPrevInitialTicket] = useState(initialTicket);
  if (prevInitialTicket !== initialTicket) {
    setPrevInitialTicket(initialTicket);
    setTicket(initialTicket);
    const nextEdited: Record<string, string> = {};
    for (const f of initialTicket.editableFields) {
      nextEdited[f] = String(initialTicket.proposedArgsRedacted[f] ?? "");
    }
    setEditedValues(nextEdited);
    if (prevInitialTicket.ticketId !== initialTicket.ticketId) {
      setEditMode(false);
      setRespondMode(false);
      setFeedback(null);
    }
  }

  useEffect(() => {
    const syncRemaining = () => {
      setRemainingSec(Math.max(0, Math.floor((Date.parse(ticket.expiresAt) - Date.now()) / 1000)));
    };
    const immediate = setTimeout(syncRemaining, 0);
    if (ticket.status !== "PENDING") {
      return () => clearTimeout(immediate);
    }
    const t = setInterval(syncRemaining, 1000);
    return () => {
      clearTimeout(immediate);
      clearInterval(t);
    };
  }, [ticket.expiresAt, ticket.status]);

  const diffInspections = ticket.diffs.map((d) => ({
    ...d,
    beforeScan: inspectTrojanSourceBiDi(d.before),
    afterScan: inspectTrojanSourceBiDi(d.after),
  }));
  const hasTrojanSourceBiDi = diffInspections.some(
    (d) => d.beforeScan.hasDanger || d.afterScan.hasDanger,
  );
  const isSelfRequester = currentUserId !== undefined && currentUserId === ticket.requesterId;
  const supportsRespond = ticket.backend !== "meowvoice" && ticket.backend !== "meowhub";
  const supportsEditAndApprove =
    ticket.backend !== "meowvoice" &&
    ticket.backend !== "meowhub" &&
    ticket.editableFields.length > 0;

  async function submitDecision(params: {
    readonly decision: "approve" | "edit_and_approve" | "reject" | "respond";
    readonly tamperChallengeForTest?: boolean;
    readonly reconcileAction?: "verify_remote_status" | "compensate_rollback";
  }) {
    if (submitting) return;
    setSubmitting(true);
    setFeedback(null);
    try {
      const parsedEdited: Record<string, unknown> = {};
      if (params.decision === "edit_and_approve") {
        for (const [k, v] of Object.entries(editedValues)) {
          const orig = ticket.proposedArgsRedacted[k];
          if (typeof orig === "number") {
            const trimmedVal = v.trim();
            const parsedNum = Number(trimmedVal);
            if (!trimmedVal || !Number.isFinite(parsedNum)) {
              setFeedback({
                ok: false,
                code: "INVALID_NUMERIC_EDIT",
                message: `字段 '${k}' 必须为有效有限数值（当前输入：'${v}'）。`,
              });
              setSubmitting(false);
              return;
            }
            parsedEdited[k] = parsedNum;
          } else {
            parsedEdited[k] = v;
          }
        }
      }
      const challenge = params.tamperChallengeForTest
        ? `${ticket.hmacChallenge.slice(0, -4)}dead`
        : ticket.hmacChallenge;

      const res = await fetch(`/api/approvals/${encodeURIComponent(ticket.ticketId)}/resume`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "x-csrf-token": csrfToken,
        },
        body: JSON.stringify({
          ticketId: ticket.ticketId,
          decision: params.decision,
          hmacChallenge: challenge,
          editedArgs: params.decision === "edit_and_approve" ? parsedEdited : undefined,
          responseText:
            params.decision === "respond" ? (humanResponseText.trim() || rejectReason.trim()) : undefined,
          reason: rejectReason,
          expectedPlanHash: ticket.planHash,
          reconcileAction: params.reconcileAction,
        }),
      });
      const data = (await res.json()) as {
        ok: boolean;
        code?: string;
        message: string;
        ticket?: ApprovalTicketView;
        humanReceipt?: { receiptId: string; keyId: string };
        agentReceipt?: { receiptId: string; keyId: string };
      };
      if (data.ticket) {
        setTicket(data.ticket);
        onResolved?.(data.ticket);
      }
      setFeedback({
        ok: Boolean(data.ok),
        code: data.code,
        message: data.message,
        receiptSummary:
          data.humanReceipt && data.agentReceipt
            ? `双权威 Ed25519 回执已落链：human=${data.humanReceipt.receiptId} (${data.humanReceipt.keyId}) + agent=${data.agentReceipt.receiptId} (${data.agentReceipt.keyId})`
            : undefined,
      });
    } catch (err) {
      setFeedback({
        ok: false,
        code: "NETWORK_ERROR",
        message: err instanceof Error ? err.message : "提交失败",
      });
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <section
      aria-label={`高风险操作审批卡 ${ticket.ticketId}`}
      data-testid={`approval-card-${ticket.ticketId}`}
      className={`my-3 rounded-2xl border p-4 text-xs shadow-lg ${
        ticket.status === "EXECUTED"
          ? "border-emerald-500/40 bg-emerald-950/20"
          : ticket.status === "REJECTED" || ticket.status === "EXPIRED_CANCELLED"
            ? "border-slate-700 bg-slate-900/70"
            : ticket.status === "INDETERMINATE_RECONCILE_REQUIRED"
              ? "border-rose-500/70 bg-rose-950/35"
              : "border-amber-500/60 bg-slate-900/95"
      }`}
    >
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-2.5">
        <div className="flex flex-wrap items-center gap-2">
          <Lock className="h-4 w-4 text-amber-400" aria-hidden="true" />
          <span className="text-sm font-semibold text-white">HITL 加密审批门禁</span>
          <span className="rounded-full border border-amber-500/40 bg-amber-950/60 px-2 py-0.5 text-[10px] font-semibold text-amber-200">
            {ticket.riskTier}
          </span>
          <span
            data-testid={`approval-status-${ticket.ticketId}`}
            className={`rounded-full px-2 py-0.5 text-[10px] font-bold ${
              ticket.status === "EXECUTED"
                ? "bg-emerald-900/80 text-emerald-200"
                : ticket.status === "RESPONDED_BY_HUMAN"
                  ? "bg-sky-900/80 text-sky-200"
                  : ticket.status === "INDETERMINATE_RECONCILE_REQUIRED"
                    ? "bg-rose-900 text-rose-100"
                    : ticket.status === "PENDING"
                      ? "bg-amber-500/20 text-amber-200"
                      : "bg-slate-800 text-slate-300"
            }`}
          >
            {ticket.status}
          </span>
        </div>
        <div className="flex items-center gap-2 text-[11px] text-slate-400">
          <Clock className="h-3.5 w-3.5" aria-hidden="true" />
          <span>
            {ticket.status === "PENDING"
              ? `TTL 剩余 ${Math.floor(remainingSec / 60)}m ${remainingSec % 60}s（超时 Fail-Closed 自动取消）`
              : `工单 ${ticket.ticketId}`}
          </span>
        </div>
      </div>

      {/* Summary & Metadata */}
      <div className="mt-3 space-y-2">
        <p className="text-sm leading-relaxed text-slate-100">{ticket.summaryRedacted}</p>
        <div className="grid grid-cols-1 gap-2 rounded-lg bg-slate-950/70 p-2.5 text-[11px] text-slate-300 sm:grid-cols-2">
          <div>
            <span className="text-slate-500">工具与目标：</span>
            <code className="text-sky-300">{ticket.toolName}</code> · <code>{ticket.targetResourceId}</code>
          </div>
          <div>
            <span className="text-slate-500">乐观锁与策略：</span>
            <code>v{ticket.expectedVersion}</code> · <code>{ticket.policyVersion}</code> · 提交人{" "}
            <code>{ticket.requesterId}</code>
          </div>
          <div className="sm:col-span-2">
            <span className="text-slate-500">爆炸半径：</span>
            <span>{ticket.blastRadiusSummary}</span>
          </div>
          <div className="sm:col-span-2 flex flex-wrap items-center gap-2">
            <KeyRound className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
            <span className="text-slate-400">HMAC-SHA256 挑战指纹：</span>
            <code className="rounded bg-slate-900 px-1.5 py-0.5 text-[10px] text-emerald-300">
              {ticket.hmacChallenge.slice(-16)}
            </code>
            <span className="text-slate-400">参数指纹 (args_digest)：</span>
            <code
              data-testid={`approval-args-digest-${ticket.ticketId}`}
              title={ticket.actionDigest}
              className="rounded bg-slate-900 px-1.5 py-0.5 text-[10px] text-sky-300"
            >
              {ticket.actionDigest.slice(0, 16)}…
            </code>
            {ticket.planHash && (
              <>
                <span className="text-slate-400">Plan Hash：</span>
                <code className="rounded bg-slate-900 px-1.5 py-0.5 text-[10px] text-violet-300">
                  {ticket.planHash.slice(0, 12)}…
                </code>
              </>
            )}
            {ticket.piiFieldsRedacted.length > 0 && (
              <span className="rounded bg-emerald-950/70 px-1.5 py-0.5 text-[10px] text-emerald-300">
                PII 已脱敏 ({ticket.piiFieldsRedacted.join(", ")})
              </span>
            )}
          </div>
          {Object.keys(ticket.proposedArgsRedacted).length > 0 && (
            <div className="sm:col-span-2">
              <div className="mb-1 text-[10px] text-slate-400">已脱敏待执行参数快照（绑定 args_digest 防篡改）：</div>
              <pre
                data-testid={`approval-redacted-args-${ticket.ticketId}`}
                className="overflow-x-auto rounded border border-slate-800 bg-slate-900/80 p-2 font-mono text-[10px] text-slate-200"
              >
                {JSON.stringify(ticket.proposedArgsRedacted, null, 2)}
              </pre>
            </div>
          )}
        </div>

        {/* Irreversible vs Rollback Banner */}
        {ticket.irreversible ? (
          <div className="flex items-center gap-2 rounded-lg border border-rose-500/50 bg-rose-950/50 px-3 py-2 text-rose-200">
            <AlertOctagon className="h-4 w-4 shrink-0 text-rose-400" aria-hidden="true" />
            <span>
              <strong>不可逆操作警告：</strong>该动作提交后无法自动撤销，请务必核对金额、目标与权限边界！
            </span>
          </div>
        ) : (
          ticket.reversibleRollbackHint && (
            <div className="flex items-center gap-2 rounded-lg border border-sky-500/30 bg-sky-950/30 px-3 py-1.5 text-sky-200">
              <RotateCcw className="h-3.5 w-3.5 shrink-0 text-sky-400" aria-hidden="true" />
              <span>可逆保障：{ticket.reversibleRollbackHint}</span>
            </div>
          )
        )}

        {/* Trojan Source / Unicode BiDi Warning Banner (0/10 Industry Gap Closed!) */}
        {hasTrojanSourceBiDi && (
          <div
            role="alert"
            data-testid="trojan-source-bidi-alert"
            className="flex items-start gap-2 rounded-lg border border-rose-500 bg-rose-950/70 px-3 py-2 text-rose-100"
          >
            <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" aria-hidden="true" />
            <div>
              <div className="font-bold">高危告警：检测到 Trojan Source / Unicode BiDi 隐蔽方向控制字符！</div>
              <div className="mt-0.5 text-[11px] text-rose-200">
                下方 Diff 已强制转义暴露真实码点（如 <code>&lt;U+202E&gt;</code>），防止代码审查视觉欺骗。请谨慎核查后再决定是否拒绝！
              </div>
            </div>
          </div>
        )}

        {/* Field/Code Diff Preview */}
        {diffInspections.length > 0 && (
          <div className="space-y-2">
            {diffInspections.map((d, idx) => (
              <div key={idx} className="overflow-hidden rounded-lg border border-slate-700 bg-slate-950">
                <div className="flex items-center justify-between border-b border-slate-800 bg-slate-900 px-3 py-1 text-[11px]">
                  <code className="text-slate-200">{d.fieldOrPath}</code>
                  {(d.beforeScan.hasDanger || d.afterScan.hasDanger) && (
                    <span className="rounded bg-rose-600 px-1.5 py-0.5 text-[10px] font-bold text-white">
                      BiDi 字符检出 (
                      {Array.from(
                        new Set([
                          ...d.beforeScan.findings.map((f) => f.codePoint),
                          ...d.afterScan.findings.map((f) => f.codePoint),
                        ]),
                      ).join(", ")}
                      )
                    </span>
                  )}
                </div>
                <div className="grid grid-cols-1 divide-y divide-slate-800 font-mono text-[11px] sm:grid-cols-2 sm:divide-x sm:divide-y-0">
                  <pre className="overflow-x-auto bg-rose-950/20 p-2.5 text-rose-200">
                    - {d.beforeScan.escapedDisplay}
                  </pre>
                  <pre className="overflow-x-auto bg-emerald-950/20 p-2.5 text-emerald-200">
                    + {d.afterScan.escapedDisplay}
                  </pre>
                </div>
              </div>
            ))}
          </div>
        )}

        {/* Editable Args Form for Edit-and-Approve */}
        {editMode && supportsEditAndApprove && ticket.status === "PENDING" && (
          <div className="rounded-lg border border-sky-500/40 bg-slate-950 p-3">
            <div className="mb-2 text-[11px] font-semibold text-sky-300">
              修改白名单字段（提交后服务端将强制重算 `action_digest` 并重新签名）
            </div>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              {ticket.editableFields.map((field) => (
                <label key={field} className="flex flex-col gap-1 text-[11px] text-slate-300">
                  <span>{field}</span>
                  <input
                    type="text"
                    value={editedValues[field] ?? ""}
                    onChange={(e) => setEditedValues((prev) => ({ ...prev, [field]: e.target.value }))}
                    className="rounded border border-slate-700 bg-slate-900 px-2 py-1 text-xs text-white"
                  />
                </label>
              ))}
            </div>
          </div>
        )}

        {/* SoD Hint */}
        {ticket.status === "PENDING" && isSelfRequester && (
          <div className="flex items-center gap-2 rounded-lg border border-amber-500/40 bg-amber-950/30 px-3 py-1.5 text-[11px] text-amber-200">
            <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-amber-400" aria-hidden="true" />
            <span>
              职责分离（SoD）提示：当前角色 <code>{currentUserId}</code> 为本单提交人，点击批准将触发后端硬拦截{" "}
              <code>403 DENIED_SELF_APPROVAL</code>；请在右上角切换为 <strong>陈总监 (approver)</strong> 或{" "}
              <strong>运维管理员</strong> 签批。
            </span>
          </div>
        )}

        {/* EMILIA Indeterminate State Controls */}
        {ticket.status === "INDETERMINATE_RECONCILE_REQUIRED" && (
          <div className="space-y-2 rounded-lg border border-rose-500/60 bg-rose-950/40 p-3">
            <div className="font-semibold text-rose-100">
              EMILIA 不确定态保护已激活（严禁盲目二次点击重试！）
            </div>
            <p className="text-[11px] text-rose-200">{ticket.emiliaReconcileHint}</p>
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                disabled={submitting}
                onClick={() => submitDecision({ decision: "approve", reconcileAction: "verify_remote_status" })}
                className="rounded-lg bg-emerald-600 px-3 py-1.5 font-semibold text-white hover:bg-emerald-500 disabled:opacity-50"
              >
                核对远端总账确认已落账
              </button>
              <button
                type="button"
                disabled={submitting}
                onClick={() => submitDecision({ decision: "reject", reconcileAction: "compensate_rollback" })}
                className="rounded-lg bg-rose-700 px-3 py-1.5 font-semibold text-white hover:bg-rose-600 disabled:opacity-50"
              >
                执行幂等 LIFO Saga 补偿回滚
              </button>
            </div>
          </div>
        )}

        {/* Direct Human Respond Box (Wave C-06: 4th HITL Decision skipping risky tool execution) */}
        {respondMode && supportsRespond && ticket.status === "PENDING" && (
          <div className="rounded-lg border border-cyan-500/40 bg-slate-950 p-3">
            <div className="mb-1.5 text-[11px] font-semibold text-cyan-300">
              人工直接代答（Respond · 跳过高危工具执行，零副作用）
            </div>
            <textarea
              rows={3}
              data-testid={`approval-respond-input-${ticket.ticketId}`}
              placeholder="输入直接回复给用户/工作流的最终答复（提交后跳过待执行工具并关闭工单）…"
              value={humanResponseText}
              onChange={(e) => setHumanResponseText(e.target.value)}
              className="w-full rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-white placeholder:text-slate-500"
            />
            <div className="mt-2 flex justify-end gap-2">
              <button
                type="button"
                disabled={submitting || !humanResponseText.trim()}
                data-testid={`approval-respond-submit-${ticket.ticketId}`}
                onClick={() => submitDecision({ decision: "respond" })}
                className="inline-flex items-center gap-1 rounded-lg bg-cyan-600 px-3 py-1.5 font-semibold text-white hover:bg-cyan-500 disabled:opacity-50"
              >
                <MessageSquareReply className="h-3.5 w-3.5" aria-hidden="true" />
                <span>确认代答并跳过工具</span>
              </button>
            </div>
          </div>
        )}

        {/* Pending Action Buttons */}
        {ticket.status === "PENDING" && (
          <div className="space-y-2 pt-1">
            <input
              type="text"
              placeholder="可选：填写审批备注或拒绝原因（拒绝时递增 assignmentVersion 作废旧计划）"
              value={rejectReason}
              onChange={(e) => setRejectReason(e.target.value)}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-100 placeholder:text-slate-500"
            />
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                disabled={submitting}
                onClick={() => submitDecision({ decision: editMode ? "edit_and_approve" : "approve" })}
                className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-600 px-3 py-1.5 font-semibold text-white hover:bg-emerald-500 disabled:opacity-50"
              >
                <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                <span>{editMode ? "保存修改并双权威签批" : "批准并签名提交 (HMAC+Ed25519)"}</span>
              </button>
              {supportsEditAndApprove && (
                <button
                  type="button"
                  disabled={submitting}
                  onClick={() => setEditMode((v) => !v)}
                  className="inline-flex items-center gap-1 rounded-lg border border-sky-500/50 bg-sky-950/40 px-3 py-1.5 font-medium text-sky-200 hover:bg-sky-900/50"
                >
                  <Edit3 className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>{editMode ? "取消修改" : "编辑参数后批准"}</span>
                </button>
              )}
              {supportsRespond && (
                <button
                  type="button"
                  disabled={submitting}
                  data-testid={`approval-respond-toggle-${ticket.ticketId}`}
                  onClick={() => setRespondMode((v) => !v)}
                  className="inline-flex items-center gap-1 rounded-lg border border-cyan-500/50 bg-cyan-950/40 px-3 py-1.5 font-medium text-cyan-200 hover:bg-cyan-900/50 disabled:opacity-50"
                >
                  <MessageSquareReply className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>{respondMode ? "收起人工代答" : "人工代答并跳过工具"}</span>
                </button>
              )}
              <button
                type="button"
                disabled={submitting}
                onClick={() => submitDecision({ decision: "reject" })}
                className="inline-flex items-center gap-1 rounded-lg border border-rose-500/50 bg-rose-950/50 px-3 py-1.5 font-medium text-rose-200 hover:bg-rose-900/60 disabled:opacity-50"
              >
                <XCircle className="h-3.5 w-3.5" aria-hidden="true" />
                <span>拒绝并反馈</span>
              </button>
              {process.env.NODE_ENV !== "production" && (
                <button
                  type="button"
                  disabled={submitting}
                  onClick={() => submitDecision({ decision: "approve", tamperChallengeForTest: true })}
                  className="ml-auto rounded-lg border border-slate-700 px-2.5 py-1.5 text-[11px] text-slate-400 hover:border-rose-500/50 hover:text-rose-300"
                >
                  攻防自测：篡改 HMAC 回传
                </button>
              )}
            </div>
          </div>
        )}

        {/* Result Banner */}
        {feedback && (
          <div
            role="status"
            data-testid={`approval-feedback-${ticket.ticketId}`}
            className={`rounded-lg border px-3 py-2 text-xs ${
              feedback.ok
                ? "border-emerald-500/40 bg-emerald-950/40 text-emerald-100"
                : "border-rose-500/50 bg-rose-950/50 text-rose-100"
            }`}
          >
            <div className="font-semibold">
              {feedback.code ? `[${feedback.code}] ` : ""}
              {feedback.message}
            </div>
            {feedback.receiptSummary && (
              <div className="mt-1 font-mono text-[11px] text-emerald-300">{feedback.receiptSummary}</div>
            )}
          </div>
        )}
      </div>
    </section>
  );
}
