/**
 * 3D Convergent-Replica Stream Reducer (`ts` / `seq` / `epoch`) + Monotonic `revision` Barge-In Guard.
 *
 * Enforces ALL streaming correctness invariants:
 * - Deduplicates reconnected frames via `seenSeqs` (LangGraph `_SeenEventIds` + Vercel Workflow dedup).
 * - Discards stale frames whose `revision < activeRevision` (Ch04 §4.4 Barge-In / Steer race guard).
 * - Enforces Mastra monotonic tool state rank (`canAdvanceToolState`) so stale deltas never clobber terminal state.
 * - Remaps colliding provider block IDs (`0`, `1`) with `runId` namespace to avoid cross-step text concatenation.
 * - Detects `textBytes` watermark gaps (Dify Builder) signaling snapshot resync.
 * - Enforces Open Notebook 3-State Cancel Settlement (`user-stop`/`timeout` keeps partial answer!).
 * - Flags LLMWiki/LightRAG `reasoningOnlyEmptyAnswer` when thinking emitted tokens but final text is empty!
 */

import type { CitationRecord, ConflictRecord } from "@/shared/citation-types";
import type { ApprovalTicketView } from "@/shared/crypto-types";
import {
  canAdvanceToolState,
  type CanonicalStreamEvent,
  type FinishReason,
  type TokenUsageSnapshot,
  type ToolInvocationState,
  type TurnState,
  type UIMessage,
  type UIMessagePart,
} from "@/shared/protocol";
import { stripOrphanChunkHandles } from "@/shared/security-guards";

export interface StreamingRunState {
  readonly runId: string;
  readonly sessionId: string;
  readonly turnState: TurnState;
  readonly activeRevision: number;
  readonly lastSeq: number;
  readonly lastEpoch: number;
  readonly seenSeqs: ReadonlySet<number>;
  readonly observedTextBytes: number;
  readonly gapDetected: boolean;
  readonly message: UIMessage;
}

export function createInitialRunState(params: {
  readonly runId: string;
  readonly sessionId: string;
  readonly backend: UIMessage["backend"];
  readonly traceId?: string;
}): StreamingRunState {
  return {
    runId: params.runId,
    sessionId: params.sessionId,
    turnState: "streaming",
    activeRevision: 0,
    lastSeq: 0,
    lastEpoch: 1,
    seenSeqs: new Set<number>(),
    observedTextBytes: 0,
    gapDetected: false,
    message: {
      id: `msg_asst_${params.runId}`,
      role: "assistant",
      createdAt: new Date().toISOString(),
      runId: params.runId,
      backend: params.backend,
      traceId: params.traceId,
      parts: [],
      citations: [],
      conflicts: [],
      refused: false,
      reasoningOnlyEmptyAnswer: false,
      needsHumanVerification: false,
      degradedBadges: [],
    },
  };
}

/** Bump local monotonic `revision` on user Abort or Mid-Flight Steer so late stale frames are discarded. */
export function bumpRunRevision(state: StreamingRunState): StreamingRunState {
  return {
    ...state,
    activeRevision: state.activeRevision + 1,
  };
}

function utf8ByteLength(str: string): number {
  return new TextEncoder().encode(str).length;
}

export function applyCanonicalStreamEvent(
  state: StreamingRunState,
  ev: CanonicalStreamEvent,
): StreamingRunState {
  // 1. Dedup replayed or duplicate SSE frames by monotonic seq
  if (state.seenSeqs.has(ev.seq)) {
    return state;
  }

  // 2. 3D Convergent Epoch / Revision guard: reject obsolete epochs or pre-steer stale deltas!
  if (ev.epoch < state.lastEpoch) {
    return state;
  }
  if (
    ev.revision < state.activeRevision &&
    ev.type !== "run_aborted" &&
    ev.type !== "run_completed" &&
    ev.type !== "steer_accepted"
  ) {
    return state;
  }

  const nextSeen = new Set(state.seenSeqs);
  nextSeen.add(ev.seq);

  let nextTurnState: TurnState = state.turnState;
  let nextRevision = Math.max(state.activeRevision, ev.revision);
  let observedTextBytes = state.observedTextBytes;
  let gapDetected = state.gapDetected;
  const parts: UIMessagePart[] = state.message.parts.map((p) => ({ ...p }));
  let citations = [...state.message.citations];
  let conflicts = [...state.message.conflicts];
  let usage: TokenUsageSnapshot | undefined = state.message.usage;
  let finishReason: FinishReason | undefined = state.message.finishReason;
  let refused = state.message.refused;
  let refusalReason = state.message.refusalReason;
  let reasoningOnlyEmptyAnswer = state.message.reasoningOnlyEmptyAnswer;
  const degradedBadges = [...state.message.degradedBadges];

  const payload = ev.payload;

  switch (ev.type) {
    case "run_started": {
      nextTurnState = "streaming";
      break;
    }

    case "thinking_start": {
      const blockId = `${ev.runId}:${String(payload.blockId ?? "think")}`;
      parts.push({
        type: "thinking",
        thinking: {
          blockId,
          summary: String(payload.summary ?? "深度推理中…"),
          safeDisplayText: "",
          redacted: Boolean(payload.redacted ?? false),
          opaqueSignature:
            typeof payload.opaqueSignature === "string" ? payload.opaqueSignature : undefined,
          startedAtMs: ev.ts,
        },
      });
      break;
    }

    case "thinking_delta": {
      const blockId = `${ev.runId}:${String(payload.blockId ?? "think")}`;
      const delta = String(payload.delta ?? "");
      const idx = parts.findIndex((p) => p.type === "thinking" && p.thinking.blockId === blockId);
      if (idx !== -1) {
        const cur = parts[idx]!;
        if (cur.type === "thinking") {
          parts[idx] = {
            type: "thinking",
            thinking: {
              ...cur.thinking,
              safeDisplayText: cur.thinking.safeDisplayText + delta,
            },
          };
        }
      } else {
        parts.push({
          type: "thinking",
          thinking: {
            blockId,
            summary: "思考过程",
            safeDisplayText: delta,
            redacted: false,
            startedAtMs: ev.ts,
          },
        });
      }
      break;
    }

    case "thinking_end": {
      const blockId = `${ev.runId}:${String(payload.blockId ?? "think")}`;
      const idx = parts.findIndex((p) => p.type === "thinking" && p.thinking.blockId === blockId);
      if (idx !== -1) {
        const cur = parts[idx]!;
        if (cur.type === "thinking") {
          parts[idx] = {
            type: "thinking",
            thinking: { ...cur.thinking, endedAtMs: ev.ts },
          };
        }
      }
      break;
    }

    case "text_start": {
      // Namespace provider numeric block IDs (`0`, `1`) with runId to prevent cross-step collisions (Mastra fix!)
      const partId = `${ev.runId}:${String(payload.partId ?? "0")}`;
      const phase = payload.phase === "commentary" ? "commentary" : "final";
      if (!parts.some((p) => p.type === "text" && p.partId === partId)) {
        parts.push({ type: "text", partId, text: "", phase });
      }
      break;
    }

    case "text_delta": {
      const partId = `${ev.runId}:${String(payload.partId ?? "0")}`;
      const delta = String(payload.delta ?? "");
      observedTextBytes += utf8ByteLength(delta);
      if (ev.textBytes > 0 && ev.textBytes !== observedTextBytes) {
        gapDetected = true;
      }
      const idx = parts.findIndex((p) => p.type === "text" && p.partId === partId);
      if (idx !== -1) {
        const cur = parts[idx]!;
        if (cur.type === "text") {
          parts[idx] = { ...cur, text: cur.text + delta };
        }
      } else {
        parts.push({ type: "text", partId, text: delta, phase: "final" });
      }
      break;
    }

    case "message_replace": {
      // Dify live moderation retraction: cleanly replaces streamed text part
      const replacement = String(payload.text ?? "[内容已被安全审核替换]");
      const idx = parts.findIndex((p) => p.type === "text");
      if (idx !== -1) {
        const cur = parts[idx]!;
        if (cur.type === "text") {
          parts[idx] = { ...cur, text: replacement };
        }
      } else {
        parts.push({ type: "text", partId: `${ev.runId}:replaced`, text: replacement, phase: "final" });
      }
      break;
    }

    case "tool_call_start": {
      const toolCallId = String(payload.toolCallId ?? `tc_${ev.seq}`);
      if (!parts.some((p) => p.type === "tool" && p.tool.toolCallId === toolCallId)) {
        parts.push({
          type: "tool",
          tool: {
            toolCallId,
            toolName: String(payload.toolName ?? "unknown_tool"),
            riskTier: (payload.riskTier as "L0_READ" | "L1_REVERSIBLE_WRITE" | "L2_HIGH_RISK_WRITE" | "L3_CRITICAL_RESTRICTED") ?? "L0_READ",
            state: "call",
            argsRedacted:
              payload.argsRedacted && typeof payload.argsRedacted === "object"
                ? (payload.argsRedacted as Record<string, unknown>)
                : {},
            truncated: false,
          },
        });
      }
      break;
    }

    case "tool_call_args_delta": {
      const toolCallId = String(payload.toolCallId ?? "");
      const delta = String(payload.delta ?? "");
      const idx = parts.findIndex((p) => p.type === "tool" && p.tool.toolCallId === toolCallId);
      if (idx !== -1) {
        const cur = parts[idx]!;
        if (cur.type === "tool" && canAdvanceToolState(cur.tool.state, "partial-call")) {
          parts[idx] = {
            type: "tool",
            tool: {
              ...cur.tool,
              argsPartialRaw: (cur.tool.argsPartialRaw ?? "") + delta,
            },
          };
        }
      }
      break;
    }

    case "tool_call_result": {
      const toolCallId = String(payload.toolCallId ?? "");
      const nextToolState: ToolInvocationState =
        (payload.state as ToolInvocationState | undefined) ?? "output-available";
      const idx = parts.findIndex((p) => p.type === "tool" && p.tool.toolCallId === toolCallId);
      if (idx !== -1) {
        const cur = parts[idx]!;
        if (cur.type === "tool" && canAdvanceToolState(cur.tool.state, nextToolState)) {
          parts[idx] = {
            type: "tool",
            tool: {
              ...cur.tool,
              state: nextToolState,
              durationMs: typeof payload.durationMs === "number" ? payload.durationMs : cur.tool.durationMs,
              outputPreview:
                typeof payload.outputPreview === "string"
                  ? payload.outputPreview
                  : cur.tool.outputPreview,
              truncated: Boolean(payload.truncated ?? cur.tool.truncated),
              spillUri: typeof payload.spillUri === "string" ? payload.spillUri : cur.tool.spillUri,
              errorCode: typeof payload.errorCode === "string" ? payload.errorCode : cur.tool.errorCode,
              selfHealHint:
                typeof payload.selfHealHint === "string" ? payload.selfHealHint : cur.tool.selfHealHint,
              mcpApp:
                payload.mcpApp && typeof payload.mcpApp === "object"
                  ? (payload.mcpApp as UIMessagePart & { type: "tool" } extends { tool: infer T }
                      ? T extends { mcpApp?: infer M }
                        ? M
                        : never
                      : never)
                  : cur.tool.mcpApp,
            },
          };
        }
      }
      break;
    }

    case "subagent_delta": {
      // Strictly attribute by executorId + taskId (NEVER array index — Ch11 §11.3!)
      const executorId = String(payload.executorId ?? `sub_${ev.seq}`);
      const taskId = String(payload.taskId ?? "default");
      const status =
        (payload.status as "running" | "completed" | "degraded" | "contested" | "failed") ??
        "running";
      const idx = parts.findIndex(
        (p) =>
          p.type === "subagent" &&
          p.subagent.executorId === executorId &&
          p.subagent.taskId === taskId,
      );
      const entry = {
        executorId,
        role: String(payload.role ?? "Subagent"),
        taskId,
        status,
        summary: String(payload.summary ?? ""),
        elapsedMs: typeof payload.elapsedMs === "number" ? payload.elapsedMs : 0,
      };
      if (idx !== -1) {
        parts[idx] = { type: "subagent", subagent: entry };
      } else {
        parts.push({ type: "subagent", subagent: entry });
      }
      if (status === "degraded" && !degradedBadges.includes(`DEGRADED:${entry.role}`)) {
        degradedBadges.push(`DEGRADED:${entry.role}`);
      }
      break;
    }

    case "citation_ready": {
      if (Array.isArray(payload.citations)) {
        citations = payload.citations as CitationRecord[];
      }
      break;
    }

    case "conflict_detected": {
      if (Array.isArray(payload.conflicts)) {
        conflicts = payload.conflicts as ConflictRecord[];
      }
      break;
    }

    case "approval_required": {
      if (payload.ticket && typeof payload.ticket === "object") {
        const ticket = payload.ticket as ApprovalTicketView;
        nextTurnState = "awaiting_approval";
        const idx = parts.findIndex(
          (p) => p.type === "approval" && p.ticket.ticketId === ticket.ticketId,
        );
        if (idx !== -1) {
          parts[idx] = { type: "approval", ticket };
        } else {
          parts.push({ type: "approval", ticket });
        }
      }
      break;
    }

    case "approval_resolved": {
      const ticketId = String(payload.ticketId ?? "");
      const idx = parts.findIndex((p) => p.type === "approval" && p.ticket.ticketId === ticketId);
      if (idx !== -1) {
        const cur = parts[idx]!;
        if (cur.type === "approval") {
          parts[idx] = {
            type: "approval",
            ticket: {
              ...cur.ticket,
              status:
                (payload.status as ApprovalTicketView["status"]) ?? "EXECUTED",
            },
          };
        }
      }
      break;
    }

    case "a2ui_surface": {
      parts.push({
        type: "a2ui",
        surfaceId: String(payload.surfaceId ?? `surf_${ev.seq}`),
        payload: payload.payload,
      });
      break;
    }

    case "echo_brief": {
      parts.push({
        type: "echo-brief",
        briefId: String(payload.briefId ?? `brief_${ev.seq}`),
        verbatimQuotes: Array.isArray(payload.verbatimQuotes)
          ? (payload.verbatimQuotes as string[])
          : [],
        modelInferences: Array.isArray(payload.modelInferences)
          ? (payload.modelInferences as string[])
          : [],
        proposedGoal: String(payload.proposedGoal ?? ""),
        confirmed: false,
      });
      break;
    }

    case "usage_updated": {
      if (payload.usage && typeof payload.usage === "object") {
        usage = payload.usage as TokenUsageSnapshot;
      }
      break;
    }

    case "steer_accepted": {
      nextRevision = Math.max(nextRevision, ev.revision);
      parts.push({
        type: "notice",
        severity: "info",
        code: "STEER_INJECTED",
        message: `已注入中途中继转向指令（revision=${nextRevision}）：${String(
          payload.instruction ?? JSON.stringify(payload.instructions ?? ""),
        )}`,
        recoverable: true,
      });
      break;
    }

    case "run_completed": {
      finishReason = (payload.finishReason as FinishReason | undefined) ?? "stop";
      if (finishReason === "content-filter") {
        refused = true;
        refusalReason = String(payload.reason ?? "Content safety filter triggered.");
      }
      // Check WeKnora orphan handles on final text parts when citations exist
      if (citations.length > 0) {
        const served = new Set(citations.map((c) => c.handle));
        for (let i = 0; i < parts.length; i += 1) {
          const cur = parts[i]!;
          if (cur.type === "text") {
            const check = stripOrphanChunkHandles(cur.text, served);
            if (check.strippedHandles.length > 0) {
              parts[i] = { ...cur, text: check.cleaned };
            }
          }
        }
      }
      // LLMWiki / LightRAG Reasoning-Only Empty-Answer Detector!
      const hasThinking = parts.some(
        (p) => p.type === "thinking" && p.thinking.safeDisplayText.trim().length > 0,
      );
      const hasFinalText = parts.some(
        (p) => p.type === "text" && p.text.trim().length > 0,
      );
      const hasApprovalOrA2ui = parts.some(
        (p) => p.type === "approval" || p.type === "a2ui" || p.type === "tool",
      );
      if (hasThinking && !hasFinalText && !hasApprovalOrA2ui) {
        reasoningOnlyEmptyAnswer = true;
      }
      nextTurnState =
        finishReason === "approval-pending" ? "awaiting_approval" : "completed";
      break;
    }

    case "run_aborted": {
      // Open Notebook 3-State Settlement: USER_STOP keeps partial output intact!
      finishReason = "user-stop";
      nextTurnState = "resumable";
      parts.push({
        type: "notice",
        severity: "warning",
        code: "RUN_ABORTED_PARTIAL_PRESERVED",
        message: "已响应硬中断请求；此前已接收的流式内容与工具证据已完整保留。",
        recoverable: true,
      });
      break;
    }

    case "run_error": {
      finishReason = "error";
      nextTurnState = "error";
      parts.push({
        type: "notice",
        severity: "error",
        code: String(payload.errorCode ?? "STREAM_ERROR"),
        message: String(payload.message ?? "流式连接中断或后端执行失败。"),
        recoverable: true,
      });
      break;
    }

    case "plan_updated":
    case "text_end":
    case "state_delta":
      break;
  }

  return {
    ...state,
    turnState: nextTurnState,
    activeRevision: nextRevision,
    lastSeq: Math.max(state.lastSeq, ev.seq),
    lastEpoch: Math.max(state.lastEpoch, ev.epoch),
    seenSeqs: nextSeen,
    observedTextBytes,
    gapDetected,
    message: {
      ...state.message,
      parts,
      citations,
      conflicts,
      usage,
      finishReason,
      refused,
      refusalReason,
      reasoningOnlyEmptyAnswer,
      degradedBadges,
    },
  };
}
