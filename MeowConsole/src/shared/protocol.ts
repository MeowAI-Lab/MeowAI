/**
 * Zero-dependency Canonical Wire Protocol (AG-UI 1.0 + Vercel UIMessageStream v2 Dual-Compatible).
 *
 * Strictly separates persisted UI representation (`UIMessage`) from backend `ModelMessage`
 * (preventing lossy `useChat` history echoes from clobbering server memory).
 */

import { z } from "zod";
import { CitationRecordSchema, ConflictRecordSchema } from "./citation-types";
import { ApprovalTicketViewSchema, RiskTierSchema } from "./crypto-types";

export const BackendKindSchema = z.enum([
  "meowrag",
  "meowwiki",
  "meowflow",
  "meowharness",
  "meowgate",
  "meowvoice",
  "meowhub",
  "agui_external",
]);
export type BackendKind = z.infer<typeof BackendKindSchema>;

export const HarnessModeSchema = z.enum([
  "default",
  "acceptEdits",
  "plan",
  "auto",
  "dontAsk",
  "bypassPermissions",
]);
export type HarnessMode = z.infer<typeof HarnessModeSchema>;

export const DoubleTextingStrategySchema = z.enum([
  "interrupt",
  "enqueue",
  "rollback",
  "reject",
]);
export type DoubleTextingStrategy = z.infer<typeof DoubleTextingStrategySchema>;

export const TurnStateSchema = z.enum([
  "idle",
  "streaming",
  "awaiting_approval",
  "awaiting_followup",
  "completed",
  "resumable",
  "error",
]);
export type TurnState = z.infer<typeof TurnStateSchema>;

/** Mastra monotonic tool state rank: partial-call(0) -> call(1) -> approval-requested(2) -> approval-responded(3) -> terminal(4) */
export const ToolInvocationStateSchema = z.enum([
  "partial-call",
  "call",
  "approval-requested",
  "approval-responded",
  "output-available",
  "output-error",
  "output-denied",
]);
export type ToolInvocationState = z.infer<typeof ToolInvocationStateSchema>;

export const TOOL_STATE_RANK: Record<ToolInvocationState, number> = {
  "partial-call": 0,
  call: 1,
  "approval-requested": 2,
  "approval-responded": 3,
  "output-available": 4,
  "output-error": 4,
  "output-denied": 4,
};

export function canAdvanceToolState(
  current: ToolInvocationState,
  next: ToolInvocationState,
): boolean {
  return TOOL_STATE_RANK[next] >= TOOL_STATE_RANK[current];
}

export const FinishReasonSchema = z.enum([
  "stop",
  "tool-calls",
  "length",
  "content-filter",
  "error",
  "user-stop",
  "timeout",
  "budget-reached",
  "approval-pending",
]);
export type FinishReason = z.infer<typeof FinishReasonSchema>;

export const TokenUsageSnapshotSchema = z.object({
  inputUncachedTokens: z.number().int().nonnegative().default(0),
  cacheReadTokens: z.number().int().nonnegative().default(0),
  cacheWriteTokens: z.number().int().nonnegative().default(0),
  outputTokens: z.number().int().nonnegative().default(0),
  /** Subset of outputTokens (NEVER added on top of outputTokens!) */
  reasoningTokens: z.number().int().nonnegative().default(0),
  exactCostUsdFraction: z.string().default("0"),
  costMicroUsd: z.string().default("0"),
  cacheHitRatio: z.number().min(0).max(1).default(0),
  ttftMs: z.number().nonnegative().optional(),
  tpotMs: z.number().nonnegative().optional(),
  budgetCapMicroUsd: z.string().optional(),
});
export type TokenUsageSnapshot = z.infer<typeof TokenUsageSnapshotSchema>;

export const ToolCallViewSchema = z.object({
  toolCallId: z.string(),
  toolName: z.string(),
  riskTier: RiskTierSchema.default("L0_READ"),
  state: ToolInvocationStateSchema,
  /** Redacted arguments safe for browser display */
  argsRedacted: z.record(z.string(), z.unknown()).default({}),
  argsPartialRaw: z.string().optional(),
  durationMs: z.number().nonnegative().optional(),
  outputPreview: z.string().optional(),
  truncated: z.boolean().default(false),
  spillUri: z.string().optional(),
  errorCode: z.string().optional(),
  selfHealHint: z.string().optional(),
  /** Optional MCP App SEP-1865 UI pointer */
  mcpApp: z
    .object({
      resourceUri: z.string(),
      title: z.string(),
      sha256Fingerprint: z.string(),
      allowedTools: z.array(z.string()).default([]),
      structuredContent: z.record(z.string(), z.unknown()).default({}),
    })
    .optional(),
});
export type ToolCallView = z.infer<typeof ToolCallViewSchema>;

export const SubagentStepViewSchema = z.object({
  executorId: z.string(),
  role: z.string(),
  taskId: z.string(),
  status: z.enum(["running", "completed", "degraded", "contested", "failed"]),
  summary: z.string(),
  elapsedMs: z.number().nonnegative().default(0),
});
export type SubagentStepView = z.infer<typeof SubagentStepViewSchema>;

export const ThinkingBlockViewSchema = z.object({
  blockId: z.string(),
  summary: z.string(),
  /** Raw CoT hidden unless channel is explicitly safe/permitted (Harmony analysis firewall) */
  safeDisplayText: z.string(),
  redacted: z.boolean().default(false),
  /** Preserved opaque provider signature / encrypted content for lossless round-trip */
  opaqueSignature: z.string().optional(),
  startedAtMs: z.number().int(),
  endedAtMs: z.number().int().optional(),
});
export type ThinkingBlockView = z.infer<typeof ThinkingBlockViewSchema>;

export const UIMessagePartSchema = z.discriminatedUnion("type", [
  z.object({
    type: z.literal("text"),
    partId: z.string(),
    text: z.string(),
    phase: z.enum(["commentary", "final"]).default("final"),
  }),
  z.object({
    type: z.literal("thinking"),
    thinking: ThinkingBlockViewSchema,
  }),
  z.object({
    type: z.literal("tool"),
    tool: ToolCallViewSchema,
  }),
  z.object({
    type: z.literal("subagent"),
    subagent: SubagentStepViewSchema,
  }),
  z.object({
    type: z.literal("approval"),
    ticket: ApprovalTicketViewSchema,
  }),
  z.object({
    type: z.literal("a2ui"),
    surfaceId: z.string(),
    payload: z.unknown(),
  }),
  z.object({
    type: z.literal("echo-brief"),
    briefId: z.string(),
    verbatimQuotes: z.array(z.string()),
    modelInferences: z.array(z.string()),
    proposedGoal: z.string(),
    confirmed: z.boolean().default(false),
  }),
  z.object({
    type: z.literal("notice"),
    severity: z.enum(["info", "warning", "error", "refusal"]),
    code: z.string(),
    message: z.string(),
    recoverable: z.boolean().default(true),
  }),
]);
export type UIMessagePart = z.infer<typeof UIMessagePartSchema>;

export const UIMessageSchema = z.object({
  id: z.string(),
  role: z.enum(["user", "assistant", "system"]),
  createdAt: z.string(),
  runId: z.string().optional(),
  backend: BackendKindSchema.optional(),
  traceId: z.string().optional(),
  parts: z.array(UIMessagePartSchema).default([]),
  citations: z.array(CitationRecordSchema).default([]),
  conflicts: z.array(ConflictRecordSchema).default([]),
  usage: TokenUsageSnapshotSchema.optional(),
  finishReason: FinishReasonSchema.optional(),
  refused: z.boolean().default(false),
  refusalReason: z.string().optional(),
  reasoningOnlyEmptyAnswer: z.boolean().default(false),
  needsHumanVerification: z.boolean().default(false),
  degradedBadges: z.array(z.string()).default([]),
});
export type UIMessage = z.infer<typeof UIMessageSchema>;

export const SessionSummarySchema = z.object({
  sessionId: z.string(),
  tenantId: z.string(),
  ownerId: z.string(),
  title: z.string(),
  backend: BackendKindSchema,
  tags: z.array(z.string()).default([]),
  parentSessionId: z.string().nullable().default(null),
  forkedFromMessageId: z.string().nullable().default(null),
  messageCount: z.number().int().nonnegative().default(0),
  createdAt: z.string(),
  updatedAt: z.string(),
  deleted: z.boolean().default(false),
});
export type SessionSummary = z.infer<typeof SessionSummarySchema>;

/** Canonical Streaming Event Frame (AG-UI 1.0 + UIMessageStream v2 unified envelope) */
export const CanonicalEventTypeSchema = z.enum([
  "run_started",
  "plan_updated",
  "thinking_start",
  "thinking_delta",
  "thinking_end",
  "text_start",
  "text_delta",
  "text_end",
  "message_replace",
  "tool_call_start",
  "tool_call_args_delta",
  "tool_call_result",
  "subagent_delta",
  "citation_ready",
  "conflict_detected",
  "approval_required",
  "approval_resolved",
  "a2ui_surface",
  "echo_brief",
  "state_delta",
  "usage_updated",
  "steer_accepted",
  "run_completed",
  "run_aborted",
  "run_error",
]);
export type CanonicalEventType = z.infer<typeof CanonicalEventTypeSchema>;

export const CanonicalStreamEventSchema = z.object({
  seq: z.number().int().positive(),
  epoch: z.number().int().nonnegative().default(1),
  revision: z.number().int().nonnegative().default(0),
  ts: z.number().int(),
  runId: z.string(),
  sessionId: z.string(),
  backend: BackendKindSchema,
  traceparent: z.string().optional(),
  /** Cumulative UTF-8 text byte watermark for SSE gap detection (Dify Builder pattern) */
  textBytes: z.number().int().nonnegative().default(0),
  type: CanonicalEventTypeSchema,
  payload: z.record(z.string(), z.unknown()).default({}),
});
export type CanonicalStreamEvent = z.infer<typeof CanonicalStreamEventSchema>;

export const StartRunRequestSchema = z.object({
  backend: BackendKindSchema,
  input: z.string().min(1).max(32_000),
  sessionId: z.string().optional(),
  mode: HarnessModeSchema.optional(),
  strategy: DoubleTextingStrategySchema.default("interrupt"),
});
export type StartRunRequest = z.infer<typeof StartRunRequestSchema>;

export interface WikiWorkbenchSnapshot {
  readonly lintHealthScore: number;
  readonly obsidianSyncStatus: string;
  readonly pages: Array<{
    readonly slug: string;
    readonly title: string;
    readonly type: "entity" | "concept" | "runbook" | "source";
    readonly humanLocked: boolean;
    readonly lineCount: number;
    readonly outlinks: string[];
    readonly backlinks: string[];
    readonly markdown: string;
  }>;
  readonly views: {
    readonly mindmap: string;
    readonly timeline: Array<{ readonly date: string; readonly title: string; readonly slug: string }>;
    readonly cards: Array<{ readonly term: string; readonly definition: string; readonly slug: string }>;
    readonly claims: Array<{ readonly claim: string; readonly verified: boolean; readonly source: string }>;
    readonly indexTree: Array<{ readonly domain: string; readonly slugs: string[] }>;
  };
  readonly graph: {
    readonly nodes: Array<{ readonly id: string; readonly label: string; readonly group: string; readonly pagerank: number }>;
    readonly edges: Array<{ readonly from: string; readonly to: string; readonly weight: number; readonly signal: string }>;
  };
}

export const KillSwitchLevelSchema = z.enum([
  "normal",
  "tool_shedding",
  "human_fallback",
  "global_kill",
]);
export type KillSwitchLevel = z.infer<typeof KillSwitchLevelSchema>;
