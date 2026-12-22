/**
 * Unified 7-Backend + External AG-UI Protocol Normalization Adapter Layer.
 *
 * Standardized via `MeowCore`: ALL 7 sibling Python backends expose unified `GET /healthz`
 * and unified `POST /v1/admin/kill-switch` (`{level, reason}`), while preserving legacy aliases!
 */

import type { BackendKind, HarnessMode, KillSwitchLevel } from "@/shared/protocol";
import {
  buildBackendAuthHeaders,
  type SessionPrincipal,
} from "@/server/auth/session";
import {
  mintMeowHubApprovalSignature,
  mintMeowVoiceApprovalChallenge,
} from "@/server/crypto/receipts";
import { redactObjectForApprovalUi } from "@/server/crypto/pii-gateway";
import type { DurableEventLog } from "@/server/streaming/event-log";

export type RealBackendKind = Exclude<BackendKind, "agui_external">;

export interface BackendEndpointConfig {
  readonly kind: RealBackendKind;
  readonly label: string;
  readonly baseUrl: string;
  readonly healthPath: string;
  readonly defaultPort: number;
  readonly supportsStreaming: boolean;
  readonly supportsSteer: boolean;
  readonly supportsKillSwitch: boolean;
  readonly supportsEditAndApprove: boolean;
}

const DEFAULT_EDIT_APPROVE_BACKENDS: readonly string[] = ["meowflow", "meowharness"];

function getConfiguredEditApproveBackends(): ReadonlySet<string> {
  const envVal = process.env.MEOWCONSOLE_EDIT_APPROVE_BACKENDS;
  if (envVal === undefined) {
    return new Set(DEFAULT_EDIT_APPROVE_BACKENDS);
  }
  const raw = envVal.trim();
  if (!raw) return new Set();
  return new Set(
    raw
      .split(",")
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean),
  );
}

export function getBackendRegistry(): Record<RealBackendKind, BackendEndpointConfig> {
  const editEnabled = getConfiguredEditApproveBackends();
  return {
    meowrag: {
      kind: "meowrag",
      label: "MeowRAG (Agentic RAG)",
      baseUrl: (process.env.MEOWRAG_URL ?? "http://127.0.0.1:8000").replace(/\/$/, ""),
      healthPath: "/healthz",
      defaultPort: 8000,
      supportsStreaming: true,
      supportsSteer: true,
      supportsKillSwitch: true,
      supportsEditAndApprove: editEnabled.has("meowrag"),
    },
    meowwiki: {
      kind: "meowwiki",
      label: "MeowWiki (LLM Wiki)",
      baseUrl: (process.env.MEOWWIKI_URL ?? "http://127.0.0.1:8020").replace(/\/$/, ""),
      healthPath: "/healthz",
      defaultPort: 8020,
      supportsStreaming: false,
      supportsSteer: false,
      supportsKillSwitch: true,
      supportsEditAndApprove: editEnabled.has("meowwiki"),
    },
    meowflow: {
      kind: "meowflow",
      label: "MeowFlow (状态图编排)",
      baseUrl: (process.env.MEOWFLOW_URL ?? "http://127.0.0.1:8010").replace(/\/$/, ""),
      healthPath: "/healthz",
      defaultPort: 8010,
      supportsStreaming: true,
      supportsSteer: true,
      supportsKillSwitch: true,
      supportsEditAndApprove: editEnabled.has("meowflow"),
    },
    meowharness: {
      kind: "meowharness",
      label: "MeowHarness (纯 Harness)",
      baseUrl: (process.env.MEOWHARNESS_URL ?? "http://127.0.0.1:8090").replace(/\/$/, ""),
      healthPath: "/healthz",
      defaultPort: 8090,
      supportsStreaming: true,
      supportsSteer: true,
      supportsKillSwitch: true,
      supportsEditAndApprove: editEnabled.has("meowharness"),
    },
    meowgate: {
      kind: "meowgate",
      label: "MeowGate (System-1 路由/批处理)",
      baseUrl: (process.env.MEOWGATE_URL ?? "http://127.0.0.1:8095").replace(/\/$/, ""),
      healthPath: "/healthz",
      defaultPort: 8095,
      supportsStreaming: false,
      supportsSteer: false,
      supportsKillSwitch: true,
      supportsEditAndApprove: editEnabled.has("meowgate"),
    },
    meowvoice: {
      kind: "meowvoice",
      label: "MeowVoice (实时全双工音视频)",
      baseUrl: (process.env.MEOWVOICE_URL ?? "http://127.0.0.1:8030").replace(/\/$/, ""),
      healthPath: "/healthz",
      defaultPort: 8030,
      supportsStreaming: true,
      supportsSteer: true,
      supportsKillSwitch: true,
      // Fail-closed: MeowVoice uses immutable signed approval payloads
      supportsEditAndApprove: false,
    },
    meowhub: {
      kind: "meowhub",
      label: "MeowHub (多 Harness 统一托管网关)",
      baseUrl: (process.env.MEOWHUB_URL ?? "http://127.0.0.1:8040").replace(/\/$/, ""),
      healthPath: "/healthz",
      defaultPort: 8040,
      supportsStreaming: true,
      supportsSteer: false,
      supportsKillSwitch: true,
      // Fail-closed: MeowHub uses immutable signed approval payloads
      supportsEditAndApprove: false,
    },
  };
}

export function doesBackendSupportEditAndApprove(backend: string): boolean {
  const reg = getBackendRegistry();
  if (Object.prototype.hasOwnProperty.call(reg, backend)) {
    return reg[backend as RealBackendKind].supportsEditAndApprove;
  }
  return false;
}

export function doesBackendSupportRespond(backend: string): boolean {
  return backend !== "meowvoice" && backend !== "meowhub";
}

function hasUnsafePathSegments(rawPath: string): boolean {
  const pathOnly = rawPath.split(/[?#]/, 1)[0] ?? "";
  for (const segment of pathOnly.split("/")) {
    if (segment === "." || segment === "..") return true;
    try {
      const decoded = decodeURIComponent(segment);
      if (decoded === "." || decoded === ".." || decoded.includes("/") || decoded.includes("\\")) {
        return true;
      }
    } catch {
      return true;
    }
  }
  return false;
}

function assertSafeRemoteRunId(remoteRunId: string): string {
  const trimmed = remoteRunId.trim();
  if (
    !trimmed ||
    /[\u0000-\u001F\u007F/\\?#]/.test(trimmed) ||
    trimmed === "." ||
    trimmed === ".."
  ) {
    throw new Error(`SSRF_BLOCKED: Invalid remoteRunId '${remoteRunId}'.`);
  }
  return encodeURIComponent(trimmed);
}

/** Build exact normalized run-creation HTTP request for any of the 7 sibling backends. */
export function buildNormalizedStartRequest(params: {
  readonly backend: RealBackendKind;
  readonly input: string;
  readonly sessionId: string;
  readonly tenantId?: string;
  readonly principalId?: string;
  readonly mode?: HarnessMode;
}): { readonly url: string; readonly method: "POST"; readonly body: Record<string, unknown>; readonly twoStepStream: boolean } {
  const reg = getBackendRegistry()[params.backend];
  const effectiveTenantId = params.tenantId?.trim() || "tenant_default";
  switch (params.backend) {
    case "meowrag":
      return {
        url: `${reg.baseUrl}/v1/query/stream`,
        method: "POST",
        body: { question: params.input, mode: "auto", session_id: params.sessionId },
        twoStepStream: false,
      };
    case "meowwiki":
      return {
        url: `${reg.baseUrl}/v1/wiki/query`,
        method: "POST",
        body: { question: params.input },
        twoStepStream: false,
      };
    case "meowflow":
      return {
        url: `${reg.baseUrl}/v1/runs`,
        method: "POST",
        body: { query: params.input, session_id: params.sessionId },
        twoStepStream: true,
      };
    case "meowharness":
      return {
        url: `${reg.baseUrl}/v1/runs`,
        method: "POST",
        body: { prompt: params.input, session_id: params.sessionId, mode: params.mode ?? "plan" },
        twoStepStream: true,
      };
    case "meowgate":
      return {
        url: `${reg.baseUrl}/v1/route`,
        method: "POST",
        body: { text: params.input },
        twoStepStream: false,
      };
    case "meowvoice":
      return {
        url: `${reg.baseUrl}/v1/sessions`,
        method: "POST",
        body: { prompt: params.input, direction: "webrtc", tenant_id: effectiveTenantId },
        twoStepStream: true,
      };
    case "meowhub":
      return {
        url: `${reg.baseUrl}/v1/sessions`,
        method: "POST",
        body: {
          prompt: params.input,
          harness_kind: "claude-code",
          org_id: effectiveTenantId,
          ...(params.principalId ? { principal_id: params.principalId } : {}),
        },
        twoStepStream: true,
      };
  }
}

/**
 * Build exact Step-2 SSE stream URL for two-step backends (`twoStepStream: true`).
 * Enforces strict SSRF & credential exfiltration protection on upstream-supplied `stream_url`:
 * allows ONLY relative paths starting with `/` (not `//`) OR exact same-origin URLs matching `reg.baseUrl`,
 * with zero userinfo, zero backslashes, and zero dot-segments.
 */
export function buildNormalizedStreamUrl(
  backend: RealBackendKind,
  remoteRunId: string,
  explicitStreamPath?: string,
): string {
  const reg = getBackendRegistry()[backend];
  const baseOriginUrl = new URL(reg.baseUrl);
  let resolvedUrl: URL;

  if (explicitStreamPath !== undefined) {
    const raw = explicitStreamPath.trim();
    if (!raw || /[\u0000-\u001F\u007F\\]/.test(raw)) {
      throw new Error(`SSRF_BLOCKED: Upstream stream_url contains forbidden characters.`);
    }
    if (raw.startsWith("//")) {
      throw new Error(`SSRF_BLOCKED: Protocol-relative upstream stream_url is forbidden.`);
    }
    if (raw.startsWith("/")) {
      if (hasUnsafePathSegments(raw)) {
        throw new Error(`SSRF_BLOCKED: Upstream stream_url contains dot-segments or path traversal.`);
      }
      resolvedUrl = new URL(raw, baseOriginUrl);
    } else if (/^https?:\/\//i.test(raw)) {
      let parsed: URL;
      try {
        parsed = new URL(raw);
      } catch {
        throw new Error(`SSRF_BLOCKED: Malformed absolute upstream stream_url.`);
      }
      if (parsed.username || parsed.password) {
        throw new Error(`SSRF_BLOCKED: Upstream stream_url must not contain userinfo credentials.`);
      }
      const afterOrigin = raw.slice(parsed.origin.length);
      if (hasUnsafePathSegments(afterOrigin)) {
        throw new Error(`SSRF_BLOCKED: Upstream stream_url contains dot-segments or path traversal.`);
      }
      resolvedUrl = parsed;
    } else {
      throw new Error(
        `SSRF_BLOCKED: Upstream stream_url must be a leading-'/' relative path or same-origin HTTP(S) URL.`,
      );
    }

    if (resolvedUrl.origin !== baseOriginUrl.origin) {
      throw new Error(
        `SSRF_BLOCKED: Cross-origin upstream stream_url '${resolvedUrl.origin}' does not match '${baseOriginUrl.origin}'.`,
      );
    }
    if (resolvedUrl.username || resolvedUrl.password) {
      throw new Error(`SSRF_BLOCKED: Upstream stream_url must not contain userinfo credentials.`);
    }
    if (hasUnsafePathSegments(resolvedUrl.pathname)) {
      throw new Error(`SSRF_BLOCKED: Normalized upstream stream_url contains unsafe path segments.`);
    }
  } else {
    const safeRunId = assertSafeRemoteRunId(remoteRunId);
    let pathStr: string;
    if (backend === "meowrag") {
      pathStr = `/v1/runs/${safeRunId}/events`;
    } else if (backend === "meowflow" || backend === "meowharness") {
      pathStr = `/v1/runs/${safeRunId}/stream`;
    } else if (backend === "meowvoice" || backend === "meowhub") {
      pathStr = `/v1/sessions/${safeRunId}/stream`;
    } else {
      pathStr = `/v1/runs/${safeRunId}/stream`;
    }
    resolvedUrl = new URL(pathStr, baseOriginUrl);
  }

  // Single-turn MeowVoice stream must request `?once=true` so it finishes cleanly instead of hanging on keep-alive.
  if (backend === "meowvoice" && !resolvedUrl.search) {
    resolvedUrl.search = "?once=true";
  }
  return resolvedUrl.toString();
}

/** Build exact HITL approval resume/approve request for the originating sibling backend. */
export function buildNormalizedApprovalResumeRequest(params: {
  readonly backend: string;
  readonly remoteRunId: string;
  readonly ticketId: string;
  readonly decision: "approved" | "edit_and_approve" | "rejected" | "respond";
  readonly hmacChallenge: string;
  readonly reason: string;
  readonly responseText?: string;
  readonly editedArgs?: Record<string, unknown>;
  readonly updatedActionDigest?: string;
  readonly expectedPlanHash?: string;
  readonly remoteHmacChallenge?: string;
  readonly remoteHmacSignature?: string;
  readonly tenantId?: string;
  readonly toolName?: string;
  readonly toolCallId?: string;
  readonly args?: Record<string, unknown>;
  readonly inputDigest?: string;
  readonly actionDigest?: string;
  readonly expectedVersion?: number;
  readonly policyVersion?: string;
  readonly assignmentVersion?: number;
  readonly expiresAt?: string;
}): { readonly backend: RealBackendKind; readonly url: string; readonly body: Record<string, unknown> } | null {
  const reg = getBackendRegistry();

  if (params.decision === "edit_and_approve") {
    if (!doesBackendSupportEditAndApprove(params.backend)) {
      throw new Error(
        `EDIT_AND_APPROVE_UNSUPPORTED: Backend '${params.backend}' does not support argument mutation on approval resume.`,
      );
    }
    if (!params.editedArgs || Object.keys(params.editedArgs).length === 0) {
      throw new Error("EDITED_ARGS_VALIDATION_FAILED: edit_and_approve requires editedArgs.");
    }
  }

  const safeRunId = assertSafeRemoteRunId(params.remoteRunId);

  if (params.backend === "meowflow") {
    return {
      backend: "meowflow",
      url: `${reg.meowflow.baseUrl}/v1/runs/${safeRunId}/resume`,
      body: {
        ticket_id: params.ticketId,
        decision: params.decision,
        reason: params.reason,
        ...(params.decision === "respond"
          ? { response_text: (params.responseText ?? params.reason).trim() }
          : {}),
        ...(params.decision === "edit_and_approve"
          ? {
              edited_args: params.editedArgs,
              action_digest: params.updatedActionDigest ?? params.actionDigest,
            }
          : {}),
      },
    };
  }
  if (params.backend === "meowharness") {
    const effectiveDigest =
      params.decision === "edit_and_approve"
        ? (params.updatedActionDigest ?? params.actionDigest)
        : params.actionDigest;
    return {
      backend: "meowharness",
      url: `${reg.meowharness.baseUrl}/v1/runs/${safeRunId}/resume`,
      body: {
        ticket_id: params.ticketId,
        decision: params.decision,
        reason: params.reason,
        ...(effectiveDigest !== undefined ? { action_digest: effectiveDigest } : {}),
        ...(params.decision === "respond"
          ? { response_text: (params.responseText ?? params.reason).trim() }
          : {}),
        ...(params.decision === "edit_and_approve"
          ? {
              edited_args: params.editedArgs,
            }
          : {}),
      },
    };
  }

  // Fail-closed for backends without native `respond`: NEVER coerce `respond` into `approved`!
  const safeBinaryDecision: "approved" | "rejected" =
    params.decision === "approved" || params.decision === "edit_and_approve"
      ? "approved"
      : "rejected";

  if (params.backend === "meowvoice") {
    const isEdited = params.decision === "edit_and_approve";
    const effectiveArgs = isEdited ? params.editedArgs : params.args;
    const effectiveDigest = isEdited
      ? params.updatedActionDigest ?? params.actionDigest
      : params.actionDigest;
    const voiceHmacChallenge =
      (!isEdited ? params.remoteHmacChallenge : undefined) ??
      mintMeowVoiceApprovalChallenge({
        ticketId: params.ticketId,
        tenantId: params.tenantId ?? "tenant_default",
        toolName: params.toolName ?? "high_risk_action",
        args: effectiveArgs,
        actionDigest: effectiveDigest,
        expectedVersion: params.expectedVersion ?? 1,
        policyVersion: params.policyVersion ?? "v1",
        expiresAt: params.expiresAt,
      });
    return {
      backend: "meowvoice",
      url: `${reg.meowvoice.baseUrl}/v1/sessions/${safeRunId}/approve`,
      body: {
        ticket_id: params.ticketId,
        decision: safeBinaryDecision,
        hmac_challenge: voiceHmacChallenge,
        ...(params.expectedPlanHash !== undefined
          ? { expected_plan_hash: params.expectedPlanHash }
          : {}),
        ...(isEdited
          ? {
              edited_args: params.editedArgs,
              action_digest: effectiveDigest,
            }
          : {}),
      },
    };
  }
  if (params.backend === "meowhub") {
    const isEdited = params.decision === "edit_and_approve";
    const effectiveArgs = isEdited ? params.editedArgs : params.args;
    const effectiveDigest = isEdited
      ? params.updatedActionDigest ?? params.actionDigest
      : params.actionDigest;
    const hubHmacSignature =
      (!isEdited ? params.remoteHmacSignature : undefined) ??
      mintMeowHubApprovalSignature({
        ticketId: params.ticketId,
        sessionId: params.remoteRunId,
        toolCallId: params.toolCallId,
        toolName: params.toolName ?? "high_risk_action",
        args: effectiveArgs,
        inputDigest: isEdited ? undefined : params.inputDigest,
        actionDigest: effectiveDigest,
        planHash: params.expectedPlanHash,
        assignmentVersion: params.assignmentVersion ?? 1,
      });
    return {
      backend: "meowhub",
      url: `${reg.meowhub.baseUrl}/v1/sessions/${safeRunId}/approve`,
      body: {
        ticket_id: params.ticketId,
        decision: safeBinaryDecision,
        hmac_signature: hubHmacSignature,
        ...(isEdited
          ? {
              edited_args: params.editedArgs,
              presented_args: params.editedArgs,
              action_digest: effectiveDigest,
            }
          : {}),
      },
    };
  }
  return null;
}

export interface RemoteReconciliationResult {
  readonly confirmedStatus: "executed" | "rejected" | "responded" | "pending" | "unknown";
  readonly detail: string;
}

function classifyRemoteStatusString(raw: unknown): RemoteReconciliationResult["confirmedStatus"] | null {
  if (typeof raw !== "string") return null;
  const s = raw.trim().toLowerCase();
  if (s === "completed" || s === "executed" || s === "approved" || s === "committed" || s === "settled") {
    return "executed";
  }
  if (
    s === "rejected" ||
    s === "reject" ||
    s === "denied" ||
    s === "aborted" ||
    s === "cancelled" ||
    s === "expired"
  ) {
    return "rejected";
  }
  if (s === "responded" || s === "responded_by_human" || s === "respond") {
    return "responded";
  }
  if (s === "pending" || s === "interrupted" || s === "awaiting_approval" || s === "running") {
    return "pending";
  }
  return null;
}

function parseSseDataObjects(rawSse: string): Array<{ event: string; data: Record<string, unknown> }> {
  const out: Array<{ event: string; data: Record<string, unknown> }> = [];
  let curEvent = "message";
  for (const line of rawSse.split("\n")) {
    const trimmed = line.trimEnd();
    if (!trimmed) {
      curEvent = "message";
      continue;
    }
    if (trimmed.startsWith("event:")) {
      curEvent = trimmed.slice(6).trim() || "message";
      continue;
    }
    if (trimmed.startsWith("data:")) {
      const jsonStr = trimmed.slice(5).trim();
      if (!jsonStr || jsonStr === "[DONE]") continue;
      try {
        const parsed = JSON.parse(jsonStr) as unknown;
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
          out.push({ event: curEvent, data: parsed as Record<string, unknown> });
        }
      } catch {
        // Ignore malformed SSE line
      }
    }
  }
  return out;
}

/**
 * Query a dispatchable backend's authoritative run/session ledger before reconciling an
 * EMILIA `INDETERMINATE_RECONCILE_REQUIRED` ticket. Always fails closed to `"unknown"` on
 * unreachable/404/ambiguous responses so Console NEVER fabricates `EXECUTED` Ed25519 receipts!
 */
export async function queryRemoteApprovalReconciliationStatus(params: {
  readonly backend: RealBackendKind;
  readonly remoteRunId: string;
  readonly ticketId: string;
  readonly principal: SessionPrincipal;
  readonly traceparent: string;
}): Promise<RemoteReconciliationResult> {
  const reg = getBackendRegistry()[params.backend];
  const safeRunId = assertSafeRemoteRunId(params.remoteRunId);
  let url: string;
  let acceptHeader = "application/json";

  if (params.backend === "meowflow" || params.backend === "meowharness") {
    url = `${reg.baseUrl}/v1/runs/${safeRunId}/stream`;
    acceptHeader = "text/event-stream, application/json";
  } else if (params.backend === "meowhub") {
    url = `${reg.baseUrl}/v1/sessions/${safeRunId}/history`;
    acceptHeader = "application/json";
  } else if (params.backend === "meowvoice") {
    url = `${reg.baseUrl}/v1/sessions/${safeRunId}/stream?once=true`;
    acceptHeader = "text/event-stream, application/json";
  } else {
    return {
      confirmedStatus: "unknown",
      detail: `Backend '${params.backend}' has no remote reconciliation endpoint.`,
    };
  }

  try {
    const res = await fetch(url, {
      method: "GET",
      headers: {
        ...buildBackendAuthHeaders(params.backend, params.principal, params.traceparent),
        Accept: acceptHeader,
      },
      redirect: "error",
      signal: AbortSignal.timeout(5000),
    });
    if (!res.ok) {
      return {
        confirmedStatus: "unknown",
        detail: `Remote status probe ${url} returned HTTP ${res.status}; execution unconfirmed.`,
      };
    }

    const contentType = res.headers.get("content-type") ?? "";
    const textBody = await res.text();

    if (contentType.includes("application/json") || textBody.trim().startsWith("{")) {
      try {
        const data = JSON.parse(textBody) as Record<string, unknown>;
        // MeowHub `/v1/sessions/:id/history` returns `{ frames: [...] }`
        if (Array.isArray(data.frames)) {
          let sawPending = false;
          for (const rawFrame of data.frames) {
            if (!rawFrame || typeof rawFrame !== "object" || Array.isArray(rawFrame)) continue;
            const frame = rawFrame as Record<string, unknown>;
            const inner =
              frame.payload && typeof frame.payload === "object" && !Array.isArray(frame.payload)
                ? (frame.payload as Record<string, unknown>)
                : frame;
            const frameTicketId = String(inner.ticket_id ?? inner.ticketId ?? "");
            const evName = String(inner.event ?? frame.event ?? frame.event_type ?? frame.frame_type ?? "");
            if (frameTicketId && frameTicketId !== params.ticketId) continue;
            if (evName === "approval_settled" || evName === "approval_resolved") {
              const rawStatus =
                typeof inner.status === "string" ? inner.status.trim().toLowerCase() : "";
              const cls =
                rawStatus === "settled"
                  ? inner.executed === false
                    ? "rejected"
                    : "executed"
                  : classifyRemoteStatusString(inner.status ?? inner.decision);
              if (cls && cls !== "pending") {
                return {
                  confirmedStatus: cls,
                  detail: `MeowHub history confirmed ticket ${params.ticketId} settled as ${cls}.`,
                };
              }
            }
            if (
              evName === "approval_required" ||
              evName === "approval_requested" ||
              evName === "tool_approval_request"
            ) {
              sawPending = true;
            }
          }
          if (sawPending) {
            return {
              confirmedStatus: "pending",
              detail: `Remote ledger shows ticket ${params.ticketId} is still pending without settlement.`,
            };
          }
        }
        const directCls = classifyRemoteStatusString(
          data.ticket_status ?? data.approval_status ?? data.decision ?? data.status,
        );
        if (directCls) {
          return {
            confirmedStatus: directCls,
            detail: `Remote backend ${params.backend} reported status '${directCls}'.`,
          };
        }
      } catch {
        // Fall through to SSE inspection
      }
    }

    // Inspect SSE replay frames (MeowFlow / MeowHarness / MeowVoice)
    const frames = parseSseDataObjects(textBody);
    let sawPending = false;
    let terminalObserved: RemoteReconciliationResult["confirmedStatus"] | null = null;
    for (const f of frames) {
      const evType = String(f.data.event_type ?? f.event);
      const payload =
        f.data.payload && typeof f.data.payload === "object" && !Array.isArray(f.data.payload)
          ? (f.data.payload as Record<string, unknown>)
          : f.data;
      const frameTicketId = String(payload.ticket_id ?? payload.ticketId ?? "");

      if (evType === "approval_resolved" || evType === "approval_settled") {
        if (!frameTicketId || frameTicketId === params.ticketId) {
          const cls = classifyRemoteStatusString(payload.decision ?? payload.status);
          if (cls && cls !== "pending") {
            return {
              confirmedStatus: cls,
              detail: `Remote ${params.backend} stream confirmed ticket ${params.ticketId} as ${cls}.`,
            };
          }
        }
      }
      if (
        payload.approval_status !== undefined &&
        (!frameTicketId || frameTicketId === params.ticketId)
      ) {
        const cls = classifyRemoteStatusString(payload.approval_status);
        if (cls && cls !== "pending") {
          return {
            confirmedStatus: cls,
            detail: `Remote ${params.backend} confirmed approval_status='${cls}' for ${params.ticketId}.`,
          };
        }
      }
      if (evType === "completed" || evType === "run_completed") {
        const decisionCls = classifyRemoteStatusString(payload.decision ?? payload.status);
        if (decisionCls === "rejected" || decisionCls === "responded") {
          terminalObserved = decisionCls;
        } else {
          terminalObserved = "executed";
        }
      } else if (evType === "aborted" || evType === "run_aborted") {
        terminalObserved = "rejected";
      } else if (
        evType === "interrupt_required" ||
        evType === "approval_required" ||
        evType === "approval_requested"
      ) {
        sawPending = true;
      }
    }
    if (terminalObserved) {
      return {
        confirmedStatus: terminalObserved,
        detail: `Remote ${params.backend} stream ended with terminal state '${terminalObserved}'.`,
      };
    }
    if (sawPending) {
      return {
        confirmedStatus: "pending",
        detail: `Remote ${params.backend} still reports pending interrupt; execution unconfirmed.`,
      };
    }
    return {
      confirmedStatus: "unknown",
      detail: `Remote ${params.backend} did not return a definitive status for ticket ${params.ticketId}.`,
    };
  } catch (err) {
    return {
      confirmedStatus: "unknown",
      detail: `Failed to query remote ${params.backend} status: ${err instanceof Error ? err.message : "connection failed"}`,
    };
  }
}

/** Build exact Abort URL (normalizes MeowRAG `/cancel` vs MeowFlow/MeowHarness `/abort`). */
export function buildNormalizedAbortUrl(
  backend: RealBackendKind,
  remoteRunId: string,
): string | null {
  const reg = getBackendRegistry()[backend];
  const safeRunId = assertSafeRemoteRunId(remoteRunId);
  if (backend === "meowrag") return `${reg.baseUrl}/v1/runs/${safeRunId}/cancel`;
  if (backend === "meowflow" || backend === "meowharness") {
    return `${reg.baseUrl}/v1/runs/${safeRunId}/abort`;
  }
  if (backend === "meowvoice" || backend === "meowhub") {
    return `${reg.baseUrl}/v1/sessions/${safeRunId}/abort`;
  }
  return null;
}

/** Build exact mid-flight Steer request for sibling backends that support steering. */
export function buildNormalizedSteerRequest(
  backend: RealBackendKind,
  remoteRunId: string,
  instruction: string,
): { readonly url: string; readonly body: Record<string, unknown> } | null {
  const reg = getBackendRegistry()[backend];
  const safeRunId = assertSafeRemoteRunId(remoteRunId);
  if (backend === "meowrag" || backend === "meowflow" || backend === "meowharness") {
    return {
      url: `${reg.baseUrl}/v1/runs/${safeRunId}/steer`,
      body: { instruction },
    };
  }
  if (backend === "meowvoice") {
    return {
      url: `${reg.baseUrl}/v1/sessions/${safeRunId}/steer`,
      body: { action: "barge_in", text: instruction },
    };
  }
  return null;
}

/** Build unified MeowCore Kill Switch request supported across all 7 sibling backends. */
export function buildNormalizedKillSwitchRequest(
  backend: RealBackendKind,
  level: KillSwitchLevel,
  reason: string,
): { readonly url: string; readonly body: Record<string, unknown> } | null {
  const reg = getBackendRegistry()[backend];
  return {
    url: `${reg.baseUrl}/v1/admin/kill-switch`,
    body: { level, reason },
  };
}

/** Normalize raw backend SSE frame (`data:` JSON) into canonical MeowConsole event fields. */
export function normalizeBackendSseFrame(params: {
  readonly backend: BackendKind;
  readonly eventName: string;
  readonly rawData: Record<string, unknown>;
}): { readonly type: Parameters<DurableEventLog["append"]>[0]["type"]; readonly payload: Record<string, unknown> } {
  // MeowFlow, MeowHarness, MeowVoice & MeowHub wrap payload inside `{seq, run_id, event_type, payload}`
  const isWrapped =
    (params.backend === "meowflow" ||
      params.backend === "meowharness" ||
      params.backend === "meowvoice" ||
      params.backend === "meowhub") &&
    typeof params.rawData.event_type === "string" &&
    params.rawData.payload !== undefined &&
    params.rawData.payload !== null &&
    typeof params.rawData.payload === "object" &&
    !Array.isArray(params.rawData.payload);

  const evType = isWrapped ? String(params.rawData.event_type) : params.eventName;
  const payload = isWrapped
    ? (params.rawData.payload as Record<string, unknown>)
    : params.rawData;

  switch (evType) {
    case "run_started":
      return { type: "run_started", payload };
    case "plan_updated":
    case "node_started":
    case "node_completed":
      return { type: "plan_updated", payload: { stage: evType, ...payload } };
    case "token_delta":
    case "text_delta":
    case "TEXT_MESSAGE_CONTENT":
      return {
        type: "text_delta",
        payload: { delta: String(payload.delta ?? payload.content ?? payload.text ?? "") },
      };
    case "tool_call":
    case "tool_call_start":
    case "TOOL_CALL_START": {
      const toolName = String(
        payload.toolName ?? payload.tool_name ?? payload.name ?? payload.tool ?? "unknown_tool",
      );
      const toolCallId = String(
        payload.toolCallId ??
          payload.tool_call_id ??
          payload.call_id ??
          payload.id ??
          `tc_${toolName}`,
      );
      const rawArgs =
        payload.argsRedacted ?? payload.args_redacted ?? payload.args ?? payload.arguments ?? payload.input;
      const argsRedacted =
        rawArgs && typeof rawArgs === "object" && !Array.isArray(rawArgs)
          ? redactObjectForApprovalUi(rawArgs as Record<string, unknown>).redacted
          : {};
      return {
        type: "tool_call_start",
        payload: {
          ...payload,
          toolCallId,
          toolName,
          argsRedacted,
          state: payload.state ?? "call",
        },
      };
    }
    case "tool_executed":
    case "tool_result":
    case "tool_call_result":
    case "TOOL_CALL_RESULT": {
      const toolName = String(
        payload.toolName ?? payload.tool_name ?? payload.name ?? payload.tool ?? "unknown_tool",
      );
      const toolCallId = String(
        payload.toolCallId ??
          payload.tool_call_id ??
          payload.call_id ??
          payload.id ??
          `tc_${toolName}`,
      );
      const ok =
        payload.ok !== false && payload.error === undefined && payload.error_code === undefined;
      const outputPreview =
        typeof payload.outputPreview === "string"
          ? payload.outputPreview
          : typeof payload.output_preview === "string"
            ? payload.output_preview
            : typeof payload.output === "string"
              ? payload.output
              : typeof payload.result === "string"
                ? payload.result
                : payload.output !== undefined
                  ? JSON.stringify(payload.output)
                  : payload.result !== undefined
                    ? JSON.stringify(payload.result)
                    : undefined;
      return {
        type: "tool_call_result",
        payload: {
          ...payload,
          toolCallId,
          toolName,
          ok,
          state: payload.state ?? (ok ? "output-available" : "output-error"),
          ...(outputPreview !== undefined ? { outputPreview } : {}),
          ...(typeof payload.duration_ms === "number" && payload.durationMs === undefined
            ? { durationMs: payload.duration_ms }
            : {}),
          ...(typeof payload.error_code === "string" && payload.errorCode === undefined
            ? { errorCode: payload.error_code }
            : {}),
        },
      };
    }
    case "citation_ready": {
      if (Array.isArray(payload.citations)) {
        return { type: "citation_ready", payload };
      }
      if (
        payload.doc_id !== undefined ||
        payload.docId !== undefined ||
        payload.chunk_id !== undefined ||
        payload.chunkId !== undefined ||
        payload.verbatim_quote !== undefined ||
        payload.verbatimQuote !== undefined ||
        payload.quote !== undefined ||
        payload.handle !== undefined
      ) {
        return { type: "citation_ready", payload: { citations: [payload] } };
      }
      return { type: "citation_ready", payload };
    }
    case "approval_requested":
    case "approval_required":
    case "interrupt_required":
      return { type: "approval_required", payload };
    case "steer":
    case "steer_accepted":
    case "steer_injected":
      return { type: "steer_accepted", payload };
    case "completed":
    case "run_completed":
    case "RUN_FINISHED":
      return { type: "run_completed", payload };
    case "aborted":
    case "run_aborted":
      return { type: "run_aborted", payload };
    case "error":
    case "RUN_ERROR":
      return { type: "run_error", payload };
    default:
      return { type: "state_delta", payload: { originalEvent: evType, ...payload } };
  }
}

export interface BackendHealthStatus {
  readonly kind: RealBackendKind;
  readonly label: string;
  readonly baseUrl: string;
  readonly online: boolean;
  readonly latencyMs: number;
  readonly details?: Record<string, unknown>;
}

export interface BackendBroadcastResult {
  readonly kind: RealBackendKind;
  readonly url: string;
  readonly ok: boolean;
  readonly status: number;
  readonly error?: string;
}

/** W1-10: Broadcast 3-level Kill Switch across all 7 sibling backends and report per-service ack status. */
export async function broadcastKillSwitchToBackends(
  principal: SessionPrincipal,
  traceparent: string,
  level: KillSwitchLevel,
  reason: string,
): Promise<BackendBroadcastResult[]> {
  const registry = Object.values(getBackendRegistry()).filter((c) => c.supportsKillSwitch);
  return Promise.all(
    registry.map(async (cfg): Promise<BackendBroadcastResult> => {
      const req = buildNormalizedKillSwitchRequest(cfg.kind, level, reason);
      if (!req) {
        return { kind: cfg.kind, url: "", ok: false, status: 0, error: "NOT_SUPPORTED" };
      }
      try {
        const res = await fetch(req.url, {
          method: "POST",
          headers: {
            ...buildBackendAuthHeaders(cfg.kind, principal, traceparent),
            "Content-Type": "application/json",
          },
          body: JSON.stringify(req.body),
          redirect: "error",
          signal: AbortSignal.timeout(1500),
        });
        if (!res.ok) {
          return {
            kind: cfg.kind,
            url: req.url,
            ok: false,
            status: res.status,
            error: `HTTP_${res.status}`,
          };
        }
        return { kind: cfg.kind, url: req.url, ok: true, status: res.status };
      } catch (err) {
        return {
          kind: cfg.kind,
          url: req.url,
          ok: false,
          status: 0,
          error: err instanceof Error ? err.message : "CONNECTION_FAILED",
        };
      }
    }),
  );
}

/** P1-23: Broadcast capability/tool shedding to backends (`/v1/admin/shedding` on MeowRAG, `tool_shedding` kill-switch on siblings). */
export async function broadcastToolSheddingToBackends(
  principal: SessionPrincipal,
  traceparent: string,
  sheddedTools: readonly string[],
  reason: string,
): Promise<BackendBroadcastResult[]> {
  const registry = Object.values(getBackendRegistry()).filter((c) => c.supportsKillSwitch);
  return Promise.all(
    registry.map(async (cfg): Promise<BackendBroadcastResult> => {
      const url =
        cfg.kind === "meowrag"
          ? `${cfg.baseUrl}/v1/admin/shedding`
          : `${cfg.baseUrl}/v1/admin/kill-switch`;
      const body =
        cfg.kind === "meowrag"
          ? { shedded_tools: [...sheddedTools], reason }
          : {
              level: sheddedTools.length > 0 ? "tool_shedding" : "normal",
              reason,
              shed_lanes: [...sheddedTools],
            };
      try {
        const res = await fetch(url, {
          method: "POST",
          headers: {
            ...buildBackendAuthHeaders(cfg.kind, principal, traceparent),
            "Content-Type": "application/json",
          },
          body: JSON.stringify(body),
          redirect: "error",
          signal: AbortSignal.timeout(1500),
        });
        if (!res.ok) {
          return {
            kind: cfg.kind,
            url,
            ok: false,
            status: res.status,
            error: `HTTP_${res.status}`,
          };
        }
        return { kind: cfg.kind, url, ok: true, status: res.status };
      } catch (err) {
        return {
          kind: cfg.kind,
          url,
          ok: false,
          status: 0,
          error: err instanceof Error ? err.message : "CONNECTION_FAILED",
        };
      }
    }),
  );
}

/** Probe all 7 real backends cleanly with bounded 1.2s timeout and `redirect: "error"` (never hangs Ops UI). */
export async function probeAllBackendsHealth(
  principal: SessionPrincipal,
  traceparent: string,
): Promise<BackendHealthStatus[]> {
  const registry = Object.values(getBackendRegistry());
  return Promise.all(
    registry.map(async (cfg): Promise<BackendHealthStatus> => {
      const start = Date.now();
      try {
        const res = await fetch(`${cfg.baseUrl}${cfg.healthPath}`, {
          method: "GET",
          headers: buildBackendAuthHeaders(cfg.kind, principal, traceparent),
          redirect: "error",
          signal: AbortSignal.timeout(1200),
        });
        const details = (await res.json().catch(() => ({}))) as Record<string, unknown>;
        return {
          kind: cfg.kind,
          label: cfg.label,
          baseUrl: cfg.baseUrl,
          online: res.ok,
          latencyMs: Date.now() - start,
          details,
        };
      } catch {
        return {
          kind: cfg.kind,
          label: cfg.label,
          baseUrl: cfg.baseUrl,
          online: false,
          latencyMs: Date.now() - start,
        };
      }
    }),
  );
}
