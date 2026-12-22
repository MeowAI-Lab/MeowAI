import { randomUUID } from "node:crypto";
import { NextRequest, NextResponse } from "next/server";
import { parseFractionOrDecimalToMicroUsd } from "@/shared/cost-math";
import { StartRunRequestSchema } from "@/shared/protocol";
import {
  attachSessionCookies,
  buildBackendAuthHeaders,
  resolvePrincipalFromRequest,
  verifyMutationSecurity,
} from "@/server/auth/session";
import {
  buildNormalizedStartRequest,
  buildNormalizedStreamUrl,
  normalizeBackendSseFrame,
} from "@/server/adapters/backend-adapters";
import { getConsoleRuntime } from "@/server/runtime";
import { parseOrCreateTraceparent } from "@/server/telemetry/otel";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

function validateExternalAguiUrl(rawUrl: string): string {
  const parsed = new URL(rawUrl);
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(`SSRF_BLOCKED: External AG-UI URL must use http or https.`);
  }
  if (parsed.username || parsed.password) {
    throw new Error(`SSRF_BLOCKED: External AG-UI URL must not contain userinfo credentials.`);
  }
  return parsed.toString();
}

export async function POST(req: NextRequest): Promise<NextResponse> {
  const auth = resolvePrincipalFromRequest(req);
  if (!auth.ok) {
    return NextResponse.json({ error: auth.error, message: auth.message }, { status: auth.status });
  }
  const { principal, newlyIssuedCookie } = auth;
  const sec = verifyMutationSecurity(req, principal);
  if (!sec.ok) {
    return NextResponse.json({ error: sec.error }, { status: sec.status });
  }

  const runtimeSvc = getConsoleRuntime();
  const ops = runtimeSvc.getOpsSnapshot(principal.tenantId);

  // Pre-Stream Security & Ops Gate (returns true HTTP 503/429 BEFORE opening SSE!)
  if (ops.killSwitchLevel === "global_kill") {
    return NextResponse.json(
      { error: "KILL_SWITCH_ACTIVE", message: ops.killSwitchReason || "Global Kill Switch active." },
      { status: 503 },
    );
  }
  if (ops.quotaHardExceeded) {
    return NextResponse.json(
      {
        error: "TENANT_QUOTA_EXCEEDED",
        message: "Tenant hard quota reached (100%). New inference blocked; history & pending approvals remain accessible.",
      },
      { status: 429 },
    );
  }
  const spentMicroUsd = runtimeSvc.telemetry.getTotalServerCostMicroUsd(principal.tenantId);
  const spendCapMicroUsd = BigInt(ops.spendCapMicroUsd);
  if (spendCapMicroUsd > 0n && spentMicroUsd >= spendCapMicroUsd) {
    return NextResponse.json(
      {
        error: "SPEND_CAP_EXCEEDED",
        message: "Tenant spend cap reached. New inference blocked until spend cap is raised.",
      },
      { status: 429 },
    );
  }

  const rawBody = (await req.json().catch(() => null)) as unknown;
  const parsed = StartRunRequestSchema.safeParse(rawBody);
  if (!parsed.success) {
    return NextResponse.json(
      { error: "INVALID_REQUEST", issues: parsed.error.issues },
      { status: 400 },
    );
  }

  const { backend, input, sessionId: reqSessionId, mode } = parsed.data;
  const trace = parseOrCreateTraceparent(req.headers.get("traceparent"));
  const session = runtimeSvc.getOrCreateSession(
    principal,
    reqSessionId,
    backend,
    input.slice(0, 48),
  );
  const runId = `run_${randomUUID().replace(/-/g, "").slice(0, 12)}`;

  // Persist user message into authoritative session store
  runtimeSvc.appendSessionMessage(principal, session.sessionId, {
    id: `msg_${randomUUID().replace(/-/g, "").slice(0, 10)}`,
    role: "user",
    createdAt: new Date().toISOString(),
    runId,
    backend,
    traceId: trace.traceId,
    parts: [{ type: "text", partId: `u_${runId}`, text: input, phase: "final" }],
    citations: [],
    conflicts: [],
    refused: false,
    reasoningOnlyEmptyAnswer: false,
    needsHumanVerification: false,
    degradedBadges: [],
  });

  const activeRun = runtimeSvc.registerActiveRun({
    runId,
    sessionId: session.sessionId,
    tenantId: principal.tenantId,
    ownerId: principal.userId,
    backend,
  });

  const persistAssistantMessage = (text: string): void => {
    const trimmed = text.trim();
    if (!trimmed) return;
    runtimeSvc.appendSessionMessage(principal, session.sessionId, {
      id: `msg_${randomUUID().replace(/-/g, "").slice(0, 10)}`,
      role: "assistant",
      createdAt: new Date().toISOString(),
      runId,
      backend,
      traceId: trace.traceId,
      parts: [{ type: "text", partId: `txt_${runId}`, text: trimmed, phase: "final" }],
      citations: [],
      conflicts: [],
      finishReason: "stop",
      refused: false,
      reasoningOnlyEmptyAnswer: false,
      needsHumanVerification: false,
      degradedBadges: [],
    });
  };

  const runStartMs = Date.now();
  let firstTokenMs: number | undefined;
  let observedCostMicroUsd = "0";
  let observedCacheHitRatio = 0;

  const recordRunTelemetrySpan = (opts: {
    readonly status: "UNSET" | "OK" | "ERROR";
    readonly stopReason?: string;
  }): void => {
    runtimeSvc.telemetry.recordSpan({
      traceId: trace.traceId,
      spanId: trace.spanId,
      operation: `chat.stream.${backend}`,
      backend,
      tenantId: principal.tenantId,
      spanKind: "SERVER",
      status: opts.status,
      stopReason: opts.stopReason,
      ttftMs: firstTokenMs !== undefined ? Math.max(0, firstTokenMs - runStartMs) : undefined,
      durationMs: Math.max(1, Date.now() - runStartMs),
      costMicroUsd: observedCostMicroUsd,
      cacheHitRatio: observedCacheHitRatio,
    });
  };

  if (backend === "agui_external") {
    const extUrlRaw = (process.env.AGUI_EXTERNAL_URL ?? "").trim();
    if (!extUrlRaw) {
      runtimeSvc.eventLog.append({
        runId,
        sessionId: session.sessionId,
        backend,
        type: "run_error",
        payload: {
          finishReason: "error",
          errorCode: "AGUI_EXTERNAL_NOT_CONFIGURED",
          message: "未配置 AGUI_EXTERNAL_URL；请在环境变量中指定外部 AG-UI 1.0 服务端点。",
        },
        revision: activeRun.revision,
        traceparent: trace.traceparent,
        tenantId: principal.tenantId,
        ownerId: principal.userId,
      });
      recordRunTelemetrySpan({ status: "ERROR", stopReason: "error" });
      runtimeSvc.finishActiveRun(runId);
    } else {
      void (async () => {
        let assistantText = "";
        let failed = false;
        try {
          const safeExtUrl = validateExternalAguiUrl(extUrlRaw);
          const upstream = await fetch(safeExtUrl, {
            method: "POST",
            headers: {
              ...buildBackendAuthHeaders(backend, principal, trace.traceparent),
              "Content-Type": "application/json",
            },
            body: JSON.stringify({ input, sessionId: session.sessionId }),
            redirect: "error",
            signal: AbortSignal.any([activeRun.controller.signal, AbortSignal.timeout(30_000)]),
          });
          if (!upstream.ok) {
            throw new Error(`External AG-UI returned HTTP ${upstream.status}`);
          }
          const data = (await upstream.json()) as Record<string, unknown>;
          runtimeSvc.eventLog.append({
            runId,
            sessionId: session.sessionId,
            backend,
            type: "run_started",
            payload: { backend, traceId: trace.traceId },
            revision: activeRun.revision,
            traceparent: trace.traceparent,
            tenantId: principal.tenantId,
            ownerId: principal.userId,
          });
          assistantText =
            typeof data.answer === "string" ? data.answer : JSON.stringify(data, null, 2);
          firstTokenMs = Date.now();
          runtimeSvc.eventLog.append({
            runId,
            sessionId: session.sessionId,
            backend,
            type: "text_delta",
            payload: {
              partId: `txt_${runId}`,
              delta: assistantText,
            },
            revision: activeRun.revision,
            traceparent: trace.traceparent,
            tenantId: principal.tenantId,
            ownerId: principal.userId,
          });
          runtimeSvc.eventLog.append({
            runId,
            sessionId: session.sessionId,
            backend,
            type: "run_completed",
            payload: { finishReason: "stop" },
            revision: activeRun.revision,
            traceparent: trace.traceparent,
            tenantId: principal.tenantId,
            ownerId: principal.userId,
          });
          persistAssistantMessage(assistantText);
        } catch (err) {
          failed = true;
          if (!activeRun.controller.signal.aborted) {
            runtimeSvc.eventLog.append({
              runId,
              sessionId: session.sessionId,
              backend,
              type: "run_error",
              payload: {
                finishReason: "error",
                errorCode: "UPSTREAM_UNREACHABLE",
                message: `外部 AG-UI 服务不可达（${err instanceof Error ? err.message : "connection refused"}）。`,
              },
              revision: activeRun.revision,
              traceparent: trace.traceparent,
              tenantId: principal.tenantId,
              ownerId: principal.userId,
            });
          }
        } finally {
          recordRunTelemetrySpan({
            status: failed ? "ERROR" : "UNSET",
            stopReason: failed ? "error" : "stop",
          });
          runtimeSvc.finishActiveRun(runId);
        }
      })();
    }
  } else {
    // Live bridge to sibling backend (:8000 / :8020 / :8010 / :8090 / :8095 / :8030 / :8040)
    void (async () => {
      let accumulatedText = "";
      let assistantPersisted = false;
      let pausedForApproval = false;
      let spanStatus: "UNSET" | "OK" | "ERROR" = "UNSET";
      let spanStopReason = "stop";
      try {
        const startReq = buildNormalizedStartRequest({
          backend,
          input,
          sessionId: session.sessionId,
          tenantId: principal.tenantId,
          principalId: principal.userId,
          mode,
        });
        const headers = {
          ...buildBackendAuthHeaders(backend, principal, trace.traceparent),
          "Content-Type": "application/json",
        };
        const startTimeoutMs = startReq.twoStepStream ? 30_000 : 120_000;
        const upstream = await fetch(startReq.url, {
          method: startReq.method,
          headers,
          body: JSON.stringify(startReq.body),
          redirect: "error",
          signal: AbortSignal.any([activeRun.controller.signal, AbortSignal.timeout(startTimeoutMs)]),
        });
        if (!upstream.ok) {
          throw new Error(`Upstream ${backend} returned HTTP ${upstream.status}`);
        }

        const consumeSseStream = async (body: ReadableStream<Uint8Array>): Promise<void> => {
          const reader = body.getReader();
          const decoder = new TextDecoder();
          let buf = "";
          let curEvent = "message";

          const processLine = (ln: string): void => {
            const trimmed = ln.trimEnd();
            if (trimmed === "") {
              // Reset SSE event name per SSE spec on every blank frame delimiter
              curEvent = "message";
              return;
            }
            if (trimmed.startsWith("id:")) {
              const evId = trimmed.slice(3).trim();
              if (evId) {
                runtimeSvc.setActiveRunLastRemoteEventId(runId, evId);
              }
              return;
            }
            if (trimmed.startsWith("event:")) {
              curEvent = trimmed.slice(6).trim() || "message";
              return;
            }
            if (trimmed.startsWith("data:")) {
              const payloadStr = trimmed.slice(5).trim();
              if (!payloadStr || payloadStr === "[DONE]") return;
              let rawJson: Record<string, unknown>;
              try {
                const parsedJson = JSON.parse(payloadStr) as unknown;
                if (!parsedJson || typeof parsedJson !== "object" || Array.isArray(parsedJson)) {
                  return;
                }
                rawJson = parsedJson as Record<string, unknown>;
              } catch {
                // Safely ignore malformed SSE JSON frame without crashing stream
                return;
              }
              if (typeof rawJson.seq === "number" && Number.isFinite(rawJson.seq)) {
                runtimeSvc.setActiveRunLastRemoteEventId(runId, String(rawJson.seq));
              }
              if (!activeRun.remoteRunId) {
                const frameRunId =
                  typeof rawJson.run_id === "string" && rawJson.run_id.trim()
                    ? rawJson.run_id.trim()
                    : typeof rawJson.session_id === "string" && rawJson.session_id.trim()
                      ? rawJson.session_id.trim()
                      : rawJson.payload &&
                          typeof rawJson.payload === "object" &&
                          !Array.isArray(rawJson.payload) &&
                          typeof (rawJson.payload as Record<string, unknown>).run_id === "string" &&
                          String((rawJson.payload as Record<string, unknown>).run_id).trim()
                        ? String((rawJson.payload as Record<string, unknown>).run_id).trim()
                        : undefined;
                if (frameRunId) {
                  runtimeSvc.setActiveRunRemoteId(runId, frameRunId);
                }
              }

              const norm = normalizeBackendSseFrame({
                backend,
                eventName: curEvent,
                rawData: rawJson,
              });

              if (norm.type === "text_delta" && typeof norm.payload.delta === "string") {
                if (firstTokenMs === undefined && norm.payload.delta.length > 0) {
                  firstTokenMs = Date.now();
                }
                accumulatedText += norm.payload.delta;
              }

              if (norm.type === "run_error") {
                spanStatus = "ERROR";
                spanStopReason = "error";
              } else if (norm.type === "run_completed") {
                if (typeof norm.payload.finishReason === "string") {
                  spanStopReason = norm.payload.finishReason;
                }
                const exactCost = norm.payload.cost_usd_exact ?? norm.payload.costUsdExact;
                if (typeof exactCost === "string" && exactCost.trim()) {
                  try {
                    observedCostMicroUsd = parseFractionOrDecimalToMicroUsd(exactCost.trim()).toString();
                  } catch {
                    // Ignore malformed cost string
                  }
                }
              } else if (norm.type === "usage_updated" && norm.payload.usage && typeof norm.payload.usage === "object") {
                const u = norm.payload.usage as Record<string, unknown>;
                if (typeof u.costMicroUsd === "string" && /^\d+$/.test(u.costMicroUsd)) {
                  observedCostMicroUsd = u.costMicroUsd;
                }
                if (typeof u.cacheHitRatio === "number" && Number.isFinite(u.cacheHitRatio)) {
                  observedCacheHitRatio = u.cacheHitRatio;
                }
              }

              if (norm.type === "approval_required") {
                const nestedPayload =
                  norm.payload.payload &&
                  typeof norm.payload.payload === "object" &&
                  !Array.isArray(norm.payload.payload)
                    ? (norm.payload.payload as Record<string, unknown>)
                    : undefined;
                const readOptionalStr = (
                  ...keys: string[]
                ): string | undefined => {
                  for (const source of [norm.payload, nestedPayload]) {
                    if (!source) continue;
                    for (const key of keys) {
                      const val = source[key];
                      if (typeof val === "string" && val.trim().length > 0) {
                        return val.trim();
                      }
                    }
                  }
                  return undefined;
                };
                const readOptionalRecord = (
                  ...keys: string[]
                ): Record<string, unknown> | undefined => {
                  for (const source of [norm.payload, nestedPayload]) {
                    if (!source) continue;
                    for (const key of keys) {
                      const val = source[key];
                      if (val && typeof val === "object" && !Array.isArray(val)) {
                        return val as Record<string, unknown>;
                      }
                    }
                  }
                  return undefined;
                };
                const explicitTicketId = readOptionalStr("ticket_id", "ticketId");
                // Console-P1-5: When MeowHub emits a pre-approval tool_approval_request frame
                // without a real mhapr_* ticket_id, do NOT fabricate a ghost apr_<uuid> approval card!
                if (backend === "meowhub" && !explicitTicketId) {
                  runtimeSvc.eventLog.append({
                    runId,
                    sessionId: session.sessionId,
                    backend,
                    type: "state_delta",
                    payload: {
                      originalEvent: "tool_approval_request_pending",
                      toolName: readOptionalStr("tool_name", "toolName") ?? "high_risk_action",
                      summary:
                        readOptionalStr("summary", "reason") ??
                        "Awaiting authoritative MeowHub approval ticket...",
                    },
                    revision: activeRun.revision,
                    traceparent: trace.traceparent,
                    tenantId: principal.tenantId,
                    ownerId: principal.userId,
                  });
                  return;
                }
                pausedForApproval = true;
                spanStopReason = "approval-pending";
                const rawTicketId =
                  explicitTicketId ??
                  `apr_${randomUUID().replace(/-/g, "").slice(0, 12)}`;

                let ticketView = runtimeSvc.approvals.getTicket(rawTicketId, principal.tenantId);
                if (!ticketView) {
                  const toolName =
                    readOptionalStr("tool_name", "toolName") ?? "high_risk_action";
                  const rawArgs =
                    readOptionalRecord("args", "proposed_args", "arguments") ?? {};
                  const riskTierRaw = readOptionalStr("risk_tier", "riskTier") ?? "";
                  const riskTier =
                    riskTierRaw === "L0_READ" ||
                    riskTierRaw === "L1_REVERSIBLE_WRITE" ||
                    riskTierRaw === "L2_HIGH_RISK_WRITE" ||
                    riskTierRaw === "L3_CRITICAL_RESTRICTED"
                      ? riskTierRaw
                      : "L2_HIGH_RISK_WRITE";
                  const planHash = readOptionalStr("plan_hash", "planHash");
                  const remoteHmacChallenge = readOptionalStr(
                    "hmac_challenge",
                    "hmacChallenge",
                  );
                  const remoteHmacSignature = readOptionalStr(
                    "hmac_signature",
                    "hmacSignature",
                  );
                  const remoteToolCallId = readOptionalStr("tool_call_id", "toolCallId");
                  const remoteInputDigest = readOptionalStr("input_digest", "inputDigest");
                  const remoteActionDigest = readOptionalStr("action_digest", "actionDigest");
                  const remoteTenantId = readOptionalStr(
                    "tenant_id",
                    "tenantId",
                    "org_id",
                    "orgId",
                  );
                  const remotePolicyVersion = readOptionalStr(
                    "policy_version",
                    "policyVersion",
                  );
                  const summary =
                    readOptionalStr("summary", "reason") ??
                    `Upstream ${backend} requested approval for '${toolName}'`;
                  const targetResourceId =
                    readOptionalStr("target_resource_id", "targetResourceId") ??
                    `${backend}:${activeRun.remoteRunId ?? runId}`;
                  const rawExpectedVer =
                    norm.payload.expected_version ?? nestedPayload?.expected_version;

                  ticketView = runtimeSvc.approvals.createTicket({
                    ticketId: rawTicketId,
                    runId,
                    sessionId: session.sessionId,
                    backend,
                    tenantId: principal.tenantId,
                    requesterId: principal.userId,
                    actionType: `${backend}_hitl_approval`,
                    toolName,
                    targetResourceId,
                    riskTier,
                    rawSummary: summary,
                    blastRadiusSummary: `${backend} tool execution (${toolName})`,
                    rawProposedArgs: rawArgs,
                    expectedVersion:
                      typeof rawExpectedVer === "number" &&
                      Number.isInteger(rawExpectedVer) &&
                      rawExpectedVer >= 0
                        ? rawExpectedVer
                        : 1,
                    policyVersion: runtimeSvc.getOpsSnapshot(principal.tenantId).activePolicyVersion,
                    planHash,
                    remoteHmacChallenge,
                    remoteHmacSignature,
                    remoteToolCallId,
                    remoteInputDigest,
                    remoteActionDigest,
                    remoteTenantId,
                    remotePolicyVersion,
                  });
                }

                // Emit ONLY the redacted `ApprovalTicketView` (zero raw upstream HMAC/secrets/PII!)
                runtimeSvc.eventLog.append({
                  runId,
                  sessionId: session.sessionId,
                  backend,
                  type: "approval_required",
                  payload: { ticket: ticketView },
                  revision: activeRun.revision,
                  traceparent: trace.traceparent,
                  tenantId: principal.tenantId,
                  ownerId: principal.userId,
                });
                return;
              }

              runtimeSvc.eventLog.append({
                runId,
                sessionId: session.sessionId,
                backend,
                type: norm.type,
                payload: norm.payload,
                revision: activeRun.revision,
                traceparent: trace.traceparent,
                tenantId: principal.tenantId,
                ownerId: principal.userId,
              });

              if (norm.type === "run_completed" && !assistantPersisted) {
                persistAssistantMessage(accumulatedText);
                assistantPersisted = true;
              }
            }
          };

          try {
            while (true) {
              const { value, done } = await reader.read();
              if (done) break;
              buf += decoder.decode(value, { stream: true });
              const lines = buf.split("\n");
              buf = lines.pop() ?? "";
              for (const ln of lines) {
                processLine(ln);
              }
            }
            // Console-P2-7: Flush TextDecoder and process any trailing non-empty line on EOF!
            buf += decoder.decode();
            if (buf.length > 0) {
              for (const trailingLine of buf.split("\n")) {
                processLine(trailingLine);
              }
              buf = "";
            }
          } finally {
            reader.releaseLock();
          }
        };

        const contentType = upstream.headers.get("content-type") ?? "";
        if (contentType.includes("text/event-stream") && upstream.body) {
          const headerRunId = upstream.headers.get("x-meow-run-id")?.trim();
          if (headerRunId) {
            runtimeSvc.setActiveRunRemoteId(runId, headerRunId);
          }
          await consumeSseStream(upstream.body);
          const isPausedApproval =
            pausedForApproval ||
            runtimeSvc.eventLog.replayAfter(runId, 0).some((e) => e.type === "approval_required");
          // W1-09: NEVER fabricate run_completed if SSE stream ended prematurely without a terminal event!
          if (
            !runtimeSvc.eventLog.isTerminal(runId) &&
            !isPausedApproval &&
            !activeRun.controller.signal.aborted
          ) {
            spanStatus = "ERROR";
            spanStopReason = "error";
            runtimeSvc.eventLog.append({
              runId,
              sessionId: session.sessionId,
              backend,
              type: "run_error",
              payload: {
                finishReason: "error",
                errorCode: "STREAM_INTERRUPTED_PREMATURELY",
                message: `上游 ${backend} SSE 流在未收到终态事件前断开连接。`,
              },
              revision: activeRun.revision,
              traceparent: trace.traceparent,
              tenantId: principal.tenantId,
              ownerId: principal.userId,
            });
          }
        } else {
          const data = (await upstream.json()) as Record<string, unknown>;
          const remoteId =
            typeof data.run_id === "string"
              ? data.run_id
              : typeof data.session_id === "string"
                ? data.session_id
                : undefined;
          if (remoteId) {
            runtimeSvc.setActiveRunRemoteId(runId, remoteId);
          }

          // W1-09: Execute true Step-2 SSE subscription for twoStepStream backends (MeowFlow/Harness/Voice/Hub)!
          if (startReq.twoStepStream && remoteId) {
            const explicitStream =
              typeof data.stream_url === "string" ? data.stream_url : undefined;
            // P0-4: Strict same-origin / relative-path SSRF guard on upstream stream_url!
            const streamUrl = buildNormalizedStreamUrl(backend, remoteId, explicitStream);
            const streamRes = await fetch(streamUrl, {
              method: "GET",
              headers: {
                ...buildBackendAuthHeaders(backend, principal, trace.traceparent),
                Accept: "text/event-stream",
              },
              redirect: "error",
              signal: AbortSignal.any([activeRun.controller.signal, AbortSignal.timeout(120_000)]),
            });
            if (!streamRes.ok || !streamRes.body) {
              throw new Error(`Two-step stream ${streamUrl} failed with HTTP ${streamRes.status}`);
            }
            await consumeSseStream(streamRes.body);
            // If backend is paused awaiting HITL approval, do NOT emit premature stream error!
            const replayedEvents = runtimeSvc.eventLog.replayAfter(runId, 0);
            const isPausedApproval =
              pausedForApproval ||
              data.status === "interrupted" ||
              replayedEvents.some((e) => e.type === "approval_required");
            pausedForApproval = isPausedApproval;
            if (
              !runtimeSvc.eventLog.isTerminal(runId) &&
              !isPausedApproval &&
              !activeRun.controller.signal.aborted
            ) {
              const hasContentFrame = replayedEvents.some(
                (e) => e.type === "text_delta" || e.type === "state_delta",
              );
              const isExpectedSessionReplayClose =
                backend === "meowhub" || (backend === "meowvoice" && streamUrl.includes("once=true"));
              if (isExpectedSessionReplayClose && hasContentFrame) {
                runtimeSvc.eventLog.append({
                  runId,
                  sessionId: session.sessionId,
                  backend,
                  type: "run_completed",
                  payload: { finishReason: "stop", reason: "session_turn_replay_complete" },
                  revision: activeRun.revision,
                  traceparent: trace.traceparent,
                  tenantId: principal.tenantId,
                  ownerId: principal.userId,
                });
                if (!assistantPersisted) {
                  persistAssistantMessage(accumulatedText);
                  assistantPersisted = true;
                }
              } else {
                spanStatus = "ERROR";
                spanStopReason = "error";
                runtimeSvc.eventLog.append({
                  runId,
                  sessionId: session.sessionId,
                  backend,
                  type: "run_error",
                  payload: {
                    finishReason: "error",
                    errorCode: "STREAM_INTERRUPTED_PREMATURELY",
                    message: `两步流 ${backend} (${remoteId}) 未返回终态事件即关闭。`,
                  },
                  revision: activeRun.revision,
                  traceparent: trace.traceparent,
                  tenantId: principal.tenantId,
                  ownerId: principal.userId,
                });
              }
            }
          } else {
            runtimeSvc.eventLog.append({
              runId,
              sessionId: session.sessionId,
              backend,
              type: "run_started",
              payload: { backend, traceId: trace.traceId },
              revision: activeRun.revision,
              traceparent: trace.traceparent,
              tenantId: principal.tenantId,
              ownerId: principal.userId,
            });
            if (Array.isArray(data.citations) && data.citations.length > 0) {
              runtimeSvc.eventLog.append({
                runId,
                sessionId: session.sessionId,
                backend,
                type: "citation_ready",
                payload: { citations: data.citations },
                revision: activeRun.revision,
                traceparent: trace.traceparent,
                tenantId: principal.tenantId,
                ownerId: principal.userId,
              });
            }
            const answerText =
              typeof data.answer === "string"
                ? data.answer
                : "```json\n" + JSON.stringify(data, null, 2) + "\n```";
            if (answerText.length > 0 && firstTokenMs === undefined) {
              firstTokenMs = Date.now();
            }
            accumulatedText += answerText;
            runtimeSvc.eventLog.append({
              runId,
              sessionId: session.sessionId,
              backend,
              type: "text_delta",
              payload: { partId: `txt_${runId}`, delta: answerText },
              revision: activeRun.revision,
              traceparent: trace.traceparent,
              tenantId: principal.tenantId,
              ownerId: principal.userId,
            });
            const refused = data.refused === true;
            const refusalReason =
              typeof data.refusal_reason === "string" && data.refusal_reason.trim()
                ? data.refusal_reason.trim()
                : undefined;
            const verificationWarnings = Array.isArray(data.verification_warnings)
              ? data.verification_warnings.filter((w): w is string => typeof w === "string" && w.trim().length > 0)
              : [];
            const needsHumanVerification = data.needs_human_verification === true;
            const exactCost = data.cost_usd_exact ?? data.costUsdExact;
            if (typeof exactCost === "string" && exactCost.trim()) {
              try {
                observedCostMicroUsd = parseFractionOrDecimalToMicroUsd(exactCost.trim()).toString();
              } catch {
                // Ignore malformed cost string
              }
            }
            runtimeSvc.eventLog.append({
              runId,
              sessionId: session.sessionId,
              backend,
              type: "run_completed",
              payload: {
                finishReason: refused ? "content-filter" : "stop",
                ...(refused ? { refused: true, refusalReason, reason: refusalReason } : {}),
                ...(needsHumanVerification ? { needsHumanVerification: true } : {}),
                ...(verificationWarnings.length > 0 ? { verificationWarnings } : {}),
              },
              revision: activeRun.revision,
              traceparent: trace.traceparent,
              tenantId: principal.tenantId,
              ownerId: principal.userId,
            });
            if (!assistantPersisted) {
              persistAssistantMessage(accumulatedText);
              assistantPersisted = true;
            }
          }
        }
      } catch (err) {
        spanStatus = "ERROR";
        spanStopReason = "error";
        if (!activeRun.controller.signal.aborted) {
          const errMessage = err instanceof Error ? err.message : "connection refused";
          const isSsrf = errMessage.startsWith("SSRF_BLOCKED:");
          runtimeSvc.eventLog.append({
            runId,
            sessionId: session.sessionId,
            backend,
            type: "run_error",
            payload: {
              finishReason: "error",
              errorCode: isSsrf ? "SSRF_BLOCKED" : "UPSTREAM_UNREACHABLE",
              message: isSsrf
                ? `安全拦截：${errMessage}`
                : `${backend} 后端暂未启动或不可达（${errMessage}）；请先启动对应后端服务。`,
            },
            revision: activeRun.revision,
            traceparent: trace.traceparent,
            tenantId: principal.tenantId,
            ownerId: principal.userId,
          });
        }
      } finally {
        // Record OTel GenAI SERVER span (streaming UNSET does not false-alert per Ch15 Trap 2)
        recordRunTelemetrySpan({
          status: spanStatus,
          stopReason: activeRun.controller.signal.aborted ? "user-stop" : spanStopReason,
        });
        // Persist completed assistant text if not yet persisted, and clean up activeRuns on terminal runs!
        if (!assistantPersisted && runtimeSvc.eventLog.isTerminal(runId) && accumulatedText.trim()) {
          persistAssistantMessage(accumulatedText);
        }
        if (
          runtimeSvc.eventLog.isTerminal(runId) ||
          activeRun.controller.signal.aborted ||
          !pausedForApproval
        ) {
          runtimeSvc.finishActiveRun(runId);
        }
      }
    })();
  }

  const res = NextResponse.json(
    {
      runId,
      sessionId: session.sessionId,
      backend,
      traceId: trace.traceId,
      traceparent: trace.traceparent,
      streamUrl: `/api/stream/runs/${runId}`,
    },
    { status: 202 },
  );
  res.headers.set("traceparent", trace.traceparent);
  if (newlyIssuedCookie) {
    attachSessionCookies(res, newlyIssuedCookie, principal.csrfToken);
  }
  return res;
}
