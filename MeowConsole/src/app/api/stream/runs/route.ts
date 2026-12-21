import { randomUUID } from "node:crypto";
import { NextRequest, NextResponse } from "next/server";
import { StartRunRequestSchema } from "@/shared/protocol";
import {
  buildBackendAuthHeaders,
  resolvePrincipalFromRequest,
  SESSION_COOKIE_NAME,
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

export async function POST(req: NextRequest): Promise<NextResponse> {
  const { principal, newlyIssuedCookie } = resolvePrincipalFromRequest(req);
  const sec = verifyMutationSecurity(req, principal);
  if (!sec.ok) {
    return NextResponse.json({ error: sec.error }, { status: sec.status });
  }

  const runtimeSvc = getConsoleRuntime();
  const ops = runtimeSvc.getOpsSnapshot();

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
    backend,
  });

  if (backend === "agui_external") {
    const extUrl = process.env.AGUI_EXTERNAL_URL;
    if (!extUrl) {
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
      });
    } else {
      void (async () => {
        try {
          const upstream = await fetch(extUrl, {
            method: "POST",
            headers: {
              ...buildBackendAuthHeaders(backend, principal, trace.traceparent),
              "Content-Type": "application/json",
            },
            body: JSON.stringify({ input, sessionId: session.sessionId }),
            signal: activeRun.controller.signal,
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
          });
          runtimeSvc.eventLog.append({
            runId,
            sessionId: session.sessionId,
            backend,
            type: "text_delta",
            payload: {
              partId: `txt_${runId}`,
              delta: typeof data.answer === "string" ? data.answer : JSON.stringify(data, null, 2),
            },
            revision: activeRun.revision,
            traceparent: trace.traceparent,
          });
          runtimeSvc.eventLog.append({
            runId,
            sessionId: session.sessionId,
            backend,
            type: "run_completed",
            payload: { finishReason: "stop" },
            revision: activeRun.revision,
            traceparent: trace.traceparent,
          });
        } catch (err) {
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
            });
          }
        }
      })();
    }
  } else {
    // Live bridge to sibling backend (:8000 / :8020 / :8010 / :8090 / :8095 / :8030 / :8040)
    void (async () => {
      try {
        const startReq = buildNormalizedStartRequest({
          backend,
          input,
          sessionId: session.sessionId,
          mode,
        });
        const headers = {
          ...buildBackendAuthHeaders(backend, principal, trace.traceparent),
          "Content-Type": "application/json",
        };
        const upstream = await fetch(startReq.url, {
          method: startReq.method,
          headers,
          body: JSON.stringify(startReq.body),
          signal: activeRun.controller.signal,
        });
        if (!upstream.ok) {
          throw new Error(`Upstream ${backend} returned HTTP ${upstream.status}`);
        }
        const consumeSseStream = async (body: ReadableStream<Uint8Array>): Promise<void> => {
          const reader = body.getReader();
          const decoder = new TextDecoder();
          let buf = "";
          let curEvent = "message";
          while (true) {
            const { value, done } = await reader.read();
            if (done) break;
            buf += decoder.decode(value, { stream: true });
            const lines = buf.split("\n");
            buf = lines.pop() ?? "";
            for (const ln of lines) {
              const trimmed = ln.trimEnd();
              if (trimmed.startsWith("event:")) curEvent = trimmed.slice(6).trim();
              if (trimmed.startsWith("data:")) {
                const payloadStr = trimmed.slice(5).trim();
                if (!payloadStr || payloadStr === "[DONE]") continue;
                const rawJson = JSON.parse(payloadStr) as Record<string, unknown>;
                const norm = normalizeBackendSseFrame({ backend, eventName: curEvent, rawData: rawJson });
                runtimeSvc.eventLog.append({
                  runId,
                  sessionId: session.sessionId,
                  backend,
                  type: norm.type,
                  payload: norm.payload,
                  revision: activeRun.revision,
                  traceparent: trace.traceparent,
                });
              }
            }
          }
        };

        const contentType = upstream.headers.get("content-type") ?? "";
        if (contentType.includes("text/event-stream") && upstream.body) {
          await consumeSseStream(upstream.body);
          const isPausedApproval = runtimeSvc.eventLog
            .replayAfter(runId, 0)
            .some((e) => e.type === "approval_required");
          // W1-09: NEVER fabricate run_completed if SSE stream ended prematurely without a terminal event!
          if (!runtimeSvc.eventLog.isTerminal(runId) && !isPausedApproval && !activeRun.controller.signal.aborted) {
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
            activeRun.remoteRunId = remoteId;
          }

          // W1-09: Execute true Step-2 SSE subscription for twoStepStream backends (MeowFlow/Harness/Voice/Hub)!
          if (startReq.twoStepStream && remoteId) {
            const explicitStream =
              typeof data.stream_url === "string" ? data.stream_url : undefined;
            const streamUrl = buildNormalizedStreamUrl(backend, remoteId, explicitStream);
            const streamRes = await fetch(streamUrl, {
              method: "GET",
              headers: {
                ...buildBackendAuthHeaders(backend, principal, trace.traceparent),
                Accept: "text/event-stream",
              },
              signal: activeRun.controller.signal,
            });
            if (!streamRes.ok || !streamRes.body) {
              throw new Error(`Two-step stream ${streamUrl} failed with HTTP ${streamRes.status}`);
            }
            await consumeSseStream(streamRes.body);
            // If backend is paused awaiting HITL approval, do NOT emit premature stream error!
            const isPausedApproval =
              data.status === "interrupted" ||
              runtimeSvc.eventLog
                .replayAfter(runId, 0)
                .some((e) => e.type === "approval_required");
            if (!runtimeSvc.eventLog.isTerminal(runId) && !isPausedApproval && !activeRun.controller.signal.aborted) {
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
              });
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
            });
            const answerText =
              typeof data.answer === "string"
                ? data.answer
                : "```json\n" + JSON.stringify(data, null, 2) + "\n```";
            runtimeSvc.eventLog.append({
              runId,
              sessionId: session.sessionId,
              backend,
              type: "text_delta",
              payload: { partId: `txt_${runId}`, delta: answerText },
              revision: activeRun.revision,
              traceparent: trace.traceparent,
            });
            runtimeSvc.eventLog.append({
              runId,
              sessionId: session.sessionId,
              backend,
              type: "run_completed",
              payload: { finishReason: "stop" },
              revision: activeRun.revision,
              traceparent: trace.traceparent,
            });
          }
        }
      } catch (err) {
        if (!activeRun.controller.signal.aborted) {
          runtimeSvc.eventLog.append({
            runId,
            sessionId: session.sessionId,
            backend,
            type: "run_error",
            payload: {
              finishReason: "error",
              errorCode: "UPSTREAM_UNREACHABLE",
              message: `${backend} 后端暂未启动或不可达（${err instanceof Error ? err.message : "connection refused"}）；请先启动对应后端服务。`,
            },
            revision: activeRun.revision,
            traceparent: trace.traceparent,
          });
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
    res.cookies.set(SESSION_COOKIE_NAME, newlyIssuedCookie, {
      httpOnly: true,
      sameSite: "lax",
      path: "/",
    });
  }
  return res;
}
