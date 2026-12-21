import { afterEach, describe, expect, it, vi } from "vitest";
import { NextRequest } from "next/server";
import { POST as startRunPost } from "@/app/api/stream/runs/route";
import { POST as resumeApprovalPost } from "@/app/api/approvals/[ticketId]/resume/route";
import { POST as opsControlPost } from "@/app/api/ops/control/route";
import { createSignedSessionToken, SESSION_COOKIE_NAME } from "@/server/auth/session";
import { getConsoleRuntime } from "@/server/runtime";

function sseStreamFromChunks(chunks: string[]): ReadableStream<Uint8Array> {
  const enc = new TextEncoder();
  return new ReadableStream<Uint8Array>({
    start(controller) {
      for (const c of chunks) {
        controller.enqueue(enc.encode(c));
      }
      controller.close();
    },
  });
}

function makeSignedRequest(
  url: string,
  body: Record<string, unknown>,
  persona: "engineer" | "approver" | "admin",
): NextRequest {
  const { token, principal } = createSignedSessionToken(persona);
  return new NextRequest(url, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      origin: "http://localhost:3000",
      "x-csrf-token": principal.csrfToken,
      cookie: `${SESSION_COOKIE_NAME}=${token}`,
    },
    body: JSON.stringify(body),
  });
}

async function waitForEvents(runId: string, predicate: (events: ReturnType<ReturnType<typeof getConsoleRuntime>["eventLog"]["replayAfter"]>) => boolean) {
  const rt = getConsoleRuntime();
  for (let i = 0; i < 40; i++) {
    const evs = rt.eventLog.replayAfter(runId, 0);
    if (predicate(evs)) return evs;
    await new Promise((r) => setTimeout(r, 15));
  }
  return rt.eventLog.replayAfter(runId, 0);
}

describe("Wave 1: Real Two-Step SSE, Premature EOF Guard, HITL Backend Resume & Kill-Switch Broadcast", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    const rt = getConsoleRuntime();
    rt.setKillSwitch("normal", "");
    rt.setQuotaHardExceeded(false);
  });

  it("W1-09a: executes true Step-2 SSE subscription for twoStepStream backends (MeowFlow)", async () => {
    const calls: Array<{ url: string; method: string }> = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      const method = init?.method ?? "GET";
      calls.push({ url, method });

      if (url.endsWith("/v1/runs") && method === "POST") {
        return new Response(
          JSON.stringify({ run_id: "flow_remote_77", status: "running" }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.endsWith("/v1/runs/flow_remote_77/stream") && method === "GET") {
        const sse = sseStreamFromChunks([
          `event: token_delta\ndata: ${JSON.stringify({ seq: 1, run_id: "flow_remote_77", event_type: "token_delta", payload: { delta: "step-2 live chunk" } })}\n\n`,
          `event: completed\ndata: ${JSON.stringify({ seq: 2, run_id: "flow_remote_77", event_type: "completed", payload: { finishReason: "stop" } })}\n\n`,
        ]);
        return new Response(sse, {
          status: 200,
          headers: { "Content-Type": "text/event-stream; charset=utf-8" },
        });
      }
      return new Response("unexpected", { status: 404 });
    });

    const req = makeSignedRequest(
      "http://localhost:3000/api/stream/runs",
      { backend: "meowflow", input: "Execute workflow" },
      "engineer",
    );
    const res = await startRunPost(req);
    expect(res.status).toBe(202);
    const body = (await res.json()) as { runId: string };

    const events = await waitForEvents(body.runId, (evs) => evs.some((e) => e.type === "run_completed"));
    expect(calls.map((c) => `${c.method} ${c.url}`)).toEqual([
      "POST http://127.0.0.1:8010/v1/runs",
      "GET http://127.0.0.1:8010/v1/runs/flow_remote_77/stream",
    ]);
    const textEvents = events.filter((e) => e.type === "text_delta");
    expect(textEvents).toHaveLength(1);
    expect(textEvents[0]?.payload.delta).toBe("step-2 live chunk");
    expect(events.some((e) => e.type === "run_completed")).toBe(true);
    expect(getConsoleRuntime().getActiveRun(body.runId, "tenant_default")?.remoteRunId).toBe("flow_remote_77");
  });

  it("W1-09b: emits run_error(STREAM_INTERRUPTED_PREMATURELY) instead of fake run_completed on truncated SSE", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async () => {
      const truncatedSse = sseStreamFromChunks([
        `event: token_delta\ndata: ${JSON.stringify({ delta: "partial answer before drop" })}\n\n`,
      ]);
      return new Response(truncatedSse, {
        status: 200,
        headers: { "Content-Type": "text/event-stream; charset=utf-8" },
      });
    });

    const req = makeSignedRequest(
      "http://localhost:3000/api/stream/runs",
      { backend: "meowrag", input: "Query docs" },
      "engineer",
    );
    const res = await startRunPost(req);
    expect(res.status).toBe(202);
    const body = (await res.json()) as { runId: string };

    const events = await waitForEvents(body.runId, (evs) => evs.some((e) => e.type === "run_error"));
    expect(events.some((e) => e.type === "run_completed")).toBe(false);
    const errEv = events.find((e) => e.type === "run_error");
    expect(errEv?.payload.errorCode).toBe("STREAM_INTERRUPTED_PREMATURELY");
  });

  it("W1-10a: dispatches approval resume to ticket's real backend and engages EMILIA on upstream 500", async () => {
    const rt = getConsoleRuntime();
    const voiceTicket = rt.approvals.createTicket({
      runId: "voice_sess_9",
      sessionId: "sess_v9",
      backend: "meowvoice",
      tenantId: "tenant_default",
      requesterId: "eng_lin",
      actionType: "voice_tool_commit",
      toolName: "confirm_order",
      targetResourceId: "order_9",
      riskTier: "L2_HIGH_RISK_WRITE",
      rawSummary: "Approve voice tool action",
      blastRadiusSummary: "Single order commit",
      rawProposedArgs: { order_id: "order_9" },
      expectedVersion: 1,
      policyVersion: rt.getOpsSnapshot().activePolicyVersion,
    });

    const dispatched: Array<{ url: string; body: Record<string, unknown> }> = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      dispatched.push({ url, body: JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown> });
      if (url.includes(":8030/v1/sessions/voice_sess_9/approve")) {
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }
      return new Response("upstream failure", { status: 500 });
    });

    const okReq = makeSignedRequest(
      `http://localhost:3000/api/approvals/${voiceTicket.ticketId}/resume`,
      {
        decision: "approve",
        hmacChallenge: voiceTicket.hmacChallenge,
        reason: "Verified by independent approver",
      },
      "approver",
    );
    const okRes = await resumeApprovalPost(okReq, {
      params: Promise.resolve({ ticketId: voiceTicket.ticketId }),
    });
    expect(okRes.status).toBe(200);
    const okJson = (await okRes.json()) as { backendDispatch: { ok: boolean; backend: string; url: string } };
    expect(okJson.backendDispatch.ok).toBe(true);
    expect(okJson.backendDispatch.backend).toBe("meowvoice");
    expect(okJson.backendDispatch.url).toBe("http://127.0.0.1:8030/v1/sessions/voice_sess_9/approve");
    expect(dispatched).toHaveLength(1);
    const resolvedEv = rt.eventLog.replayAfter("voice_sess_9", 0).find((e) => e.type === "approval_resolved");
    expect(resolvedEv?.backend).toBe("meowvoice");

    // Now verify upstream 500 triggers HTTP 502 + EMILIA INDETERMINATE_RECONCILE_REQUIRED
    const flowTicket = rt.approvals.createTicket({
      runId: "flow_run_err",
      sessionId: "sess_f1",
      backend: "meowflow",
      tenantId: "tenant_default",
      requesterId: "eng_lin",
      actionType: "graph_resume",
      toolName: "deploy_release",
      targetResourceId: "rel_1",
      riskTier: "L2_HIGH_RISK_WRITE",
      rawSummary: "Approve release resume",
      blastRadiusSummary: "Single workflow",
      rawProposedArgs: { release: "v1" },
      expectedVersion: 1,
      policyVersion: rt.getOpsSnapshot().activePolicyVersion,
    });
    const failReq = makeSignedRequest(
      `http://localhost:3000/api/approvals/${flowTicket.ticketId}/resume`,
      {
        decision: "approve",
        hmacChallenge: flowTicket.hmacChallenge,
        reason: "Attempting resume",
      },
      "approver",
    );
    const failRes = await resumeApprovalPost(failReq, {
      params: Promise.resolve({ ticketId: flowTicket.ticketId }),
    });
    expect(failRes.status).toBe(502);
    const failJson = (await failRes.json()) as { code: string; ticket: { status: string } };
    expect(failJson.code).toBe("BACKEND_RESUME_FAILED");
    expect(failJson.ticket.status).toBe("INDETERMINATE_RECONCILE_REQUIRED");
    expect(rt.approvals.getTicket(flowTicket.ticketId, "tenant_default")?.status).toBe(
      "INDETERMINATE_RECONCILE_REQUIRED",
    );
  });

  it("W1-10b: broadcasts kill switch across all 7 sibling backends and reports per-service ack", async () => {
    const urls: string[] = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      urls.push(url);
      // Simulate 1 backend failing to verify partial-failure honesty
      if (url.includes(":8095/")) {
        return new Response("service unavailable", { status: 503 });
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    });

    const req = makeSignedRequest(
      "http://localhost:3000/api/ops/control",
      { action: "set_kill_switch", level: "global_kill", reason: "Emergency drill" },
      "admin",
    );
    const res = await opsControlPost(req);
    expect(res.status).toBe(200);
    const json = (await res.json()) as {
      ok: boolean;
      allBackendsAcked: boolean;
      backendBroadcast: Array<{ kind: string; ok: boolean; status: number }>;
    };
    expect(json.ok).toBe(true);
    expect(json.backendBroadcast).toHaveLength(7);
    expect(urls.every((u) => u.endsWith("/v1/admin/kill-switch"))).toBe(true);
    expect(json.allBackendsAcked).toBe(false);
    expect(json.backendBroadcast.find((b) => b.kind === "meowgate")?.ok).toBe(false);
    expect(json.backendBroadcast.filter((b) => b.ok)).toHaveLength(6);
  });
});
