import { afterEach, describe, expect, it, vi } from "vitest";
import { NextRequest } from "next/server";
import { POST as startRunPost } from "@/app/api/stream/runs/route";
import { POST as abortRunPost } from "@/app/api/runs/[runId]/abort/route";
import { POST as steerRunPost } from "@/app/api/runs/[runId]/steer/route";
import { POST as resumeApprovalPost } from "@/app/api/approvals/[ticketId]/resume/route";
import { POST as opsControlPost } from "@/app/api/ops/control/route";
import { createSignedSessionToken, SESSION_COOKIE_NAME } from "@/server/auth/session";
import {
  computeVoiceActionDigest,
  DEFAULT_MEOWHUB_HITL_HMAC_SECRET,
  DEFAULT_MEOWVOICE_HITL_HMAC_SECRET,
  signApprovalHmacArray,
  verifyHmacUiChallenge,
} from "@/server/crypto/receipts";
import { sha256CanonicalHex } from "@/server/crypto/jcs";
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
    expect(getConsoleRuntime().getRunMetadata(body.runId, "tenant_default")?.remoteRunId).toBe(
      "flow_remote_77",
    );
    // Allow microtask `finally` cleanup to finish and verify activeRuns has zero leaked entries
    await new Promise((r) => setTimeout(r, 20));
    expect(getConsoleRuntime().getActiveRun(body.runId, "tenant_default")).toBeNull();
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

  it("J3: settles MeowHub replay SSE cleanly, registers upstream approval_required tickets, and forwards abort/steer", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      const method = init?.method ?? "GET";

      if (url.endsWith(":8040/v1/sessions") && method === "POST") {
        return new Response(
          JSON.stringify({ run_id: "mhs_live_1", stream_url: "/v1/sessions/mhs_live_1/stream" }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.endsWith(":8040/v1/sessions/mhs_live_1/stream") && method === "GET") {
        const sse = sseStreamFromChunks([
          `event: run_started\ndata: ${JSON.stringify({ seq: 1, run_id: "mhs_live_1", event_type: "run_started", payload: { harness: "claude-code" } })}\n\n`,
          `event: text_delta\ndata: ${JSON.stringify({ seq: 2, run_id: "mhs_live_1", event_type: "text_delta", payload: { content: "hub replay answer" } })}\n\n`,
        ]);
        return new Response(sse, {
          status: 200,
          headers: { "Content-Type": "text/event-stream; charset=utf-8" },
        });
      }
      if (url.endsWith(":8030/v1/sessions") && method === "POST") {
        return new Response(
          JSON.stringify({ run_id: "vs_hitl_1", stream_url: "/v1/sessions/vs_hitl_1/stream" }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.endsWith(":8030/v1/sessions/vs_hitl_1/stream?once=true") && method === "GET") {
        const sse = sseStreamFromChunks([
          `event: approval_required\ndata: ${JSON.stringify({ seq: 1, session_id: "vs_hitl_1", event_type: "approval_required", payload: { ticket_id: "tkt_voice_88", tool_name: "submit_l2_action", args: { amount: 500 } } })}\n\n`,
        ]);
        return new Response(sse, {
          status: 200,
          headers: { "Content-Type": "text/event-stream; charset=utf-8" },
        });
      }
      return new Response("unexpected", { status: 404 });
    });

    // 1. MeowHub history replay closes cleanly as `run_completed` instead of STREAM_INTERRUPTED_PREMATURELY
    const hubReq = makeSignedRequest(
      "http://localhost:3000/api/stream/runs",
      { backend: "meowhub", input: "Inspect repo" },
      "engineer",
    );
    const hubRes = await startRunPost(hubReq);
    expect(hubRes.status).toBe(202);
    const hubBody = (await hubRes.json()) as { runId: string };
    const hubEvents = await waitForEvents(hubBody.runId, (evs) =>
      evs.some((e) => e.type === "run_completed" || e.type === "run_error"),
    );
    expect(hubEvents.some((e) => e.type === "run_completed")).toBe(true);
    expect(hubEvents.some((e) => e.type === "run_error")).toBe(false);
    expect(hubEvents.find((e) => e.type === "text_delta")?.payload.delta).toBe("hub replay answer");

    // 2. Upstream `approval_required` SSE registers ticket in ConsoleRuntime approvals for `/api/approvals`
    const voiceReq = makeSignedRequest(
      "http://localhost:3000/api/stream/runs",
      { backend: "meowvoice", input: "Execute L2 voice action" },
      "engineer",
    );
    const voiceRes = await startRunPost(voiceReq);
    expect(voiceRes.status).toBe(202);
    const voiceBody = (await voiceRes.json()) as { runId: string };
    await waitForEvents(voiceBody.runId, (evs) => evs.some((e) => e.type === "approval_required"));
    const registeredTicket = getConsoleRuntime().approvals.getTicket("tkt_voice_88", "tenant_default");
    expect(registeredTicket).not.toBeNull();
    expect(registeredTicket?.backend).toBe("meowvoice");
    expect(registeredTicket?.toolName).toBe("submit_l2_action");

    // 3. Abort & Steer best-effort forward when remoteRunId is set, and never fail local action if remote fails
    const forwarded: string[] = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      forwarded.push(url);
      if (url.includes("/steer")) {
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }
      throw new Error("ECONNREFUSED");
    });

    const steerReq = makeSignedRequest(
      `http://localhost:3000/api/runs/${voiceBody.runId}/steer`,
      { instruction: "Be concise" },
      "engineer",
    );
    const steerRes = await steerRunPost(steerReq, {
      params: Promise.resolve({ runId: voiceBody.runId }),
    });
    expect(steerRes.status).toBe(200);
    const steerJson = (await steerRes.json()) as { ok: boolean; remoteForwarded: boolean };
    expect(steerJson.ok).toBe(true);
    expect(steerJson.remoteForwarded).toBe(true);

    const abortReq = makeSignedRequest(
      `http://localhost:3000/api/runs/${voiceBody.runId}/abort`,
      {},
      "engineer",
    );
    const abortRes = await abortRunPost(abortReq, {
      params: Promise.resolve({ runId: voiceBody.runId }),
    });
    expect(abortRes.status).toBe(200);
    const abortJson = (await abortRes.json()) as { aborted: boolean; remoteForwarded: boolean };
    expect(abortJson.aborted).toBe(true);
    expect(abortJson.remoteForwarded).toBe(false);
    expect(forwarded).toEqual([
      "http://127.0.0.1:8030/v1/sessions/vs_hitl_1/steer",
      "http://127.0.0.1:8030/v1/sessions/vs_hitl_1/abort",
    ]);
  });

  it("N1-4: mints cryptographically verifiable MeowVoice hmac_challenge & MeowHub hmac_signature when SSE omits raw secrets", async () => {
    const voiceArgs = { utterance: "approve action", tenant_id: "tenant_default" };
    const voiceActionDigest = computeVoiceActionDigest("submit_l2_action", voiceArgs);
    const voicePlanHash = sha256CanonicalHex({
      session_id: "vs_n14_1",
      tool_call_id: "tc_voice_n14",
      action_digest: voiceActionDigest,
    });
    const hubArgs = { release: "v1.0.0" };
    const hubInputDigest = sha256CanonicalHex(hubArgs);
    const hubActionDigest = computeVoiceActionDigest("deploy_prod_release", hubArgs);
    const hubPlanHash = sha256CanonicalHex({
      session_id: "mhs_n14_1",
      tool_call_id: "tc_hub_n14",
      action_digest: hubActionDigest,
      assignment_version: 1,
    });

    const approveCalls: Array<{ url: string; body: Record<string, unknown> }> = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      const method = init?.method ?? "GET";

      if (url.endsWith(":8030/v1/sessions") && method === "POST") {
        return new Response(
          JSON.stringify({ run_id: "vs_n14_1", stream_url: "/v1/sessions/vs_n14_1/stream" }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.endsWith(":8030/v1/sessions/vs_n14_1/stream?once=true") && method === "GET") {
        // Realistic MeowVoice SSE: does NOT leak `hmac_challenge` over SSE!
        const sse = sseStreamFromChunks([
          `event: approval_required\ndata: ${JSON.stringify({
            seq: 1,
            session_id: "vs_n14_1",
            event_type: "approval_required",
            payload: {
              ticket_id: "tkt_voice_n14",
              tool_name: "submit_l2_action",
              plan_hash: voicePlanHash,
              action_digest: voiceActionDigest,
              args: voiceArgs,
            },
          })}\n\n`,
        ]);
        return new Response(sse, {
          status: 200,
          headers: { "Content-Type": "text/event-stream; charset=utf-8" },
        });
      }
      if (url.endsWith(":8040/v1/sessions") && method === "POST") {
        return new Response(
          JSON.stringify({ run_id: "mhs_n14_1", stream_url: "/v1/sessions/mhs_n14_1/stream" }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.endsWith(":8040/v1/sessions/mhs_n14_1/stream") && method === "GET") {
        // Realistic MeowHub SSE: does NOT leak `hmac_signature` over SSE!
        const sse = sseStreamFromChunks([
          `event: approval_required\ndata: ${JSON.stringify({
            seq: 1,
            run_id: "mhs_n14_1",
            event_type: "approval_required",
            payload: {
              ticket_id: "tkt_hub_n14",
              tool_call_id: "tc_hub_n14",
              tool_name: "deploy_prod_release",
              input_digest: hubInputDigest,
              action_digest: hubActionDigest,
              plan_hash: hubPlanHash,
              args: hubArgs,
            },
          })}\n\n`,
        ]);
        return new Response(sse, {
          status: 200,
          headers: { "Content-Type": "text/event-stream; charset=utf-8" },
        });
      }
      if (url.includes("/approve") && method === "POST") {
        approveCalls.push({
          url,
          body: JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>,
        });
        return new Response(JSON.stringify({ ok: true, status: "approved" }), { status: 200 });
      }
      return new Response("unexpected", { status: 404 });
    });

    // 1. Trigger MeowVoice SSE approval_required & resume
    const voiceStartRes = await startRunPost(
      makeSignedRequest(
        "http://localhost:3000/api/stream/runs",
        { backend: "meowvoice", input: "Trigger L2 approval" },
        "engineer",
      ),
    );
    const voiceStartBody = (await voiceStartRes.json()) as { runId: string };
    await waitForEvents(voiceStartBody.runId, (evs) =>
      evs.some((e) => e.type === "approval_required"),
    );
    const voiceTicket = getConsoleRuntime().approvals.getTicket("tkt_voice_n14", "tenant_default");
    expect(voiceTicket).not.toBeNull();
    expect("remoteHmacChallenge" in (voiceTicket ?? {})).toBe(false);

    const voiceResumeRes = await resumeApprovalPost(
      makeSignedRequest(
        "http://localhost:3000/api/approvals/tkt_voice_n14/resume",
        {
          decision: "approve",
          hmacChallenge: voiceTicket!.hmacChallenge,
          expectedPlanHash: voiceTicket!.planHash,
          reason: "approved",
        },
        "approver",
      ),
      { params: Promise.resolve({ ticketId: "tkt_voice_n14" }) },
    );
    expect(voiceResumeRes.status).toBe(200);

    // 2. Trigger MeowHub SSE approval_required & resume
    const hubStartRes = await startRunPost(
      makeSignedRequest(
        "http://localhost:3000/api/stream/runs",
        { backend: "meowhub", input: "Deploy prod release" },
        "engineer",
      ),
    );
    const hubStartBody = (await hubStartRes.json()) as { runId: string };
    await waitForEvents(hubStartBody.runId, (evs) =>
      evs.some((e) => e.type === "approval_required"),
    );
    const hubTicket = getConsoleRuntime().approvals.getTicket("tkt_hub_n14", "tenant_default");
    expect(hubTicket).not.toBeNull();
    expect("remoteHmacSignature" in (hubTicket ?? {})).toBe(false);

    const hubResumeRes = await resumeApprovalPost(
      makeSignedRequest(
        "http://localhost:3000/api/approvals/tkt_hub_n14/resume",
        {
          decision: "approve",
          hmacChallenge: hubTicket!.hmacChallenge,
          expectedPlanHash: hubTicket!.planHash,
          reason: "approved",
        },
        "approver",
      ),
      { params: Promise.resolve({ ticketId: "tkt_hub_n14" }) },
    );
    expect(hubResumeRes.status).toBe(200);

    expect(approveCalls).toHaveLength(2);
    // Verify MeowVoice challenge validates against real MeowVoice digest & aligned HITL secret (NO 403 CONFUSED_DEPUTY_DIGEST_MISMATCH!)
    const voiceCall = approveCalls[0]!;
    expect(voiceCall.url).toBe("http://127.0.0.1:8030/v1/sessions/vs_n14_1/approve");
    expect(voiceCall.body.ticket_id).toBe("tkt_voice_n14");
    expect(voiceCall.body.decision).toBe("approved");
    expect(voiceCall.body.expected_plan_hash).toBe(voicePlanHash);
    const voiceVerify = verifyHmacUiChallenge(
      String(voiceCall.body.hmac_challenge ?? ""),
      DEFAULT_MEOWVOICE_HITL_HMAC_SECRET,
      {
        ticketId: "tkt_voice_n14",
        tenantId: "tenant_default",
        actionDigest: voiceActionDigest,
        expectedVersion: 1,
        policyVersion: "v1",
      },
    );
    expect(voiceVerify.ok).toBe(true);

    // Verify MeowHub signature matches real MeowHub injective JSON-array HMAC with dedicated MEOWHUB_HITL_HMAC_SECRET!
    const hubCall = approveCalls[1]!;
    expect(hubCall.url).toBe("http://127.0.0.1:8040/v1/sessions/mhs_n14_1/approve");
    expect(hubCall.body.ticket_id).toBe("tkt_hub_n14");
    expect(hubCall.body.decision).toBe("approved");
    const expectedHubSig = signApprovalHmacArray({
      hmacSecret: DEFAULT_MEOWHUB_HITL_HMAC_SECRET,
      approvalId: "tkt_hub_n14",
      toolCallId: "tc_hub_n14",
      toolName: "deploy_prod_release",
      inputDigest: hubInputDigest,
      planHash: hubPlanHash,
    });
    expect(hubCall.body.hmac_signature).toBe(expectedHubSig);
  });
});
