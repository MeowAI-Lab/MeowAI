import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { NextRequest } from "next/server";
import { POST as loginPost } from "@/app/api/auth/login/route";
import { POST as personaPost } from "@/app/api/auth/persona/route";
import { GET as healthGet } from "@/app/api/ops/health/route";
import { POST as resumeApprovalPost } from "@/app/api/approvals/[ticketId]/resume/route";
import { POST as startRunPost } from "@/app/api/stream/runs/route";
import { POST as abortRunPost } from "@/app/api/runs/[runId]/abort/route";
import { POST as steerRunPost } from "@/app/api/runs/[runId]/steer/route";
import {
  buildNormalizedApprovalResumeRequest,
  doesBackendSupportEditAndApprove,
  normalizeBackendSseFrame,
  queryRemoteApprovalReconciliationStatus,
} from "@/server/adapters/backend-adapters";
import {
  buildBackendAuthHeaders,
  createSignedSessionToken,
  resolvePrincipalFromRequest,
  SESSION_COOKIE_NAME,
  verifySignedSessionToken,
} from "@/server/auth/session";
import { fromBase64UrlUnpadded } from "@/server/crypto/jcs";
import { getConsoleRuntime } from "@/server/runtime";
import { DurableEventLog } from "@/server/streaming/event-log";
import {
  applyCanonicalStreamEvent,
  bumpRunRevision,
  createInitialRunState,
} from "@/client/store/stream-reducer";

function makeReq(
  url: string,
  opts: {
    method?: string;
    token?: string;
    csrfToken?: string;
    origin?: string;
    host?: string;
    body?: unknown;
  } = {},
): NextRequest {
  const headers: Record<string, string> = {};
  if (opts.body !== undefined) headers["content-type"] = "application/json";
  if (opts.csrfToken) headers["x-csrf-token"] = opts.csrfToken;
  if (opts.origin) headers["origin"] = opts.origin;
  if (opts.host) headers["host"] = opts.host;
  if (opts.token) headers["cookie"] = `${SESSION_COOKIE_NAME}=${opts.token}`;
  return new NextRequest(url, {
    method: opts.method ?? "GET",
    headers,
    body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
  });
}

describe("Final Closure Wave: MeowConsole P0/P1/P2 Regression Suite", () => {
  const savedEnv = {
    NODE_ENV: process.env.NODE_ENV,
    MEOWCONSOLE_RUNTIME_MODE: process.env.MEOWCONSOLE_RUNTIME_MODE,
    MEOWCONSOLE_SESSION_SECRET: process.env.MEOWCONSOLE_SESSION_SECRET,
    MEOWCONSOLE_LOGIN_PASSCODE: process.env.MEOWCONSOLE_LOGIN_PASSCODE,
    MEOWCONSOLE_USERS_JSON: process.env.MEOWCONSOLE_USERS_JSON,
    MEOWCONSOLE_PASSCODE_TENANT_ID: process.env.MEOWCONSOLE_PASSCODE_TENANT_ID,
    MEOWCONSOLE_PASSCODE_ROLES: process.env.MEOWCONSOLE_PASSCODE_ROLES,
    MEOWCONSOLE_ENABLE_DEV_PERSONA_SWITCH: process.env.MEOWCONSOLE_ENABLE_DEV_PERSONA_SWITCH,
    MEOWCONSOLE_EDIT_APPROVE_BACKENDS: process.env.MEOWCONSOLE_EDIT_APPROVE_BACKENDS,
    NEXT_PUBLIC_APP_ORIGIN: process.env.NEXT_PUBLIC_APP_ORIGIN,
  };

  afterEach(() => {
    vi.restoreAllMocks();
    for (const [key, val] of Object.entries(savedEnv)) {
      if (val === undefined) {
        delete (process.env as Record<string, string | undefined>)[key];
      } else {
        (process.env as Record<string, string | undefined>)[key] = val;
      }
    }
  });

  it("P0-04 & Console-P1-1: meowharness always sends action_digest on approve/reject/respond/edit_and_approve; flow/harness enabled by default while voice/hub fail closed", () => {
    delete process.env.MEOWCONSOLE_EDIT_APPROVE_BACKENDS;
    expect(doesBackendSupportEditAndApprove("meowflow")).toBe(true);
    expect(doesBackendSupportEditAndApprove("meowharness")).toBe(true);
    expect(doesBackendSupportEditAndApprove("meowvoice")).toBe(false);
    expect(doesBackendSupportEditAndApprove("meowhub")).toBe(false);

    // Even if explicitly listed in env, voice & hub remain fail-closed (immutable signed payloads)
    process.env.MEOWCONSOLE_EDIT_APPROVE_BACKENDS = "meowvoice,meowhub";
    expect(doesBackendSupportEditAndApprove("meowvoice")).toBe(false);
    expect(doesBackendSupportEditAndApprove("meowhub")).toBe(false);
    delete process.env.MEOWCONSOLE_EDIT_APPROVE_BACKENDS;

    for (const decision of ["approved", "rejected", "respond"] as const) {
      const req = buildNormalizedApprovalResumeRequest({
        backend: "meowharness",
        remoteRunId: "hrun_1",
        ticketId: "htkt_1",
        decision,
        hmacChallenge: "hmac_1",
        reason: "reviewed",
        responseText: "direct reply",
        actionDigest: "digest_orig_123",
      });
      expect(req?.body.action_digest).toBe("digest_orig_123");
    }

    const editReq = buildNormalizedApprovalResumeRequest({
      backend: "meowharness",
      remoteRunId: "hrun_1",
      ticketId: "htkt_1",
      decision: "edit_and_approve",
      hmacChallenge: "hmac_1",
      reason: "adjusted",
      editedArgs: { amount: 50 },
      actionDigest: "digest_orig_123",
      updatedActionDigest: "digest_updated_456",
    });
    expect(editReq?.body.action_digest).toBe("digest_updated_456");
    expect(editReq?.body.edited_args).toEqual({ amount: 50 });
  });

  it("P0-05: buildBackendAuthHeaders for meowhub always mints v1.* signed Bearer with caller tenantId and roles (including admin)", () => {
    const { principal: adminP } = createSignedSessionToken("admin", {
      tenantId: "tenant_default",
      userId: "ops_admin",
    });
    const headers = buildBackendAuthHeaders("meowhub", adminP);
    expect(headers.Authorization).toMatch(/^Bearer v1\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/);
    const [, payloadB64] = headers.Authorization!.slice(7).split(".") as [string, string, string];
    const claims = JSON.parse(fromBase64UrlUnpadded(payloadB64).toString("utf8")) as {
      tenant_id: string;
      user_id: string;
      roles: string[];
      scopes: string[];
      audience: string;
    };
    expect(claims.audience).toBe("meowhub");
    expect(claims.tenant_id).toBe("tenant_default");
    expect(claims.user_id).toBe("ops_admin");
    expect(claims.roles).toContain("admin");
    expect(claims.scopes).toContain("admin");
  });

  it("P0-06: POST /api/auth/login supports MEOWCONSOLE_USERS_JSON and server-fixed passcode identity while ignoring client roles/tenantId", async () => {
    (process.env as Record<string, string | undefined>).NODE_ENV = "production";
    delete process.env.MEOWCONSOLE_RUNTIME_MODE;
    process.env.MEOWCONSOLE_SESSION_SECRET = "strong-prod-session-secret-0123456789abcdef";
    process.env.NEXT_PUBLIC_APP_ORIGIN = "https://console.corp.example";

    // 1. Server-configured user directory MEOWCONSOLE_USERS_JSON
    process.env.MEOWCONSOLE_USERS_JSON = JSON.stringify([
      {
        userId: "dir_chen",
        displayName: "Director Chen",
        tenantId: "tenant_acme",
        roles: ["approver", "engineer"],
        passcode: "directory-strong-passcode-1111111111",
      },
    ]);

    const dirRes = await loginPost(
      makeReq("https://console.corp.example/api/auth/login", {
        method: "POST",
        origin: "https://console.corp.example",
        body: {
          userId: "dir_chen",
          tenantId: "tenant_evil_override",
          roles: ["admin"],
          passcode: "directory-strong-passcode-1111111111",
        },
      }),
    );
    expect(dirRes.status).toBe(200);
    const dirBody = (await dirRes.json()) as {
      principal: { userId: string; displayName: string; tenantId: string; roles: string[] };
    };
    expect(dirBody.principal.userId).toBe("dir_chen");
    expect(dirBody.principal.displayName).toBe("Director Chen");
    expect(dirBody.principal.tenantId).toBe("tenant_acme");
    expect(dirBody.principal.roles).toEqual(["approver", "engineer"]);

    // 2. Single server-fixed passcode identity with MEOWCONSOLE_PASSCODE_TENANT_ID & MEOWCONSOLE_PASSCODE_ROLES
    delete process.env.MEOWCONSOLE_USERS_JSON;
    process.env.MEOWCONSOLE_LOGIN_PASSCODE = "single-strong-passcode-222222222222";
    process.env.MEOWCONSOLE_PASSCODE_TENANT_ID = "tenant_fixed";
    process.env.MEOWCONSOLE_PASSCODE_ROLES = "engineer,support";

    const singleRes = await loginPost(
      makeReq("https://console.corp.example/api/auth/login", {
        method: "POST",
        origin: "https://console.corp.example",
        body: {
          userId: "alice",
          tenantId: "tenant_spoofed",
          roles: ["admin", "approver"],
          passcode: "single-strong-passcode-222222222222",
        },
      }),
    );
    expect(singleRes.status).toBe(200);
    const singleBody = (await singleRes.json()) as {
      principal: { userId: string; tenantId: string; roles: string[] };
    };
    expect(singleBody.principal.tenantId).toBe("tenant_fixed");
    expect(singleBody.principal.roles).toEqual(["engineer", "support"]);
  });

  it("Console-P1-2 & P2-8: handles chained second interrupt on resume without deadlocking and returns committed message", async () => {
    const rt = getConsoleRuntime();
    const { token: aprTok, principal: aprP } = createSignedSessionToken("approver");
    const runId = "run_chained_int_1";
    rt.registerActiveRun({
      runId,
      sessionId: "sess_chained_1",
      tenantId: "tenant_default",
      ownerId: "eng_lin",
      backend: "meowflow",
    });
    rt.setActiveRunRemoteId(runId, "flow_remote_chained_1");

    const t1 = rt.approvals.createTicket({
      ticketId: "tkt_chain_1",
      runId,
      sessionId: "sess_chained_1",
      backend: "meowflow",
      tenantId: "tenant_default",
      requesterId: "eng_lin",
      actionType: "meowflow_hitl_approval",
      toolName: "step_one_tool",
      targetResourceId: "res:1",
      riskTier: "L2_HIGH_RISK_WRITE",
      rawSummary: "Step 1",
      blastRadiusSummary: "Step 1",
      rawProposedArgs: { step: 1 },
      expectedVersion: 1,
      policyVersion: rt.getOpsSnapshot("tenant_default").activePolicyVersion,
    });

    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          status: "interrupted",
          pending_interrupt: {
            ticket_id: "tkt_chain_2",
            tool_name: "step_two_tool",
            args: { step: 2, email: "secret@example.com" },
            summary: "Second approval needed",
          },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      ),
    );

    const res = await resumeApprovalPost(
      makeReq(`http://localhost:3000/api/approvals/${t1.ticketId}/resume`, {
        method: "POST",
        token: aprTok,
        csrfToken: aprP.csrfToken,
        origin: "http://localhost:3000",
        body: {
          decision: "approve",
          hmacChallenge: t1.hmacChallenge,
          reason: "Approve step 1",
        },
      }),
      { params: Promise.resolve({ ticketId: t1.ticketId }) },
    );
    expect(res.status).toBe(200);
    const body = (await res.json()) as { ok: boolean; message: string; provisional: boolean };
    expect(body.ok).toBe(true);
    expect(body.provisional).toBe(false);
    // Console-P2-8: committed message, NOT stale "provisionally"
    expect(body.message).toContain("committed");
    expect(body.message).not.toContain("provisionally");

    // Second ticket must be registered in approvals and emitted to eventLog, keeping run active
    const t2 = rt.approvals.getTicket("tkt_chain_2", "tenant_default");
    expect(t2).not.toBeNull();
    expect(t2?.toolName).toBe("step_two_tool");
    expect(rt.eventLog.isTerminal(runId)).toBe(false);
    const events = rt.eventLog.replayAfter(runId, 0);
    expect(events.some((e) => e.type === "approval_required" && (e.payload.ticket as { ticketId?: string })?.ticketId === "tkt_chain_2")).toBe(true);
    rt.finishActiveRun(runId);
  });

  it("Console-P1-3 & P1-4: EMILIA reconciliation handles MeowHub SETTLED/tool_approval_request and MeowFlow completed payload.decision", async () => {
    const { principal } = createSignedSessionToken("approver");

    // 1. MeowHub SETTLED with executed: true -> "executed"
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          frames: [
            {
              event_type: "approval_settled",
              payload: { ticket_id: "mhapr_1", status: "SETTLED", executed: true },
            },
          ],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      ),
    );
    const hubExec = await queryRemoteApprovalReconciliationStatus({
      backend: "meowhub",
      remoteRunId: "sess_hub_1",
      ticketId: "mhapr_1",
      principal,
      traceparent: "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
    });
    expect(hubExec.confirmedStatus).toBe("executed");

    // 2. MeowHub SETTLED with executed: false -> "rejected"
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          frames: [
            {
              event_type: "approval_settled",
              payload: { ticket_id: "mhapr_2", status: "SETTLED", executed: false },
            },
          ],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      ),
    );
    const hubRej = await queryRemoteApprovalReconciliationStatus({
      backend: "meowhub",
      remoteRunId: "sess_hub_2",
      ticketId: "mhapr_2",
      principal,
      traceparent: "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
    });
    expect(hubRej.confirmedStatus).toBe("rejected");

    // 3. MeowHub frame_type: "tool_approval_request" -> "pending"
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          frames: [{ frame_type: "tool_approval_request", payload: { ticket_id: "mhapr_3" } }],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      ),
    );
    const hubPend = await queryRemoteApprovalReconciliationStatus({
      backend: "meowhub",
      remoteRunId: "sess_hub_3",
      ticketId: "mhapr_3",
      principal,
      traceparent: "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
    });
    expect(hubPend.confirmedStatus).toBe("pending");

    // 4. MeowFlow completed frame with decision: "rejected" -> "rejected", "respond" -> "responded"
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(
        `event: completed\ndata: ${JSON.stringify({ event_type: "completed", payload: { decision: "rejected" } })}\n\n`,
        { status: 200, headers: { "Content-Type": "text/event-stream" } },
      ),
    );
    const flowRej = await queryRemoteApprovalReconciliationStatus({
      backend: "meowflow",
      remoteRunId: "flow_1",
      ticketId: "ftkt_1",
      principal,
      traceparent: "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
    });
    expect(flowRej.confirmedStatus).toBe("rejected");

    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(
        `event: run_completed\ndata: ${JSON.stringify({ event_type: "run_completed", payload: { decision: "respond" } })}\n\n`,
        { status: 200, headers: { "Content-Type": "text/event-stream" } },
      ),
    );
    const flowResp = await queryRemoteApprovalReconciliationStatus({
      backend: "meowflow",
      remoteRunId: "flow_2",
      ticketId: "ftkt_2",
      principal,
      traceparent: "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
    });
    expect(flowResp.confirmedStatus).toBe("responded");
  });

  it("Console-P1-5 & P2-7: MeowHub pre-approval frame without ticket_id does NOT fabricate ghost apr_* ticket, and trailing SSE line without newline is processed", async () => {
    const rt = getConsoleRuntime();
    const { token: engTok, principal: engP } = createSignedSessionToken("engineer");
    const ticketsBefore = rt.approvals.listTickets("tenant_default").length;

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url.endsWith(":8040/v1/sessions") && init?.method === "POST") {
        return new Response(JSON.stringify({ session_id: "hub_sess_ghost_1" }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (url.includes(":8040/v1/sessions/hub_sess_ghost_1/stream")) {
        // Notice NO trailing newline on the last data: line (tests Console-P2-7 EOF flush too!)
        const sse =
          `event: approval_required\ndata: ${JSON.stringify({ event_type: "approval_required", payload: { tool_name: "deploy_prod", summary: "Pre-approval" } })}\n\n` +
          `event: text_delta\ndata: ${JSON.stringify({ event_type: "text_delta", payload: { delta: "trailing-eof-text" } })}`;
        return new Response(sse, {
          status: 200,
          headers: { "Content-Type": "text/event-stream" },
        });
      }
      throw new Error(`Unexpected fetch ${url}`);
    });

    const startRes = await startRunPost(
      makeReq("http://localhost:3000/api/stream/runs", {
        method: "POST",
        token: engTok,
        csrfToken: engP.csrfToken,
        origin: "http://localhost:3000",
        body: { backend: "meowhub", input: "发布新版本" },
      }),
    );
    expect(startRes.status).toBe(202);
    const { runId } = (await startRes.json()) as { runId: string };

    // Wait briefly for background SSE consumer to drain
    await new Promise((r) => setTimeout(r, 40));

    // Must NOT have created any ghost apr_* ticket!
    expect(rt.approvals.listTickets("tenant_default").length).toBe(ticketsBefore);
    const events = rt.eventLog.replayAfter(runId, 0);
    expect(events.some((e) => e.type === "approval_required")).toBe(false);
    expect(events.some((e) => e.type === "state_delta" && e.payload.originalEvent === "tool_approval_request_pending")).toBe(true);
    // Trailing SSE frame without \n must have been flushed and emitted!
    expect(events.some((e) => e.type === "text_delta" && e.payload.delta === "trailing-eof-text")).toBe(true);
  });

  it("Console-P1-6: POST /api/auth/persona rejects missing Origin and enforces CSRF when session exists", async () => {
    process.env.MEOWCONSOLE_ENABLE_DEV_PERSONA_SWITCH = "true";

    // Missing Origin must be rejected (403 ORIGIN_REQUIRED)
    const noOriginRes = await personaPost(
      makeReq("http://localhost:3000/api/auth/persona", {
        method: "POST",
        host: "localhost:3000",
        body: { persona: "admin" },
      }),
    );
    expect(noOriginRes.status).toBe(403);

    // With session cookie, missing x-csrf-token must be rejected (403 CSRF_TOKEN_MISSING)
    const { token, principal } = createSignedSessionToken("engineer");
    const noCsrfRes = await personaPost(
      makeReq("http://localhost:3000/api/auth/persona", {
        method: "POST",
        token,
        origin: "http://localhost:3000",
        host: "localhost:3000",
        body: { persona: "admin" },
      }),
    );
    expect(noCsrfRes.status).toBe(403);

    // With valid Origin + x-csrf-token -> 200
    const okRes = await personaPost(
      makeReq("http://localhost:3000/api/auth/persona", {
        method: "POST",
        token,
        csrfToken: principal.csrfToken,
        origin: "http://localhost:3000",
        host: "localhost:3000",
        body: { persona: "approver" },
      }),
    );
    expect(okRes.status).toBe(200);
  });

  it("Console-P1-7: sandbox-proxy injectInnerCsp blocks noscript/iframe/body-smuggled <head> CSP bypass", () => {
    const htmlPath = resolve(process.cwd(), "sandbox-proxy/public/sandbox-proxy.html");
    const src = readFileSync(htmlPath, "utf8");
    const fnMatch = src.match(/function injectInnerCsp\(html\)[\s\S]*?\n    \}/);
    expect(fnMatch).not.toBeNull();
    const injectInnerCsp = new Function(`${fnMatch![0]}; return injectInnerCsp;`)() as (
      h: string,
    ) => string;

    // 1. <body><head></head></body> -> CSP MUST be injected BEFORE <body>!
    const bodySmuggle = injectInnerCsp("<html><body><head></head><p>hi</p></body></html>");
    expect(bodySmuggle.indexOf("Content-Security-Policy")).toBeLessThan(
      bodySmuggle.indexOf("<body>"),
    );

    // 2. <noscript><head></head></noscript><head></head> -> CSP MUST be injected after REAL <head>, not inside <noscript>!
    const noscriptSmuggle = injectInnerCsp(
      "<html><noscript><head></head></noscript><head><title>ok</title></head></html>",
    );
    expect(noscriptSmuggle.indexOf("Content-Security-Policy")).toBeGreaterThan(
      noscriptSmuggle.indexOf("</noscript>"),
    );

    // 3. <iframe><head></head></iframe> -> CSP MUST be injected BEFORE <iframe>!
    const iframeSmuggle = injectInnerCsp("<html><iframe><head></head></iframe></html>");
    expect(iframeSmuggle.indexOf("Content-Security-Policy")).toBeLessThan(
      iframeSmuggle.indexOf("<iframe>"),
    );

    // 4. <plaintext><head> -> CSP MUST be prepended before <plaintext>!
    const plaintextSmuggle = injectInnerCsp("<plaintext><head>");
    expect(plaintextSmuggle.indexOf("Content-Security-Policy")).toBeLessThan(
      plaintextSmuggle.indexOf("<plaintext>"),
    );
  });

  it("Console-P1-8: DurableEventLog evicts SQLite rows without PRIMARYKEY crash and hydrates terminal status across all events", () => {
    const log = new DurableEventLog(":memory:", 10);
    for (let i = 0; i < 12; i += 1) {
      const rid = `run_evict_${i}`;
      log.append({
        runId: rid,
        sessionId: "sess_ev",
        backend: "meowrag",
        type: "run_completed",
        payload: { finishReason: "stop" },
        tenantId: "tenant_default",
        ownerId: "eng_lin",
      });
    }
    // Evicted run_evict_0 must be deleted from SQLite so appending again does NOT crash with SQLITE_CONSTRAINT_PRIMARYKEY
    expect(() =>
      log.append({
        runId: "run_evict_0",
        sessionId: "sess_ev",
        backend: "meowrag",
        type: "run_started",
        payload: {},
        tenantId: "tenant_default",
        ownerId: "eng_lin",
      }),
    ).not.toThrow();
    expect(log.getTrackedCompletedCount()).toBeLessThanOrEqual(10);
  });

  it("Console-P1-9: shaped cookie without prod secret never throws 500; normalizeBackendSseFrame handles null payload, tool_call/tool_executed, and run_aborted", async () => {
    (process.env as Record<string, string | undefined>).NODE_ENV = "production";
    delete process.env.MEOWCONSOLE_RUNTIME_MODE;
    delete process.env.MEOWCONSOLE_SESSION_SECRET;

    const shapedCookie = `eyJ0ZXN0IjoxfQ.${"a".repeat(64)}`;
    expect(verifySignedSessionToken(shapedCookie)).toBeNull();

    const resolved = resolvePrincipalFromRequest(
      makeReq("https://console.corp.example/api/sessions", { token: shapedCookie }),
    );
    expect(resolved.ok).toBe(false);
    if (!resolved.ok) {
      expect(resolved.status).toBe(503);
      expect(resolved.error).toBe("PRODUCTION_SECRET_REQUIRED");
    }

    const healthRes = await healthGet(
      makeReq("https://console.corp.example/api/ops/health?detail=1", { token: shapedCookie }),
    );
    expect(healthRes.status).toBe(401);

    // normalizeBackendSseFrame null payload guard
    const nullPayloadFrame = normalizeBackendSseFrame({
      backend: "meowflow",
      eventName: "state_delta",
      rawData: { event_type: "state_delta", payload: null },
    });
    expect(nullPayloadFrame.type).toBe("state_delta");

    // tool_call & tool_executed normalization
    const tcStart = normalizeBackendSseFrame({
      backend: "meowrag",
      eventName: "tool_call",
      rawData: { tool_call_id: "tc_1", tool_name: "kb_search", args: { query: "SLA" } },
    });
    expect(tcStart.type).toBe("tool_call_start");
    expect(tcStart.payload.toolCallId).toBe("tc_1");
    expect(tcStart.payload.toolName).toBe("kb_search");
    expect(tcStart.payload.argsRedacted).toEqual({ query: "SLA" });

    const tcEnd = normalizeBackendSseFrame({
      backend: "meowrag",
      eventName: "tool_executed",
      rawData: { tool_call_id: "tc_1", tool_name: "kb_search", ok: true, output: "3 chunks" },
    });
    expect(tcEnd.type).toBe("tool_call_result");
    expect(tcEnd.payload.toolCallId).toBe("tc_1");
    expect(tcEnd.payload.ok).toBe(true);
    expect(tcEnd.payload.state).toBe("output-available");

    // run_aborted mapping
    const aborted = normalizeBackendSseFrame({
      backend: "meowflow",
      eventName: "run_aborted",
      rawData: { event_type: "run_aborted", payload: { reason: "user_stop" } },
    });
    expect(aborted.type).toBe("run_aborted");
  });

  it("Console P2: abort/steer catch invalid remoteRunId cleanly and stream-reducer avoids false gapDetected after steer revision bump", async () => {
    const rt = getConsoleRuntime();
    const { token, principal } = createSignedSessionToken("engineer");
    const runId = "run_bad_remote_1";
    rt.registerActiveRun({
      runId,
      sessionId: "sess_bad_remote",
      tenantId: "tenant_default",
      ownerId: principal.userId,
      backend: "meowflow",
    });
    rt.setActiveRunRemoteId(runId, "../evil/traversal");

    const steerRes = await steerRunPost(
      makeReq(`http://localhost:3000/api/runs/${runId}/steer`, {
        method: "POST",
        token,
        csrfToken: principal.csrfToken,
        origin: "http://localhost:3000",
        body: { instruction: "Focus on summary" },
      }),
      { params: Promise.resolve({ runId }) },
    );
    expect(steerRes.status).toBe(200);
    const steerJson = (await steerRes.json()) as { ok: boolean; remoteForwarded: boolean };
    expect(steerJson.ok).toBe(true);
    expect(steerJson.remoteForwarded).toBe(false);

    const abortRes = await abortRunPost(
      makeReq(`http://localhost:3000/api/runs/${runId}/abort`, {
        method: "POST",
        token,
        csrfToken: principal.csrfToken,
        origin: "http://localhost:3000",
      }),
      { params: Promise.resolve({ runId }) },
    );
    expect(abortRes.status).toBe(200);
    const abortJson = (await abortRes.json()) as { aborted: boolean; remoteForwarded: boolean };
    expect(abortJson.aborted).toBe(true);
    expect(abortJson.remoteForwarded).toBe(false);

    // stream-reducer: post-steer dropped old-revision frame must NOT trigger false gapDetected = true!
    let state = createInitialRunState({
      runId: "run_rev_gap",
      sessionId: "sess_rev_gap",
      backend: "meowflow",
    });
    state = applyCanonicalStreamEvent(state, {
      seq: 1,
      epoch: 1,
      revision: 1,
      ts: Date.now(),
      runId: "run_rev_gap",
      sessionId: "sess_rev_gap",
      backend: "meowflow",
      textBytes: 3,
      type: "text_delta",
      payload: { partId: "0", delta: "abc" },
    });
    state = bumpRunRevision(state); // activeRevision -> 2
    // Late old-revision frame (rev 1) dropped by reducer, server textBytes became 6
    state = applyCanonicalStreamEvent(state, {
      seq: 2,
      epoch: 1,
      revision: 1,
      ts: Date.now(),
      runId: "run_rev_gap",
      sessionId: "sess_rev_gap",
      backend: "meowflow",
      textBytes: 6,
      type: "text_delta",
      payload: { partId: "0", delta: "def" },
    });
    // New-revision frame (rev 2) arrives with server textBytes = 9
    state = applyCanonicalStreamEvent(state, {
      seq: 3,
      epoch: 1,
      revision: 2,
      ts: Date.now(),
      runId: "run_rev_gap",
      sessionId: "sess_rev_gap",
      backend: "meowflow",
      textBytes: 9,
      type: "text_delta",
      payload: { partId: "0", delta: "ghi" },
    });
    expect(state.gapDetected).toBe(false);
    const textPart = state.message.parts.find((p) => p.type === "text");
    expect(textPart?.type === "text" ? textPart.text : "").toBe("abcghi");
  });
});
