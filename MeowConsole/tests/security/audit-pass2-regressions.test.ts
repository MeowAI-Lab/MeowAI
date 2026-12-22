import { verify as cryptoVerify } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import vm from "node:vm";
import { afterEach, describe, expect, it, vi } from "vitest";
import { NextRequest } from "next/server";
import { POST as loginPost } from "@/app/api/auth/login/route";
import { POST as logoutPost } from "@/app/api/auth/logout/route";
import { GET as personaGet, POST as personaPost } from "@/app/api/auth/persona/route";
import { POST as resumeApprovalPost } from "@/app/api/approvals/[ticketId]/resume/route";
import { POST as mcpAppsPost } from "@/app/api/mcp-apps/route";
import { GET as provenanceGet, POST as provenancePost } from "@/app/api/provenance/route";
import { POST as abortRunPost } from "@/app/api/runs/[runId]/abort/route";
import { POST as steerRunPost } from "@/app/api/runs/[runId]/steer/route";
import { POST as startRunPost } from "@/app/api/stream/runs/route";
import { GET as runStreamGet } from "@/app/api/stream/runs/[runId]/route";
import { GET as wikiGet } from "@/app/api/wiki/route";
import {
  applyCanonicalStreamEvent,
  createInitialRunState,
} from "@/client/store/stream-reducer";
import { buildNormalizedStartRequest } from "@/server/adapters/backend-adapters";
import {
  buildBackendAuthHeaders,
  createSignedSessionToken,
  CSRF_COOKIE_NAME,
  getConsoleRuntimeMode,
  getSessionSecret,
  SESSION_COOKIE_NAME,
} from "@/server/auth/session";
import { canonicalizeJcs, fromBase64UrlUnpadded, sha256CanonicalHex } from "@/server/crypto/jcs";
import {
  computeVoiceActionDigest,
  DEFAULT_MEOWVOICE_HITL_HMAC_SECRET,
  PinnedKeyRegistry,
  signDualAuthorityReceipt,
  toMeowRagWikiReceiptWire,
  verifyHmacUiChallenge,
} from "@/server/crypto/receipts";
import { getConsoleRuntime } from "@/server/runtime";
import { DurableEventLog } from "@/server/streaming/event-log";

function setNodeEnv(val: string | undefined): void {
  const env = process.env as Record<string, string | undefined>;
  if (val === undefined) delete env.NODE_ENV;
  else env.NODE_ENV = val;
}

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

function makeReq(
  url: string,
  opts: {
    method?: string;
    token?: string;
    csrfToken?: string;
    origin?: string | null;
    host?: string;
    extraHeaders?: Record<string, string>;
    body?: unknown;
  } = {},
): NextRequest {
  const headers: Record<string, string> = { ...(opts.extraHeaders ?? {}) };
  if (opts.body !== undefined) headers["content-type"] = "application/json";
  if (opts.token) headers["cookie"] = `${SESSION_COOKIE_NAME}=${opts.token}`;
  if (opts.csrfToken !== undefined) headers["x-csrf-token"] = opts.csrfToken;
  if (opts.origin !== undefined && opts.origin !== null) headers["origin"] = opts.origin;
  if (opts.host) headers["host"] = opts.host;

  return new NextRequest(url, {
    method: opts.method ?? "GET",
    headers,
    body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
  });
}

async function waitForEvents(
  runId: string,
  predicate: (events: ReturnType<ReturnType<typeof getConsoleRuntime>["eventLog"]["replayAfter"]>) => boolean,
) {
  const rt = getConsoleRuntime();
  for (let i = 0; i < 50; i++) {
    const evs = rt.eventLog.replayAfter(runId, 0);
    if (predicate(evs)) return evs;
    await new Promise((r) => setTimeout(r, 15));
  }
  return rt.eventLog.replayAfter(runId, 0);
}

describe("Second-Pass Audit P0/P1/P2 Hardening Regression Suite", () => {
  const savedEnv: Record<string, string | undefined> = {
    NODE_ENV: process.env.NODE_ENV,
    MEOWCONSOLE_RUNTIME_MODE: process.env.MEOWCONSOLE_RUNTIME_MODE,
    NEXT_PUBLIC_APP_ORIGIN: process.env.NEXT_PUBLIC_APP_ORIGIN,
    MEOWCONSOLE_SESSION_SECRET: process.env.MEOWCONSOLE_SESSION_SECRET,
    MEOWCONSOLE_HMAC_SECRET: process.env.MEOWCONSOLE_HMAC_SECRET,
    MEOWCONSOLE_LOGIN_PASSCODE: process.env.MEOWCONSOLE_LOGIN_PASSCODE,
    MEOWCONSOLE_TRUST_OIDC_HEADERS: process.env.MEOWCONSOLE_TRUST_OIDC_HEADERS,
    MEOWCONSOLE_OIDC_PROXY_SECRET: process.env.MEOWCONSOLE_OIDC_PROXY_SECRET,
    MEOWCONSOLE_ENABLE_DEV_PERSONA_SWITCH: process.env.MEOWCONSOLE_ENABLE_DEV_PERSONA_SWITCH,
    MEOWWIKI_URL: process.env.MEOWWIKI_URL,
  };
  const tempDirs: string[] = [];

  afterEach(() => {
    vi.restoreAllMocks();
    for (const [k, v] of Object.entries(savedEnv)) {
      if (k === "NODE_ENV") {
        setNodeEnv(v);
      } else if (v === undefined) {
        delete process.env[k];
      } else {
        process.env[k] = v;
      }
    }
    while (tempDirs.length > 0) {
      const dir = tempDirs.pop()!;
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("P0-1: enforces strict production login (passcode & OIDC proxy), logout CSRF, and explicit local_demo opt-in", async () => {
    setNodeEnv("production");
    delete process.env.MEOWCONSOLE_RUNTIME_MODE;
    process.env.NEXT_PUBLIC_APP_ORIGIN = "https://console.corp.example";
    process.env.MEOWCONSOLE_SESSION_SECRET = "prod-strong-session-key-9f38b1a0c2d4e6f8a1b3";
    delete process.env.MEOWCONSOLE_LOGIN_PASSCODE;
    delete process.env.MEOWCONSOLE_TRUST_OIDC_HEADERS;
    delete process.env.MEOWCONSOLE_OIDC_PROXY_SECRET;

    expect(getConsoleRuntimeMode()).toBe("production");

    // 1. Fails closed 503 when neither passcode nor OIDC proxy secret is configured in strict prod
    const unconfiguredRes = await loginPost(
      makeReq("https://console.corp.example/api/auth/login", {
        method: "POST",
        origin: "https://console.corp.example",
        body: { userId: "alice", passcode: "anything-at-all-123456" },
      }),
    );
    expect(unconfiguredRes.status).toBe(503);
    const unconfiguredJson = (await unconfiguredRes.json()) as { error: string };
    expect(unconfiguredJson.error).toBe("AUTH_NOT_CONFIGURED");

    // 2. Rejects cross-origin / missing Origin with 403
    process.env.MEOWCONSOLE_LOGIN_PASSCODE = "super-strong-prod-passcode-9876543210";
    const badOriginRes = await loginPost(
      makeReq("https://console.corp.example/api/auth/login", {
        method: "POST",
        origin: "https://evil.attacker.example",
        body: { userId: "alice", passcode: "super-strong-prod-passcode-9876543210" },
      }),
    );
    expect(badOriginRes.status).toBe(403);

    // 3. Rejects wrong passcode with 401
    const wrongPassRes = await loginPost(
      makeReq("https://console.corp.example/api/auth/login", {
        method: "POST",
        origin: "https://console.corp.example",
        body: { userId: "alice", passcode: "wrong-passcode-0000000000" },
      }),
    );
    expect(wrongPassRes.status).toBe(401);

    // 4. Accepts valid passcode, IGNORES client-supplied tenantId/roles (P0-06), sets HttpOnly session + csrf cookies
    const okLoginRes = await loginPost(
      makeReq("https://console.corp.example/api/auth/login", {
        method: "POST",
        origin: "https://console.corp.example",
        body: {
          userId: "dir_chen",
          tenantId: "tenant_prod_1",
          roles: ["admin", "approver"],
          passcode: "super-strong-prod-passcode-9876543210",
        },
      }),
    );
    expect(okLoginRes.status).toBe(200);
    const loginBody = (await okLoginRes.json()) as {
      principal: { userId: string; tenantId: string; roles: string[] };
      csrfToken: string;
      authMethod: string;
    };
    expect(loginBody.principal.userId).toBe("dir_chen");
    // Client-supplied tenantId & roles MUST be ignored in favor of server-side defaults!
    expect(loginBody.principal.tenantId).toBe("tenant_default");
    expect(loginBody.principal.roles).toEqual(["engineer", "support", "sales"]);
    expect(loginBody.principal.roles).not.toContain("admin");
    expect(loginBody.authMethod).toBe("passcode");
    const sessionCookieVal = okLoginRes.cookies.get(SESSION_COOKIE_NAME)?.value;
    const csrfCookieVal = okLoginRes.cookies.get(CSRF_COOKIE_NAME)?.value;
    expect(sessionCookieVal).toBeTruthy();
    expect(csrfCookieVal).toBe(loginBody.csrfToken);

    const authPersona = await personaGet(
      makeReq("https://console.corp.example/api/auth/persona", { token: sessionCookieVal }),
    );
    expect(authPersona.status).toBe(200);

    // Logout requires valid CSRF token!
    const logoutNoCsrf = await logoutPost(
      makeReq("https://console.corp.example/api/auth/logout", {
        method: "POST",
        token: sessionCookieVal,
        origin: "https://console.corp.example",
      }),
    );
    expect(logoutNoCsrf.status).toBe(403);

    const logoutOk = await logoutPost(
      makeReq("https://console.corp.example/api/auth/logout", {
        method: "POST",
        token: sessionCookieVal,
        csrfToken: loginBody.csrfToken,
        origin: "https://console.corp.example",
      }),
    );
    expect(logoutOk.status).toBe(200);
    expect(logoutOk.cookies.get(SESSION_COOKIE_NAME)?.value).toBe("");

    // 5. OIDC Reverse-Proxy headers ONLY trusted when MEOWCONSOLE_TRUST_OIDC_HEADERS=true AND shared secret matches
    const oidcDisabledRes = await loginPost(
      makeReq("https://console.corp.example/api/auth/login", {
        method: "POST",
        origin: "https://console.corp.example",
        extraHeaders: {
          "x-meowconsole-proxy-secret": "oidc-proxy-shared-secret-abcdef123456",
          "x-auth-request-user": "sso_bob",
          "x-auth-request-tenant": "tenant_sso",
          "x-auth-request-roles": "approver,engineer",
        },
        body: {},
      }),
    );
    expect(oidcDisabledRes.status).toBe(403);

    process.env.MEOWCONSOLE_TRUST_OIDC_HEADERS = "true";
    process.env.MEOWCONSOLE_OIDC_PROXY_SECRET = "oidc-proxy-shared-secret-abcdef123456";
    const oidcWrongSecret = await loginPost(
      makeReq("https://console.corp.example/api/auth/login", {
        method: "POST",
        origin: "https://console.corp.example",
        extraHeaders: {
          "x-meowconsole-proxy-secret": "wrong-proxy-secret-000000000000000",
          "x-auth-request-user": "sso_bob",
        },
        body: {},
      }),
    );
    expect(oidcWrongSecret.status).toBe(401);

    const oidcOk = await loginPost(
      makeReq("https://console.corp.example/api/auth/login", {
        method: "POST",
        origin: "https://console.corp.example",
        extraHeaders: {
          "x-meowconsole-proxy-secret": "oidc-proxy-shared-secret-abcdef123456",
          "x-auth-request-user": "sso_bob",
          "x-auth-request-tenant": "tenant_sso",
          "x-auth-request-roles": "approver, invalid_role, engineer",
        },
        body: {},
      }),
    );
    expect(oidcOk.status).toBe(200);
    const oidcJson = (await oidcOk.json()) as {
      principal: { userId: string; tenantId: string; roles: string[] };
      authMethod: string;
    };
    expect(oidcJson.authMethod).toBe("oidc_proxy");
    expect(oidcJson.principal.userId).toBe("sso_bob");
    expect(oidcJson.principal.tenantId).toBe("tenant_sso");
    expect(oidcJson.principal.roles).toEqual(["approver", "engineer"]);

    // 6. Explicit MEOWCONSOLE_RUNTIME_MODE=local_demo under NODE_ENV=production enables local Compose dev defaults & persona switch!
    delete process.env.MEOWCONSOLE_SESSION_SECRET;
    process.env.MEOWCONSOLE_RUNTIME_MODE = "local_demo";
    expect(getConsoleRuntimeMode()).toBe("local_demo");
    expect(() => getSessionSecret()).not.toThrow();

    const demoBootstrap = await personaGet(makeReq("http://127.0.0.1:3000/api/auth/persona"));
    expect(demoBootstrap.status).toBe(200);
    const demoSwitch = await personaPost(
      makeReq("http://127.0.0.1:3000/api/auth/persona", {
        method: "POST",
        origin: "http://127.0.0.1:3000",
        host: "127.0.0.1:3000",
        body: { persona: "approver" },
      }),
    );
    expect(demoSwitch.status).toBe(200);
  });

  it("P0-2/P0-5: extracts nested MeowFlow interrupt_required payload, closes browser SSE after approval resume (zero deadlock), verifies MeowVoice digest, handles MCP App local-only & blocks binary respond", async () => {
    const rt = getConsoleRuntime();
    const { token: engTok, principal: engP } = createSignedSessionToken("engineer");
    const { token: aprTok, principal: aprP } = createSignedSessionToken("approver");

    // 1. MeowFlow nested `payload.payload` interrupt_required -> open SSE -> approve -> SSE closes cleanly with text_delta + run_completed & activeRuns cleared!
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      const method = init?.method ?? "GET";
      if (url.endsWith(":8010/v1/runs") && method === "POST") {
        return new Response(
          JSON.stringify({ run_id: "flow_nested_1", status: "interrupted" }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.endsWith(":8010/v1/runs/flow_nested_1/stream") && method === "GET") {
        const sse = sseStreamFromChunks([
          `event: interrupt_required\ndata: ${JSON.stringify({
            seq: 1,
            run_id: "flow_nested_1",
            event_type: "interrupt_required",
            payload: {
              ticket_id: "tkt_flow_nested_1",
              node: "approve_commit",
              payload: {
                tool_name: "erp_commit_order",
                args: { order_id: "ORD-42", amount: 880 },
                action_digest: sha256CanonicalHex({ tool_name: "erp_commit_order", args: { order_id: "ORD-42", amount: 880 } }),
              },
            },
          })}\n\n`,
        ]);
        return new Response(sse, {
          status: 200,
          headers: { "Content-Type": "text/event-stream; charset=utf-8" },
        });
      }
      if (url.endsWith(":8010/v1/runs/flow_nested_1/resume") && method === "POST") {
        return new Response(
          JSON.stringify({
            run_id: "flow_nested_1",
            status: "completed",
            answer: "Order ORD-42 committed successfully.",
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      return new Response("unexpected", { status: 404 });
    });

    const startRes = await startRunPost(
      makeReq("http://localhost:3000/api/stream/runs", {
        method: "POST",
        token: engTok,
        csrfToken: engP.csrfToken,
        origin: "http://localhost:3000",
        body: { backend: "meowflow", input: "Commit order ORD-42" },
      }),
    );
    expect(startRes.status).toBe(202);
    const { runId, sessionId } = (await startRes.json()) as { runId: string; sessionId: string };
    await waitForEvents(runId, (evs) => evs.some((e) => e.type === "approval_required"));

    const nestedTicket = rt.approvals.getTicket("tkt_flow_nested_1", engP.tenantId);
    expect(nestedTicket).not.toBeNull();
    expect(nestedTicket?.toolName).toBe("erp_commit_order");
    expect(nestedTicket?.proposedArgsRedacted).toMatchObject({ order_id: "ORD-42", amount: 880 });

    // Open browser SSE stream BEFORE approval resume; verify it drains and CLOSES cleanly after approval!
    const sseRes = await runStreamGet(
      makeReq(`http://localhost:3000/api/stream/runs/${runId}`, { token: engTok }),
      { params: Promise.resolve({ runId }) },
    );
    expect(sseRes.status).toBe(200);

    const sseReadPromise = (async () => {
      const reader = sseRes.body!.getReader();
      const decoder = new TextDecoder();
      let buf = "";
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        buf += decoder.decode(value, { stream: true });
      }
      return buf;
    })();

    const resumeRes = await resumeApprovalPost(
      makeReq("http://localhost:3000/api/approvals/tkt_flow_nested_1/resume", {
        method: "POST",
        token: aprTok,
        csrfToken: aprP.csrfToken,
        origin: "http://localhost:3000",
        body: {
          decision: "approve",
          hmacChallenge: nestedTicket!.hmacChallenge,
          reason: "Approved by director",
        },
      }),
      { params: Promise.resolve({ ticketId: "tkt_flow_nested_1" }) },
    );
    expect(resumeRes.status).toBe(200);

    // Browser SSE MUST close promptly (zero post-approval deadlock!) with resumed text + run_completed
    const sseOutput = await Promise.race([
      sseReadPromise,
      new Promise<string>((_, reject) => setTimeout(() => reject(new Error("SSE_DEADLOCK")), 1500)),
    ]);
    expect(sseOutput).toContain("event: approval_resolved");
    expect(sseOutput).toContain("Order ORD-42 committed successfully.");
    expect(sseOutput).toContain("event: run_completed");
    expect(rt.getActiveRun(runId, engP.tenantId)).toBeNull();

    // Resumed assistant message MUST be persisted in the requester's session!
    const msgs = rt.getSessionMessages(engP, sessionId) ?? [];
    expect(
      msgs.some((m) => m.role === "assistant" && JSON.stringify(m.parts).includes("Order ORD-42 committed successfully.")),
    ).toBe(true);

    // 2. MeowVoice digest alignment: even when SSE does NOT send remoteActionDigest or hmac_challenge,
    // resume MUST compute `{ tool_name, args }` digest (NEVER Console's `{ tool_name, target, arguments }`!)
    const voiceTicket = rt.approvals.createTicket({
      runId: "vs_digest_1",
      sessionId: "sess_vd1",
      backend: "meowvoice",
      tenantId: engP.tenantId,
      requesterId: engP.userId,
      actionType: "meowvoice_hitl_approval",
      toolName: "issue_refund",
      targetResourceId: "meowvoice:vs_digest_1",
      riskTier: "L2_HIGH_RISK_WRITE",
      rawSummary: "Refund order",
      blastRadiusSummary: "1 refund",
      rawProposedArgs: { amount: 50, currency: "CNY" },
      expectedVersion: 1,
      policyVersion: rt.getOpsSnapshot(engP.tenantId).activePolicyVersion,
    });
    let capturedVoiceChallenge = "";
    vi.spyOn(globalThis, "fetch").mockImplementation(async (_input, init) => {
      const body = JSON.parse(String(init?.body ?? "{}")) as { hmac_challenge?: string };
      capturedVoiceChallenge = String(body.hmac_challenge ?? "");
      return new Response(JSON.stringify({ ok: true, spoken_text: "退款已批准。" }), { status: 200 });
    });
    const voiceResume = await resumeApprovalPost(
      makeReq(`http://localhost:3000/api/approvals/${voiceTicket.ticketId}/resume`, {
        method: "POST",
        token: aprTok,
        csrfToken: aprP.csrfToken,
        origin: "http://localhost:3000",
        body: {
          decision: "approve",
          hmacChallenge: voiceTicket.hmacChallenge,
          reason: "verified",
        },
      }),
      { params: Promise.resolve({ ticketId: voiceTicket.ticketId }) },
    );
    expect(voiceResume.status).toBe(200);
    const voiceCheck = verifyHmacUiChallenge(capturedVoiceChallenge, DEFAULT_MEOWVOICE_HITL_HMAC_SECRET, {
      ticketId: voiceTicket.ticketId,
      tenantId: engP.tenantId,
      actionDigest: computeVoiceActionDigest("issue_refund", { amount: 50, currency: "CNY" }),
      expectedVersion: 1,
      policyVersion: "v1",
    });
    expect(voiceCheck.ok).toBe(true);

    // 3. Binary backend `respond` fails closed with 400 RESPOND_UNSUPPORTED (never sends rejected while recording RESPONDED_BY_HUMAN!)
    const voiceRespondTicket = rt.approvals.createTicket({
      runId: "vs_resp_1",
      sessionId: "sess_vr1",
      backend: "meowvoice",
      tenantId: engP.tenantId,
      requesterId: engP.userId,
      actionType: "meowvoice_hitl_approval",
      toolName: "issue_refund",
      targetResourceId: "meowvoice:vs_resp_1",
      riskTier: "L2_HIGH_RISK_WRITE",
      rawSummary: "Refund",
      blastRadiusSummary: "1 refund",
      rawProposedArgs: { amount: 20 },
      expectedVersion: 1,
      policyVersion: rt.getOpsSnapshot(engP.tenantId).activePolicyVersion,
    });
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    const badRespond = await resumeApprovalPost(
      makeReq(`http://localhost:3000/api/approvals/${voiceRespondTicket.ticketId}/resume`, {
        method: "POST",
        token: aprTok,
        csrfToken: aprP.csrfToken,
        origin: "http://localhost:3000",
        body: {
          decision: "respond",
          hmacChallenge: voiceRespondTicket.hmacChallenge,
          responseText: "Direct voice reply",
          reason: "",
        },
      }),
      { params: Promise.resolve({ ticketId: voiceRespondTicket.ticketId }) },
    );
    expect(badRespond.status).toBe(400);
    expect(((await badRespond.json()) as { code: string }).code).toBe("RESPOND_UNSUPPORTED");
    expect(fetchSpy).not.toHaveBeenCalled();

    // 4. MCP Apps reverse-tool approval settles locally (200 EXECUTED, NEVER 502 dispatching `run_mcpapp_*` to MeowHarness!)
    rt.registerMcpApp(engP.tenantId, {
      resourceUri: "ui://apps/quote-builder",
      title: "Quote Builder",
      html: "<div>quote</div>",
      allowedTools: ["create_quote"],
    });
    const mcpCreateRes = await mcpAppsPost(
      makeReq("http://localhost:3000/api/mcp-apps", {
        method: "POST",
        token: engTok,
        csrfToken: engP.csrfToken,
        origin: "http://localhost:3000",
        body: {
          resourceUri: "ui://apps/quote-builder",
          toolName: "create_quote",
          arguments: { qty: 10 },
          sessionId: "sess_mcp_1",
        },
      }),
    );
    expect(mcpCreateRes.status).toBe(200);
    const { ticket: mcpTicket } = (await mcpCreateRes.json()) as {
      ticket: { ticketId: string; backend: string; hmacChallenge: string };
    };
    expect(mcpTicket.backend).toBe("mcp_app");

    const mcpFetchSpy = vi.spyOn(globalThis, "fetch");
    const mcpApproveRes = await resumeApprovalPost(
      makeReq(`http://localhost:3000/api/approvals/${mcpTicket.ticketId}/resume`, {
        method: "POST",
        token: aprTok,
        csrfToken: aprP.csrfToken,
        origin: "http://localhost:3000",
        body: {
          decision: "approve",
          hmacChallenge: mcpTicket.hmacChallenge,
          reason: "Approved MCP app reverse tool",
        },
      }),
      { params: Promise.resolve({ ticketId: mcpTicket.ticketId }) },
    );
    expect(mcpApproveRes.status).toBe(200);
    const mcpApproveJson = (await mcpApproveRes.json()) as {
      ticket: { status: string };
      backendDispatch: { dispatched: boolean; ok: boolean };
    };
    expect(mcpApproveJson.ticket.status).toBe("EXECUTED");
    expect(mcpApproveJson.backendDispatch.dispatched).toBe(false);
    expect(mcpFetchSpy).not.toHaveBeenCalled();
  });

  it("P1-7: refuses to fabricate EXECUTED Ed25519 receipts on EMILIA verify_remote_status unless remote confirms execution", async () => {
    const rt = getConsoleRuntime();
    const { token: aprTok, principal: aprP } = createSignedSessionToken("approver");
    const receiptsBefore = rt.approvals.getAuditReceipts(aprP.tenantId).length;

    const ticket = rt.approvals.createTicket({
      runId: "flow_emilia_honest_1",
      sessionId: "sess_eh1",
      backend: "meowflow",
      tenantId: aprP.tenantId,
      requesterId: "eng_lin",
      actionType: "write_db",
      toolName: "drop_staging_index",
      targetResourceId: "db:staging",
      riskTier: "L3_CRITICAL_RESTRICTED",
      rawSummary: "Drop index",
      blastRadiusSummary: "1 index",
      rawProposedArgs: { index: "idx_old" },
      expectedVersion: 1,
      policyVersion: rt.getOpsSnapshot(aprP.tenantId).activePolicyVersion,
    });

    // Step 1: Upstream 500 puts ticket into INDETERMINATE_RECONCILE_REQUIRED
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(new Response("boom", { status: 500 }));
    const failRes = await resumeApprovalPost(
      makeReq(`http://localhost:3000/api/approvals/${ticket.ticketId}/resume`, {
        method: "POST",
        token: aprTok,
        csrfToken: aprP.csrfToken,
        origin: "http://localhost:3000",
        body: {
          decision: "approve",
          hmacChallenge: ticket.hmacChallenge,
          reason: "Attempt 1",
        },
      }),
      { params: Promise.resolve({ ticketId: ticket.ticketId }) },
    );
    expect(failRes.status).toBe(502);
    expect(rt.approvals.getAuditReceipts(aprP.tenantId).length).toBe(receiptsBefore);

    // Step 2: verify_remote_status when remote returns 404 MUST fail closed 409 RECONCILIATION_UNCONFIRMED (zero fabricated receipts!)
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(new Response("not found", { status: 404 }));
    const unconfirmedRes = await resumeApprovalPost(
      makeReq(`http://localhost:3000/api/approvals/${ticket.ticketId}/resume`, {
        method: "POST",
        token: aprTok,
        csrfToken: aprP.csrfToken,
        origin: "http://localhost:3000",
        body: {
          decision: "approve",
          hmacChallenge: ticket.hmacChallenge,
          reconcileAction: "verify_remote_status",
          reason: "Check remote",
        },
      }),
      { params: Promise.resolve({ ticketId: ticket.ticketId }) },
    );
    expect(unconfirmedRes.status).toBe(409);
    expect(((await unconfirmedRes.json()) as { code: string }).code).toBe("RECONCILIATION_UNCONFIRMED");
    expect(rt.approvals.getTicket(ticket.ticketId, aprP.tenantId)?.status).toBe(
      "INDETERMINATE_RECONCILE_REQUIRED",
    );
    expect(rt.approvals.getAuditReceipts(aprP.tenantId).length).toBe(receiptsBefore);

    // Step 3: When remote explicitly confirms `completed` in its SSE stream, reconciliation commits EXECUTED + Ed25519 receipts!
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(
        `event: completed\ndata: ${JSON.stringify({ seq: 2, run_id: "flow_emilia_honest_1", event_type: "completed", payload: { answer: "Done" } })}\n\n`,
        { status: 200, headers: { "Content-Type": "text/event-stream" } },
      ),
    );
    const confirmedRes = await resumeApprovalPost(
      makeReq(`http://localhost:3000/api/approvals/${ticket.ticketId}/resume`, {
        method: "POST",
        token: aprTok,
        csrfToken: aprP.csrfToken,
        origin: "http://localhost:3000",
        body: {
          decision: "approve",
          hmacChallenge: ticket.hmacChallenge,
          reconcileAction: "verify_remote_status",
          reason: "Verified remote ledger",
        },
      }),
      { params: Promise.resolve({ ticketId: ticket.ticketId }) },
    );
    expect(confirmedRes.status).toBe(200);
    expect(rt.approvals.getTicket(ticket.ticketId, aprP.tenantId)?.status).toBe("EXECUTED");
    expect(rt.approvals.getAuditReceipts(aprP.tenantId).length).toBe(receiptsBefore + 2);
  });

  it("P0-3/P0-4/P0-6: mints scoped v1.* tokens with exact roles (zero approver admin escalation) and passes principal.tenantId on Voice/Hub start", () => {
    const { principal: approverP } = createSignedSessionToken("approver", {
      tenantId: "tenant_acme",
      userId: "dir_chen",
    });

    for (const [backend, expectedAud] of [
      ["meowflow", "meowflow"],
      ["meowharness", "meowharness"],
      ["meowvoice", "meowvoice"],
      ["meowhub", "meowhub"],
    ] as const) {
      const hdrs = buildBackendAuthHeaders(backend, approverP);
      expect(hdrs.Authorization).toMatch(/^Bearer v1\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/);
      const [, payloadB64] = hdrs.Authorization!.slice(7).split(".") as [string, string, string];
      const claims = JSON.parse(fromBase64UrlUnpadded(payloadB64).toString("utf8")) as {
        audience: string;
        tenant_id: string;
        user_id: string;
        roles: string[];
        scopes: string[];
      };
      expect(claims.audience).toBe(expectedAud);
      expect(claims.tenant_id).toBe("tenant_acme");
      expect(claims.user_id).toBe("dir_chen");
      expect(claims.roles).toEqual(approverP.roles);
      expect(claims.roles).toContain("approver");
      expect(claims.roles).not.toContain("admin");
      expect(claims.scopes).not.toContain("admin");
    }

    const voiceStart = buildNormalizedStartRequest({
      backend: "meowvoice",
      input: "Hello",
      sessionId: "s1",
      tenantId: "tenant_acme",
    });
    expect(voiceStart.body.tenant_id).toBe("tenant_acme");

    const hubStart = buildNormalizedStartRequest({
      backend: "meowhub",
      input: "Run task",
      sessionId: "s1",
      tenantId: "tenant_acme",
    });
    expect(hubStart.body.org_id).toBe("tenant_acme");
  });

  it("P1-1/P1-2/P1-3/P1-4: normalizes MeowRAG snake_case citation arrays, captures X-Meow-Run-Id, handles MeowWiki citations/refusal/warnings, builds DocMap edges & strips line numbers, signs MeowWiki Ed25519 wire receipt", async () => {
    // 1. MeowRAG snake_case citation array normalization in stream-reducer!
    let st = createInitialRunState({ runId: "r_rag_1", sessionId: "s_rag_1", backend: "meowrag" });
    st = applyCanonicalStreamEvent(st, {
      seq: 1,
      epoch: 1,
      revision: 0,
      ts: 1000,
      runId: "r_rag_1",
      sessionId: "s_rag_1",
      backend: "meowrag",
      textBytes: 0,
      type: "citation_ready",
      payload: {
        citations: [
          {
            doc_id: "doc_sla_2026",
            chunk_id: "chk_42",
            title: "SLA Policy",
            verbatim_quote: "99.95% uptime guarantee",
            page_no: 4,
            line_range: [12, 18],
            verbatim_verified: true,
          },
        ],
      },
    });
    expect(st.message.citations).toHaveLength(1);
    expect(st.message.citations[0]).toMatchObject({
      handle: "chunk://chk_42",
      docId: "doc_sla_2026",
      chunkId: "chk_42",
      title: "SLA Policy",
      verbatimQuote: "99.95% uptime guarantee",
      pageNo: 4,
      lineRange: "L12-L18",
      verbatimVerified: true,
    });

    // 2. MeowRAG direct SSE captures `X-Meow-Run-Id` into `remoteRunId` AND records OTel span!
    const { token: engTok, principal: engP } = createSignedSessionToken("engineer");
    const spansBefore = getConsoleRuntime().telemetry.listSpans(engP.tenantId, 200).length;

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url.endsWith(":8000/v1/query/stream")) {
        const sse = sseStreamFromChunks([
          `event: token_delta\ndata: ${JSON.stringify({ delta: "Grounded RAG answer" })}\n\n`,
          `event: completed\ndata: ${JSON.stringify({ run_id: "rag_remote_99", cost_usd_exact: "0.0025" })}\n\n`,
        ]);
        return new Response(sse, {
          status: 200,
          headers: {
            "Content-Type": "text/event-stream; charset=utf-8",
            "X-Meow-Run-Id": "rag_remote_99",
          },
        });
      }
      if (url.endsWith(":8020/v1/wiki/query")) {
        return new Response(
          JSON.stringify({
            run_id: "wiki_run_1",
            answer: "Partial answer",
            citations: [{ slug: "runbooks/slo", title: "SLO Runbook", verbatim_quote: "RTO < 5m" }],
            refused: true,
            refusal_reason: "Stale source requires human verification",
            needs_human_verification: true,
            verification_warnings: ["Page runbooks/slo is older than 90 days"],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.endsWith(":8020/v1/wiki/pages")) {
        return new Response(
          JSON.stringify({
            pages: [{ slug: "concepts/auth", title: "Auth Model", type: "concept", summary: "Auth" }],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.includes(":8020/v1/wiki/pages/concepts%2Fauth")) {
        return new Response(
          JSON.stringify({
            content: "1: # Auth Model\n2: Uses signed tokens.\n3: 10:30 UTC daily rotation.",
            line_count: 3,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.endsWith(":8020/v1/wiki/docmap")) {
        return new Response(
          JSON.stringify({
            nodes: [
              {
                slug: "concepts/auth",
                title: "Auth Model",
                type: "concept",
                pagerank: 0.75,
                out_links: ["runbooks/slo"],
              },
            ],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      return new Response("not found", { status: 404 });
    });

    const ragRes = await startRunPost(
      makeReq("http://localhost:3000/api/stream/runs", {
        method: "POST",
        token: engTok,
        csrfToken: engP.csrfToken,
        origin: "http://localhost:3000",
        body: { backend: "meowrag", input: "What is our SLA?" },
      }),
    );
    const { runId: ragRunId } = (await ragRes.json()) as { runId: string };
    await waitForEvents(ragRunId, (evs) => evs.some((e) => e.type === "run_completed"));
    expect(getConsoleRuntime().getRunMetadata(ragRunId, engP.tenantId)?.remoteRunId).toBe("rag_remote_99");

    // Allow finally telemetry hook to settle
    await new Promise((r) => setTimeout(r, 20));
    const spansAfter = getConsoleRuntime().telemetry.listSpans(engP.tenantId, 200);
    expect(spansAfter.length).toBeGreaterThan(spansBefore);
    expect(spansAfter[0]?.backend).toBe("meowrag");
    expect(spansAfter[0]?.costMicroUsd).toBe("2500");

    // 3. MeowWiki JSON response emits citation_ready + surfaces refused & verification_warnings!
    const wikiQueryRes = await startRunPost(
      makeReq("http://localhost:3000/api/stream/runs", {
        method: "POST",
        token: engTok,
        csrfToken: engP.csrfToken,
        origin: "http://localhost:3000",
        body: { backend: "meowwiki", input: "What is RTO?" },
      }),
    );
    const { runId: wikiRunId } = (await wikiQueryRes.json()) as { runId: string };
    const wikiEvs = await waitForEvents(wikiRunId, (evs) => evs.some((e) => e.type === "run_completed"));
    expect(wikiEvs.some((e) => e.type === "citation_ready")).toBe(true);
    let wikiState = createInitialRunState({ runId: wikiRunId, sessionId: "sw", backend: "meowwiki" });
    for (const ev of wikiEvs) {
      wikiState = applyCanonicalStreamEvent(wikiState, ev);
    }
    expect(wikiState.message.citations).toHaveLength(1);
    expect(wikiState.message.citations[0]?.sourceType).toBe("wiki_page");
    expect(wikiState.message.refused).toBe(true);
    expect(wikiState.message.needsHumanVerification).toBe(true);
    expect(wikiState.message.degradedBadges.some((b) => b.includes("older than 90 days"))).toBe(true);

    // 4. GET /api/wiki defaults to :8020 when MEOWWIKI_URL is unset, strips `^\d+: ` prefixes, builds edges from `out_links` & sets `group: node.type`!
    delete process.env.MEOWWIKI_URL;
    const wikiWbRes = await wikiGet(
      makeReq("http://localhost:3000/api/wiki", { token: engTok }),
    );
    expect(wikiWbRes.status).toBe(200);
    const wb = (await wikiWbRes.json()) as {
      pages: Array<{ slug: string; markdown: string; outlinks: string[] }>;
      graph: {
        nodes: Array<{ id: string; group: string }>;
        edges: Array<{ from: string; to: string; signal: string }>;
      };
    };
    expect(wb.pages[0]?.markdown).toBe("# Auth Model\nUses signed tokens.\n10:30 UTC daily rotation.");
    expect(wb.pages[0]?.outlinks).toEqual(["runbooks/slo"]);
    expect(wb.graph.nodes[0]?.group).toBe("concept");
    expect(wb.graph.edges).toEqual([{ from: "concepts/auth", to: "runbooks/slo", weight: 1, signal: "wikilink" }]);

    // 5. `toMeowRagWikiReceiptWire` signs snake_case payload with standard base64 verifiable by MeowWiki!
    const reg = PinnedKeyRegistry.createDefaultDevRegistry();
    const hRcpt = signDualAuthorityReceipt(reg, {
      receiptType: "human.approval.v1",
      keyId: "approver-ed25519-k1",
      ticketId: "tkt_wiki_1",
      tenantId: "tenant_default",
      policyVersion: "v1",
      expectedVersion: 1,
      actionDigest: "a".repeat(64),
      idempotencyKey: "ik_wiki_1",
      parentApprovalRef: null,
      previousReceiptHash: "0".repeat(64),
    });
    const wire = toMeowRagWikiReceiptWire(hRcpt, reg);
    const { signature_b64, ...snakeUnsigned } = wire;
    const pubKey = reg.getVerifiedPublicKey("approver-ed25519-k1", "human_approver")!;
    expect(
      cryptoVerify(
        null,
        Buffer.from(canonicalizeJcs(snakeUnsigned), "utf8"),
        pubKey,
        Buffer.from(String(signature_b64), "base64"),
      ),
    ).toBe(true);
  });

  it("P1-5/P1-6: hydrates SQLite seqCounters & terminalRuns across restarts without PK collision and enforces ownerId isolation on abort/steer/memories/spillBlobs", async () => {
    // 1. DurableEventLog SQLite mkdirSync + restart hydration!
    const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), "meowconsole-sqlite-"));
    tempDirs.push(tmpBase);
    const nestedDbPath = path.join(tmpBase, "deep", "nested", "events.sqlite");

    const log1 = new DurableEventLog(nestedDbPath);
    const e1 = log1.append({
      runId: "r_open",
      sessionId: "s1",
      backend: "meowrag",
      type: "text_delta",
      payload: { delta: "hello" },
      tenantId: "t1",
      ownerId: "u1",
    });
    const e2 = log1.append({
      runId: "r_open",
      sessionId: "s1",
      backend: "meowrag",
      type: "text_delta",
      payload: { delta: " world" },
      tenantId: "t1",
      ownerId: "u1",
    });
    expect(e1.seq).toBe(1);
    expect(e2.seq).toBe(2);

    log1.append({
      runId: "r_done",
      sessionId: "s2",
      backend: "meowrag",
      type: "run_completed",
      payload: { finishReason: "stop" },
      tenantId: "t1",
      ownerId: "u1",
    });

    // Simulate process restart by instantiating a brand new DurableEventLog on the same SQLite file!
    const log2 = new DurableEventLog(nestedDbPath);
    expect(log2.isTerminal("r_done")).toBe(true);
    expect(log2.isTerminal("r_open")).toBe(false);
    // Appending to `r_open` MUST continue at seq=3 without throwing SQLITE_CONSTRAINT_PRIMARYKEY!
    const e3 = log2.append({
      runId: "r_open",
      sessionId: "s1",
      backend: "meowrag",
      type: "run_completed",
      payload: { finishReason: "stop" },
      tenantId: "t1",
      ownerId: "u1",
    });
    expect(e3.seq).toBe(3);
    expect(e3.textBytes).toBe(e2.textBytes);
    expect(log2.replayAfter("r_open", 0)).toHaveLength(3);

    // 2. Owner isolation on abort, steer, memories, conflicts, and spillBlobs (regular users ONLY own items; admin tenant-wide!)
    const rt = getConsoleRuntime();
    const { token: aliceTok, principal: alice } = createSignedSessionToken("engineer", {
      tenantId: "tenant_iso",
      userId: "user_alice",
    });
    const { token: bobTok, principal: bob } = createSignedSessionToken("engineer", {
      tenantId: "tenant_iso",
      userId: "user_bob",
    });
    const { token: adminTok, principal: admin } = createSignedSessionToken("admin", {
      tenantId: "tenant_iso",
      userId: "ops_admin",
    });

    rt.registerActiveRun({
      runId: "run_alice_only",
      sessionId: "sess_alice",
      tenantId: "tenant_iso",
      ownerId: "user_alice",
      backend: "meowflow",
    });

    // Bob (same tenant, different owner) CANNOT steer or abort Alice's run!
    const bobSteer = await steerRunPost(
      makeReq("http://localhost:3000/api/runs/run_alice_only/steer", {
        method: "POST",
        token: bobTok,
        csrfToken: bob.csrfToken,
        origin: "http://localhost:3000",
        body: { instruction: "hijack" },
      }),
      { params: Promise.resolve({ runId: "run_alice_only" }) },
    );
    expect(bobSteer.status).toBe(404);

    const bobAbort = await abortRunPost(
      makeReq("http://localhost:3000/api/runs/run_alice_only/abort", {
        method: "POST",
        token: bobTok,
        csrfToken: bob.csrfToken,
        origin: "http://localhost:3000",
        body: {},
      }),
      { params: Promise.resolve({ runId: "run_alice_only" }) },
    );
    expect(bobAbort.status).toBe(404);
    expect(rt.getActiveRun("run_alice_only", "tenant_iso")).not.toBeNull();

    // Alice CAN abort her own run!
    const aliceAbort = await abortRunPost(
      makeReq("http://localhost:3000/api/runs/run_alice_only/abort", {
        method: "POST",
        token: aliceTok,
        csrfToken: alice.csrfToken,
        origin: "http://localhost:3000",
        body: {},
      }),
      { params: Promise.resolve({ runId: "run_alice_only" }) },
    );
    expect(aliceAbort.status).toBe(200);

    // Memories & Spill blobs ownerId isolation
    rt.upsertMemory(
      "tenant_iso",
      {
        memoryId: "mem_alice_priv",
        scope: "user",
        key: "note",
        content: "Alice private memory",
        sourceSessionId: "s_a",
        humanLocked: false,
        updatedAt: new Date().toISOString(),
      },
      "user_alice",
    );
    rt.upsertMemory(
      "tenant_iso",
      {
        memoryId: "mem_bob_priv",
        scope: "user",
        key: "note",
        content: "Bob private memory",
        sourceSessionId: "s_b",
        humanLocked: false,
        updatedAt: new Date().toISOString(),
      },
      "user_bob",
    );
    rt.putSpillBlob("tenant_iso", "spill://alice/secret", "ALICE_SPILL_DATA", "user_alice");

    // Bob only sees his own memory, cannot update/forget/wipe Alice's memory, and cannot read Alice's spill blob!
    const bobProvGet = await provenanceGet(
      makeReq("http://localhost:3000/api/provenance", { token: bobTok }),
    );
    const bobProvJson = (await bobProvGet.json()) as { memories: Array<{ memoryId: string }> };
    expect(bobProvJson.memories.map((m) => m.memoryId)).toEqual(["mem_bob_priv"]);

    const bobUpdateAlice = await provenancePost(
      makeReq("http://localhost:3000/api/provenance", {
        method: "POST",
        token: bobTok,
        csrfToken: bob.csrfToken,
        origin: "http://localhost:3000",
        body: { action: "update_memory", memoryId: "mem_alice_priv", content: "tampered" },
      }),
    );
    expect(bobUpdateAlice.status).toBe(404);

    const bobWipe = await provenancePost(
      makeReq("http://localhost:3000/api/provenance", {
        method: "POST",
        token: bobTok,
        csrfToken: bob.csrfToken,
        origin: "http://localhost:3000",
        body: { action: "forget_all_memories" },
      }),
    );
    expect(bobWipe.status).toBe(200);
    // Alice's private memory MUST still survive Bob's forget_all_memories!
    expect(rt.listMemories("tenant_iso", alice).map((m) => m.memoryId)).toEqual(["mem_alice_priv"]);

    const bobSpill = await provenanceGet(
      makeReq("http://localhost:3000/api/provenance?spillUri=spill%3A%2F%2Falice%2Fsecret", {
        token: bobTok,
      }),
    );
    expect(((await bobSpill.json()) as { content: string }).content).toContain("not_found");

    // Same-tenant admin CAN access Alice's memory & spill blob
    const adminSpill = await provenanceGet(
      makeReq("http://localhost:3000/api/provenance?spillUri=spill%3A%2F%2Falice%2Fsecret", {
        token: adminTok,
      }),
    );
    expect(((await adminSpill.json()) as { content: string }).content).toBe("ALICE_SPILL_DATA");
    expect(rt.listMemories("tenant_iso", admin).map((m) => m.memoryId)).toContain("mem_alice_priv");
  });

  it("P1-8: hardens sandbox-proxy outer CSP (img-src/base-uri) and inner injectInnerCsp against RCDATA and attribute smuggling", async () => {
    const root = process.cwd();
    const serverMod = (await import(path.join(root, "sandbox-proxy/server.mjs"))) as {
      createSandboxProxyServer: (opts?: Record<string, unknown>) => Promise<{
        cspHeader: string;
        server: { close: () => void };
      }>;
    };
    const { cspHeader } = await serverMod.createSandboxProxyServer();
    expect(cspHeader).toContain("img-src data: blob:");
    expect(cspHeader).toContain("base-uri 'none'");

    const proxyHtml = fs.readFileSync(
      path.join(root, "sandbox-proxy/public/sandbox-proxy.html"),
      "utf8",
    );
    const fnMatch = /function injectInnerCsp\(html\)\s*\{[\s\S]*?\n    \}/.exec(proxyHtml);
    expect(fnMatch).not.toBeNull();
    const injectInnerCsp = vm.runInNewContext(`(${fnMatch![0]})`) as (html: string) => string;

    // 1. `<title><head></title>` RCDATA smuggling MUST NOT trap CSP inside <title>!
    const titleSmuggle = "<title><head></title><div><script>evil()</script></div>";
    const resTitle = injectInnerCsp(titleSmuggle);
    expect(resTitle.startsWith('<meta http-equiv="Content-Security-Policy"')).toBe(true);

    // 2. `<style>/* <head> */</style>` & `<textarea><head></textarea>` & `<xmp><head></xmp>` & `<script>"<head>"</script>` skipped cleanly
    const rcdataSmuggle =
      '<style>/* <head> */</style><textarea><head></textarea><xmp><head></xmp><script>const x = "<head>";</script><div>ok</div>';
    const resRcdata = injectInnerCsp(rcdataSmuggle);
    expect(resRcdata.startsWith('<meta http-equiv="Content-Security-Policy"')).toBe(true);

    // 3. Quoted attribute smuggling `<div data-x="<head>">` MUST NOT trap CSP inside attribute!
    const attrSmuggle = '<!DOCTYPE html><html lang="en"><div data-x="<head>">body</div></html>';
    const resAttr = injectInnerCsp(attrSmuggle);
    expect(resAttr.startsWith('<!DOCTYPE html><html lang="en"><meta http-equiv="Content-Security-Policy"')).toBe(
      true,
    );
    expect(resAttr).toContain('data-x="<head>"');
  });
});
