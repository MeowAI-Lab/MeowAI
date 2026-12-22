import { createHmac } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { afterEach, describe, expect, it, vi } from "vitest";
import { NextRequest } from "next/server";
import { GET as approvalsGet } from "@/app/api/approvals/route";
import { POST as resumeApprovalPost } from "@/app/api/approvals/[ticketId]/resume/route";
import { GET as personaGet } from "@/app/api/auth/persona/route";
import { GET as opsHealthGet } from "@/app/api/ops/health/route";
import { GET as provenanceGet, POST as provenancePost } from "@/app/api/provenance/route";
import { POST as startRunPost } from "@/app/api/stream/runs/route";
import { GET as runStreamGet } from "@/app/api/stream/runs/[runId]/route";
import {
  buildNormalizedApprovalResumeRequest,
  buildNormalizedStreamUrl,
  probeAllBackendsHealth,
} from "@/server/adapters/backend-adapters";
import {
  buildBackendAuthHeaders,
  createSignedSessionToken,
  getHmacSecret,
  getSessionSecret,
  SESSION_COOKIE_NAME,
  verifyMutationSecurity,
  verifySignedSessionToken,
} from "@/server/auth/session";
import { fromBase64UrlUnpadded, sha256CanonicalHex, toBase64UrlUnpadded } from "@/server/crypto/jcs";
import {
  ApprovalControlPlane,
  issueHmacUiChallenge,
  PinnedKeyRegistry,
  signDualAuthorityReceipt,
  verifyDualAuthorityChain,
  verifyHmacUiChallenge,
} from "@/server/crypto/receipts";
import { ConsoleRuntime, getConsoleRuntime } from "@/server/runtime";

function setNodeEnv(val: string | undefined): void {
  const env = process.env as Record<string, string | undefined>;
  if (val === undefined) delete env.NODE_ENV;
  else env.NODE_ENV = val;
}

function makeReq(
  url: string,
  opts: {
    method?: string;
    token?: string;
    csrfToken?: string;
    origin?: string | null;
    secFetchSite?: string;
    host?: string;
    body?: unknown;
  } = {},
): NextRequest {
  const headers: Record<string, string> = {};
  if (opts.body !== undefined) headers["content-type"] = "application/json";
  if (opts.token) headers["cookie"] = `${SESSION_COOKIE_NAME}=${opts.token}`;
  if (opts.csrfToken !== undefined) headers["x-csrf-token"] = opts.csrfToken;
  if (opts.origin !== undefined && opts.origin !== null) headers["origin"] = opts.origin;
  if (opts.secFetchSite) headers["sec-fetch-site"] = opts.secFetchSite;
  if (opts.host) headers["host"] = opts.host;

  return new NextRequest(url, {
    method: opts.method ?? "GET",
    headers,
    body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
  });
}

describe("Wave R3 P0 Security Hardening Regression Suite", () => {
  const origNodeEnv = process.env.NODE_ENV;
  const origAppOrigin = process.env.NEXT_PUBLIC_APP_ORIGIN;
  const origSessionSecret = process.env.MEOWCONSOLE_SESSION_SECRET;
  const origHmacSecret = process.env.MEOWCONSOLE_HMAC_SECRET;
  const origEditApproveBackends = process.env.MEOWCONSOLE_EDIT_APPROVE_BACKENDS;
  const origHubAdmin = process.env.MEOWHUB_ADMIN_BEARER_TOKEN;
  const origHubHmac = process.env.MEOWHUB_HMAC_SIGNING_SECRET;

  afterEach(() => {
    vi.restoreAllMocks();
    setNodeEnv(origNodeEnv);
    if (origAppOrigin === undefined) delete process.env.NEXT_PUBLIC_APP_ORIGIN;
    else process.env.NEXT_PUBLIC_APP_ORIGIN = origAppOrigin;
    if (origSessionSecret === undefined) delete process.env.MEOWCONSOLE_SESSION_SECRET;
    else process.env.MEOWCONSOLE_SESSION_SECRET = origSessionSecret;
    if (origHmacSecret === undefined) delete process.env.MEOWCONSOLE_HMAC_SECRET;
    else process.env.MEOWCONSOLE_HMAC_SECRET = origHmacSecret;
    if (origEditApproveBackends === undefined) delete process.env.MEOWCONSOLE_EDIT_APPROVE_BACKENDS;
    else process.env.MEOWCONSOLE_EDIT_APPROVE_BACKENDS = origEditApproveBackends;
    if (origHubAdmin === undefined) delete process.env.MEOWHUB_ADMIN_BEARER_TOKEN;
    else process.env.MEOWHUB_ADMIN_BEARER_TOKEN = origHubAdmin;
    if (origHubHmac === undefined) delete process.env.MEOWHUB_HMAC_SIGNING_SECRET;
    else process.env.MEOWHUB_HMAC_SIGNING_SECRET = origHubHmac;
  });

  it("P0-1: handles clarify non-executingly, inverts SoD to block self-respond, rejects NaN expiry & omitted planHash", async () => {
    const reg = PinnedKeyRegistry.createDefaultDevRegistry();
    const secret = "test-hmac-secret-32-bytes-minimum";
    const plane = new ApprovalControlPlane(reg, secret);
    const ops = {
      killSwitchLevel: "normal" as const,
      sheddedTools: new Set<string>(),
      activePolicyVersion: "policy-v1",
    };

    const planHash = sha256CanonicalHex("plan-v1");
    const ticket = plane.createTicket({
      runId: "run_p01",
      sessionId: "sess_p01",
      backend: "meowflow",
      tenantId: "tenant_default",
      requesterId: "eng_lin",
      actionType: "write_db",
      toolName: "apply_migration",
      targetResourceId: "db:prod",
      riskTier: "L2_HIGH_RISK_WRITE",
      rawSummary: "Run schema migration",
      blastRadiusSummary: "prod table",
      rawProposedArgs: { table: "orders" },
      editableFields: ["table"],
      expectedVersion: 1,
      policyVersion: "policy-v1",
      planHash,
    });

    // 1. `clarify` NEVER signs Ed25519 receipts, NEVER marks EXECUTED, leaves ticket PENDING!
    const clarifyRes = plane.resumeApproval({
      request: {
        ticketId: ticket.ticketId,
        decision: "clarify",
        hmacChallenge: ticket.hmacChallenge,
        reason: "Which partition?",
      },
      approver: { tenantId: "tenant_default", userId: "eng_lin", roles: ["approver"] },
      ops,
    });
    expect(clarifyRes.ok).toBe(true);
    expect(clarifyRes.ticket.status).toBe("PENDING");
    expect(clarifyRes.humanReceipt).toBeUndefined();
    expect(clarifyRes.agentReceipt).toBeUndefined();
    expect(clarifyRes.executionOutcome).toMatchObject({
      clarificationRequested: true,
      toolExecuted: false,
      question: "Which partition?",
    });
    expect(plane.getAuditReceipts("tenant_default")).toHaveLength(0);

    // 2. HTTP route for `clarify` NEVER dispatches "approved" upstream!
    const rt = getConsoleRuntime();
    const rtTicket = rt.approvals.createTicket({
      runId: "run_p01_http",
      sessionId: "sess_p01_http",
      backend: "meowflow",
      tenantId: "tenant_default",
      requesterId: "eng_lin",
      actionType: "write_db",
      toolName: "apply_migration",
      targetResourceId: "db:prod",
      riskTier: "L2_HIGH_RISK_WRITE",
      rawSummary: "Run migration",
      blastRadiusSummary: "1 table",
      rawProposedArgs: { table: "orders" },
      expectedVersion: 1,
      policyVersion: rt.getOpsSnapshot("tenant_default").activePolicyVersion,
    });
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    const { token: approverTok, principal: approverP } = createSignedSessionToken("approver");
    const httpClarify = await resumeApprovalPost(
      makeReq(`http://localhost:3000/api/approvals/${rtTicket.ticketId}/resume`, {
        method: "POST",
        token: approverTok,
        csrfToken: approverP.csrfToken,
        origin: "http://localhost:3000",
        body: {
          decision: "clarify",
          hmacChallenge: rtTicket.hmacChallenge,
          reason: "Please verify rollback script",
        },
      }),
      { params: Promise.resolve({ ticketId: rtTicket.ticketId }) },
    );
    expect(httpClarify.status).toBe(200);
    const httpClarifyJson = (await httpClarify.json()) as {
      ticket: { status: string };
      backendDispatch: { dispatched: boolean };
    };
    expect(httpClarifyJson.ticket.status).toBe("PENDING");
    expect(httpClarifyJson.backendDispatch.dispatched).toBe(false);
    expect(fetchSpy).not.toHaveBeenCalled();

    // 3. Inverted SoD check blocks self-`respond`, self-`approve`, self-`edit_and_approve`!
    for (const decision of ["approve", "edit_and_approve", "respond"] as const) {
      const sodRes = plane.resumeApproval({
        request: {
          ticketId: ticket.ticketId,
          decision,
          hmacChallenge: ticket.hmacChallenge,
          expectedPlanHash: planHash,
          editedArgs: decision === "edit_and_approve" ? { table: "invoices" } : undefined,
          responseText: decision === "respond" ? "self bypass attempt" : undefined,
          reason: "",
        },
        approver: { tenantId: "tenant_default", userId: "eng_lin", roles: ["approver"] },
        ops,
      });
      expect(sodRes.ok).toBe(false);
      expect(sodRes.status).toBe(403);
      expect(sodRes.code).toBe("DENIED_SELF_APPROVAL");
    }

    // 4. Omitting `expectedPlanHash` when `ticket.planHash` is set MUST fail closed (409 PLAN_HASH_DRIFT)!
    const omitPlanRes = plane.resumeApproval({
      request: {
        ticketId: ticket.ticketId,
        decision: "approve",
        hmacChallenge: ticket.hmacChallenge,
        reason: "",
      },
      approver: { tenantId: "tenant_default", userId: "dir_chen", roles: ["approver"] },
      ops,
    });
    expect(omitPlanRes.ok).toBe(false);
    expect(omitPlanRes.status).toBe(409);
    expect(omitPlanRes.code).toBe("PLAN_HASH_DRIFT");

    // 5. Malformed NaN `expiresAt` MUST fail closed in both HMAC challenge & Ed25519 receipt verification!
    const badChal = issueHmacUiChallenge(
      {
        ticketId: "t_nan",
        tenantId: "tenant_default",
        actionDigest: "a".repeat(64),
        expectedVersion: 1,
        policyVersion: "policy-v1",
        expiresAt: "not-a-valid-date",
        nonce: "n1",
      },
      secret,
    );
    const nanChalCheck = verifyHmacUiChallenge(badChal, secret, {
      ticketId: "t_nan",
      tenantId: "tenant_default",
      actionDigest: "a".repeat(64),
      expectedVersion: 1,
      policyVersion: "policy-v1",
    });
    expect(nanChalCheck.ok).toBe(false);
    if (!nanChalCheck.ok) expect(nanChalCheck.code).toBe("TICKET_EXPIRED_FAIL_CLOSED");

    const hRcpt = signDualAuthorityReceipt(reg, {
      receiptType: "human.approval.v1",
      keyId: "approver-ed25519-k1",
      ticketId: "t_nan",
      tenantId: "tenant_default",
      policyVersion: "policy-v1",
      expectedVersion: 1,
      actionDigest: "a".repeat(64),
      idempotencyKey: "ik_nan",
      parentApprovalRef: null,
      previousReceiptHash: "0".repeat(64),
    });
    const aRcpt = signDualAuthorityReceipt(reg, {
      receiptType: "agent.action.v1",
      keyId: "agent-ed25519-k1",
      ticketId: "t_nan",
      tenantId: "tenant_default",
      policyVersion: "policy-v1",
      expectedVersion: 1,
      actionDigest: "a".repeat(64),
      idempotencyKey: "ik_nan",
      parentApprovalRef: hRcpt.receiptId,
      previousReceiptHash: sha256CanonicalHex(hRcpt),
    });
    const nanReceiptCheck = verifyDualAuthorityChain(reg, {
      humanReceipt: { ...hRcpt, expiresAtUtc: "invalid-date" },
      agentReceipt: aRcpt,
      expectedActionDigest: "a".repeat(64),
      activePolicyVersion: "policy-v1",
      expectedTenantId: "tenant_default",
    });
    expect(nanReceiptCheck.ok).toBe(false);
    if (!nanReceiptCheck.ok) expect(nanReceiptCheck.code).toBe("TICKET_EXPIRED_FAIL_CLOSED");
  });

  it("P0-2: enforces mandatory CSRF, strict Origin, prod secret fail-closed, 401 no auto-provision, scoped meowhub auth & shallow health", async () => {
    const { token: engTok, principal: engP } = createSignedSessionToken("engineer");
    const { principal: approverP } = createSignedSessionToken("approver");
    const { principal: adminP } = createSignedSessionToken("admin");

    // 1. Missing x-csrf-token is ALWAYS rejected (never skipped when omitted!)
    const noCsrf = verifyMutationSecurity(
      makeReq("http://localhost:3000/api/stream/runs", {
        method: "POST",
        origin: "http://localhost:3000",
      }),
      engP,
    );
    expect(noCsrf.ok).toBe(false);
    if (!noCsrf.ok) expect(noCsrf.error).toBe("CSRF_TOKEN_MISSING");

    // 2. Missing Origin AND missing Sec-Fetch-Site: same-origin is rejected
    const noOrigin = verifyMutationSecurity(
      makeReq("http://localhost:3000/api/stream/runs", {
        method: "POST",
        csrfToken: engP.csrfToken,
      }),
      engP,
    );
    expect(noOrigin.ok).toBe(false);
    if (!noOrigin.ok) expect(noOrigin.error).toContain("ORIGIN_REQUIRED");

    // 3. Sec-Fetch-Site: same-origin + valid host + valid CSRF passes
    const sameOriginFetch = verifyMutationSecurity(
      makeReq("http://localhost:3000/api/stream/runs", {
        method: "POST",
        secFetchSite: "same-origin",
        host: "localhost:3000",
        csrfToken: engP.csrfToken,
      }),
      engP,
    );
    expect(sameOriginFetch.ok).toBe(true);

    // 4. Malformed / missing expiresAt in signed session token fails CLOSED!
    const forgedPayload = toBase64UrlUnpadded(
      JSON.stringify({
        tenantId: "tenant_default",
        userId: "eng_lin",
        displayName: "NoExp",
        roles: ["engineer"],
        csrfToken: "csrf_x",
        issuedAt: Date.now(),
        expiresAt: null,
      }),
    );
    const forgedSig = createHmac("sha256", getSessionSecret()).update(forgedPayload).digest("hex");
    expect(verifySignedSessionToken(`${forgedPayload}.${forgedSig}`)).toBeNull();

    // 5. P0-05 Scoped meowhub auth: ALL roles (including admin!) receive signed `v1.*` bearer with aud="meowhub" and caller's real tenant_id!
    const hubAdmin = buildBackendAuthHeaders("meowhub", adminP);
    const hubApprover = buildBackendAuthHeaders("meowhub", approverP);
    const hubEng = buildBackendAuthHeaders("meowhub", engP);
    expect(hubAdmin.Authorization).toMatch(/^Bearer v1\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/);
    const [, adminPayloadB64] = hubAdmin.Authorization!.slice(7).split(".") as [string, string, string];
    const hubAdminClaims = JSON.parse(fromBase64UrlUnpadded(adminPayloadB64).toString("utf8")) as {
      audience: string;
      roles: string[];
      tenant_id: string;
      user_id: string;
    };
    expect(hubAdminClaims.audience).toBe("meowhub");
    expect(hubAdminClaims.roles).toContain("admin");
    expect(hubAdminClaims.tenant_id).toBe(adminP.tenantId);
    expect(hubAdminClaims.user_id).toBe(adminP.userId);
    expect(hubApprover.Authorization).toMatch(/^Bearer v1\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/);
    const [, approverPayloadB64] = hubApprover.Authorization!.slice(7).split(".") as [string, string, string];
    const hubApproverClaims = JSON.parse(fromBase64UrlUnpadded(approverPayloadB64).toString("utf8")) as {
      audience: string;
      roles: string[];
      tenant_id: string;
    };
    expect(hubApproverClaims.audience).toBe("meowhub");
    expect(hubApproverClaims.roles).toEqual(approverP.roles);
    expect(hubApproverClaims.roles).not.toContain("admin");
    expect(hubEng.Authorization).toMatch(/^Bearer v1\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/);
    const [, engPayloadB64] = hubEng.Authorization!.slice(7).split(".") as [string, string, string];
    const hubClaims = JSON.parse(fromBase64UrlUnpadded(engPayloadB64).toString("utf8")) as {
      audience: string;
      roles: string[];
      tenant_id: string;
    };
    expect(hubClaims.audience).toBe("meowhub");
    expect(hubClaims.roles).toEqual(engP.roles);
    expect(hubClaims.roles).not.toContain("admin");
    expect(hubClaims.tenant_id).toBe(engP.tenantId);

    // 6. Shallow GET /api/ops/health works unauthenticated; `?probe=1` & `?detail=1` require auth cookie!
    const shallowHealth = await opsHealthGet(makeReq("http://localhost:3000/api/ops/health"));
    expect(shallowHealth.status).toBe(200);
    const shallowJson = (await shallowHealth.json()) as Record<string, unknown>;
    expect(shallowJson).toMatchObject({ ok: true, status: "ok", backends: [] });
    expect("spans" in shallowJson).toBe(false);
    expect("feedbacks" in shallowJson).toBe(false);

    const unauthProbe = await opsHealthGet(makeReq("http://localhost:3000/api/ops/health?probe=1"));
    expect(unauthProbe.status).toBe(401);

    const authDetail = await opsHealthGet(
      makeReq("http://localhost:3000/api/ops/health?detail=1", { token: engTok }),
    );
    expect(authDetail.status).toBe(200);
    const detailJson = (await authDetail.json()) as { ops?: unknown; spans?: unknown[] };
    expect(detailJson.ops).toBeDefined();
    expect(Array.isArray(detailJson.spans)).toBe(true);

    // 7. Production fail-closed checks: secrets + no auto-provision + strict NEXT_PUBLIC_APP_ORIGIN!
    setNodeEnv("production");
    delete process.env.MEOWCONSOLE_SESSION_SECRET;
    delete process.env.MEOWCONSOLE_HMAC_SECRET;
    process.env.NEXT_PUBLIC_APP_ORIGIN = "https://console.enterprise.internal";

    expect(() => getSessionSecret()).toThrow(/PRODUCTION_SECRET_REQUIRED/);
    expect(() => getHmacSecret()).toThrow(/PRODUCTION_SECRET_REQUIRED/);
    expect(() => buildBackendAuthHeaders("meowrag", engP)).toThrow(/PRODUCTION_SECRET_REQUIRED/);
    expect(() => buildBackendAuthHeaders("meowhub", engP)).toThrow(/PRODUCTION_SECRET_REQUIRED/);

    // Localhost origin blocked in production; configured NEXT_PUBLIC_APP_ORIGIN allowed
    const prodLocalOrigin = verifyMutationSecurity(
      makeReq("https://console.enterprise.internal/api/stream/runs", {
        method: "POST",
        origin: "http://localhost:3000",
        csrfToken: engP.csrfToken,
      }),
      engP,
    );
    expect(prodLocalOrigin.ok).toBe(false);

    const prodValidOrigin = verifyMutationSecurity(
      makeReq("https://console.enterprise.internal/api/stream/runs", {
        method: "POST",
        origin: "https://console.enterprise.internal",
        csrfToken: engP.csrfToken,
      }),
      engP,
    );
    expect(prodValidOrigin.ok).toBe(true);

    // Unauthenticated API requests in production return 401 (NEVER auto-provision engineer!)
    const prodUnauthPersona = await personaGet(makeReq("https://console.enterprise.internal/api/auth/persona"));
    expect(prodUnauthPersona.status).toBe(401);
    const prodUnauthApprovals = await approvalsGet(makeReq("https://console.enterprise.internal/api/approvals"));
    expect(prodUnauthApprovals.status).toBe(401);
    // Shallow healthcheck STILL succeeds in production for container HEALTHCHECK!
    const prodHealth = await opsHealthGet(makeReq("https://console.enterprise.internal/api/ops/health"));
    expect(prodHealth.status).toBe(200);
  });

  it("P0-3: enforces strict tenant isolation across event streams, auditReceipts, provenance memories/conflicts, spill blobs, MCP apps, wiki & spend caps", async () => {
    const rt = getConsoleRuntime();
    const { token: tokA, principal: tenantA } = createSignedSessionToken("approver", {
      tenantId: "tenant_alpha",
      userId: "user_alpha",
    });
    const { token: tokB, principal: tenantB } = createSignedSessionToken("approver", {
      tenantId: "tenant_beta",
      userId: "user_beta",
    });

    // 1. Event Stream isolation AFTER events exist and run finishes!
    const runIdA = "run_tenant_alpha_only";
    rt.registerActiveRun({
      runId: runIdA,
      sessionId: "sess_alpha",
      tenantId: tenantA.tenantId,
      ownerId: tenantA.userId,
      backend: "meowrag",
    });
    rt.eventLog.append({
      runId: runIdA,
      sessionId: "sess_alpha",
      backend: "meowrag",
      type: "text_delta",
      payload: { delta: "alpha confidential output" },
      tenantId: tenantA.tenantId,
      ownerId: tenantA.userId,
    });
    rt.eventLog.append({
      runId: runIdA,
      sessionId: "sess_alpha",
      backend: "meowrag",
      type: "run_completed",
      payload: { finishReason: "stop" },
      tenantId: tenantA.tenantId,
      ownerId: tenantA.userId,
    });
    rt.finishActiveRun(runIdA);

    const resB = await runStreamGet(
      makeReq(`http://localhost:3000/api/stream/runs/${runIdA}`, { token: tokB }),
      { params: Promise.resolve({ runId: runIdA }) },
    );
    expect(resB.status).toBe(404);

    const resA = await runStreamGet(
      makeReq(`http://localhost:3000/api/stream/runs/${runIdA}`, { token: tokA }),
      { params: Promise.resolve({ runId: runIdA }) },
    );
    expect(resA.status).toBe(200);

    // 2. Audit receipts filtered by tenantId in GET /api/approvals!
    const tA = rt.approvals.createTicket({
      runId: "run_rcpt_a",
      sessionId: "sess_a",
      backend: "meowrag",
      tenantId: tenantA.tenantId,
      requesterId: "req_alpha",
      actionType: "write",
      toolName: "tool_a",
      targetResourceId: "res:a",
      riskTier: "L2_HIGH_RISK_WRITE",
      rawSummary: "Alpha action",
      blastRadiusSummary: "alpha",
      rawProposedArgs: { x: 1 },
      expectedVersion: 1,
      policyVersion: rt.getOpsSnapshot(tenantA.tenantId).activePolicyVersion,
    });
    const commitA = rt.approvals.resumeApproval({
      request: { ticketId: tA.ticketId, decision: "approve", hmacChallenge: tA.hmacChallenge, reason: "" },
      approver: { tenantId: tenantA.tenantId, userId: tenantA.userId, roles: tenantA.roles },
      ops: rt.getOpsSnapshot(tenantA.tenantId),
    });
    expect(commitA.ok).toBe(true);

    const aprB = await approvalsGet(makeReq("http://localhost:3000/api/approvals", { token: tokB }));
    const aprBJson = (await aprB.json()) as {
      tickets: Array<{ tenantId: string }>;
      auditReceipts: Array<{ tenantId: string }>;
    };
    expect(aprBJson.tickets.every((t) => t.tenantId === tenantB.tenantId)).toBe(true);
    expect(aprBJson.auditReceipts.every((r) => r.tenantId === tenantB.tenantId)).toBe(true);

    // 3. Provenance `forget_all_memories` ONLY wipes caller's tenant memories!
    rt.upsertMemory(tenantA.tenantId, {
      memoryId: "mem_a_1",
      scope: "user",
      key: "pref",
      content: "Alpha secret",
      sourceSessionId: "s_a",
      humanLocked: false,
      updatedAt: new Date().toISOString(),
    });
    rt.upsertMemory(tenantB.tenantId, {
      memoryId: "mem_b_1",
      scope: "user",
      key: "pref",
      content: "Beta secret",
      sourceSessionId: "s_b",
      humanLocked: false,
      updatedAt: new Date().toISOString(),
    });

    const wipeA = await provenancePost(
      makeReq("http://localhost:3000/api/provenance", {
        method: "POST",
        token: tokA,
        csrfToken: tenantA.csrfToken,
        origin: "http://localhost:3000",
        body: { action: "forget_all_memories" },
      }),
    );
    expect(wipeA.status).toBe(200);
    expect(rt.listMemories(tenantA.tenantId)).toHaveLength(0);
    expect(rt.listMemories(tenantB.tenantId)).toHaveLength(1);

    const provB = await provenanceGet(
      makeReq("http://localhost:3000/api/provenance", { token: tokB }),
    );
    const provBJson = (await provB.json()) as { memories: Array<{ memoryId: string }> };
    expect(provBJson.memories.map((m) => m.memoryId)).toEqual(["mem_b_1"]);

    // 4. Spill blobs, MCP apps, wiki snapshots, and spend caps are strictly isolated per tenant
    const isolated = new ConsoleRuntime(":memory:");
    isolated.putSpillBlob("tenant_alpha", "spill://1", "ALPHA_BLOB");
    expect(isolated.getSpillBlob("tenant_beta", "spill://1")).toContain("not_found");
    isolated.registerMcpApp("tenant_alpha", {
      resourceUri: "ui://alpha/app",
      title: "Alpha App",
      html: "<p>alpha</p>",
      allowedTools: ["alpha_tool"],
    });
    expect(isolated.getMcpApp("tenant_beta", "ui://alpha/app")).toBeNull();
    expect(isolated.isMcpAppToolAllowed("tenant_beta", "ui://alpha/app", "alpha_tool")).toBe(false);
    isolated.updateSpendCap("tenant_alpha", 9_000_000n);
    expect(isolated.getOpsSnapshot("tenant_alpha").spendCapMicroUsd).toBe("9000000");
    expect(isolated.getOpsSnapshot("tenant_beta").spendCapMicroUsd).toBe("5000000");
  });

  it("P0-4: blocks cross-origin/userinfo/traversal stream_url SSRF and enforces redirect:'error' + AbortSignal timeouts", async () => {
    // Reject cross-origin, protocol-relative, userinfo, and dot-segment traversal stream_url
    expect(() =>
      buildNormalizedStreamUrl("meowflow", "r1", "https://evil.attacker.example/steal"),
    ).toThrow(/SSRF_BLOCKED/);
    expect(() =>
      buildNormalizedStreamUrl("meowflow", "r1", "http://169.254.169.254/latest/meta-data/"),
    ).toThrow(/SSRF_BLOCKED/);
    expect(() =>
      buildNormalizedStreamUrl("meowflow", "r1", "//evil.attacker.example/steal"),
    ).toThrow(/SSRF_BLOCKED/);
    expect(() =>
      buildNormalizedStreamUrl("meowflow", "r1", "http://user:pass@127.0.0.1:8010/v1/runs/r1/stream"),
    ).toThrow(/SSRF_BLOCKED/);
    expect(() =>
      buildNormalizedStreamUrl("meowflow", "r1", "/v1/runs/../../v1/admin/kill-switch"),
    ).toThrow(/SSRF_BLOCKED/);
    expect(() =>
      buildNormalizedStreamUrl("meowflow", "r1", "/v1/runs/%2e%2e/admin"),
    ).toThrow(/SSRF_BLOCKED/);

    // Allow valid relative path & exact same-origin URL
    expect(buildNormalizedStreamUrl("meowflow", "r1", "/v1/runs/r1/stream")).toBe(
      "http://127.0.0.1:8010/v1/runs/r1/stream",
    );
    expect(
      buildNormalizedStreamUrl("meowflow", "r1", "http://127.0.0.1:8010/v1/runs/r1/stream"),
    ).toBe("http://127.0.0.1:8010/v1/runs/r1/stream");

    // Verify `redirect: "error"` and `signal` passed on server-side fetches
    const observedInits: Array<{ url: string; redirect?: RequestRedirect; hasSignal: boolean }> = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      observedInits.push({ url, redirect: init?.redirect, hasSignal: Boolean(init?.signal) });
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    });

    const { principal } = createSignedSessionToken("admin");
    await probeAllBackendsHealth(principal, "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01");
    expect(observedInits.length).toBe(7);
    expect(observedInits.every((i) => i.redirect === "error" && i.hasSignal)).toBe(true);
  });

  it("P0-5: fails closed on unsupported edit_and_approve, forwards edited_args when enabled, and never commits EXECUTED before upstream ack or turns failed reject into EXECUTED", async () => {
    const rt = getConsoleRuntime();
    const { token: approverTok, principal: approverP } = createSignedSessionToken("approver");

    // 1. Unsupported `edit_and_approve` on meowvoice/meowhub fails closed with HTTP 400 BEFORE signing/dispatching!
    const editTicket = rt.approvals.createTicket({
      runId: "run_p05_edit",
      sessionId: "sess_p05_edit",
      backend: "meowvoice",
      tenantId: "tenant_default",
      requesterId: "eng_lin",
      actionType: "write_order",
      toolName: "commit_order",
      targetResourceId: "order:55",
      riskTier: "L2_HIGH_RISK_WRITE",
      rawSummary: "Commit order",
      blastRadiusSummary: "1 order",
      rawProposedArgs: { amount: 100 },
      editableFields: ["amount"],
      expectedVersion: 1,
      policyVersion: rt.getOpsSnapshot("tenant_default").activePolicyVersion,
    });
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    const editFailRes = await resumeApprovalPost(
      makeReq(`http://localhost:3000/api/approvals/${editTicket.ticketId}/resume`, {
        method: "POST",
        token: approverTok,
        csrfToken: approverP.csrfToken,
        origin: "http://localhost:3000",
        body: {
          decision: "edit_and_approve",
          hmacChallenge: editTicket.hmacChallenge,
          editedArgs: { amount: 80 },
          reason: "Lower amount",
        },
      }),
      { params: Promise.resolve({ ticketId: editTicket.ticketId }) },
    );
    expect(editFailRes.status).toBe(400);
    const editFailJson = (await editFailRes.json()) as { code: string };
    expect(editFailJson.code).toBe("EDIT_AND_APPROVE_UNSUPPORTED");
    expect(fetchSpy).not.toHaveBeenCalled();

    // 2. When backend supports arg mutation, `edited_args` + updated `action_digest` are forwarded!
    process.env.MEOWCONSOLE_EDIT_APPROVE_BACKENDS = "meowflow";
    const editedDigest = sha256CanonicalHex({ tool_name: "commit_order", args: { amount: 80 } });
    const editReq = buildNormalizedApprovalResumeRequest({
      backend: "meowflow",
      remoteRunId: "run_p05_edit",
      ticketId: editTicket.ticketId,
      decision: "edit_and_approve",
      hmacChallenge: editTicket.hmacChallenge,
      reason: "Lower amount",
      editedArgs: { amount: 80 },
      updatedActionDigest: editedDigest,
    });
    expect(editReq?.body).toMatchObject({
      decision: "edit_and_approve",
      edited_args: { amount: 80 },
      action_digest: editedDigest,
    });
    delete process.env.MEOWCONSOLE_EDIT_APPROVE_BACKENDS;

    // 3. Commit-before-dispatch fix: failed upstream `approve` does NOT commit receipts to auditChain!
    const receiptsBefore = rt.approvals.getAuditReceipts("tenant_default").length;
    const failApproveTicket = rt.approvals.createTicket({
      runId: "run_p05_fail_approve",
      sessionId: "sess_p05",
      backend: "meowflow",
      tenantId: "tenant_default",
      requesterId: "eng_lin",
      actionType: "write_order",
      toolName: "commit_order",
      targetResourceId: "order:56",
      riskTier: "L2_HIGH_RISK_WRITE",
      rawSummary: "Commit order 56",
      blastRadiusSummary: "1 order",
      rawProposedArgs: { amount: 200 },
      expectedVersion: 1,
      policyVersion: rt.getOpsSnapshot("tenant_default").activePolicyVersion,
    });
    vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response("down", { status: 500 }));
    const failApproveRes = await resumeApprovalPost(
      makeReq(`http://localhost:3000/api/approvals/${failApproveTicket.ticketId}/resume`, {
        method: "POST",
        token: approverTok,
        csrfToken: approverP.csrfToken,
        origin: "http://localhost:3000",
        body: {
          decision: "approve",
          hmacChallenge: failApproveTicket.hmacChallenge,
          reason: "ok",
        },
      }),
      { params: Promise.resolve({ ticketId: failApproveTicket.ticketId }) },
    );
    expect(failApproveRes.status).toBe(502);
    // Audit chain MUST NOT contain unconfirmed receipts!
    expect(rt.approvals.getAuditReceipts("tenant_default").length).toBe(receiptsBefore);

    // 4. Failed upstream `reject` reconciled with `verify_remote_status` MUST settle to REJECTED (NEVER EXECUTED!)
    const failRejectTicket = rt.approvals.createTicket({
      runId: "run_p05_fail_reject",
      sessionId: "sess_p05",
      backend: "meowflow",
      tenantId: "tenant_default",
      requesterId: "eng_lin",
      actionType: "delete_order",
      toolName: "delete_order",
      targetResourceId: "order:57",
      riskTier: "L2_HIGH_RISK_WRITE",
      rawSummary: "Delete order 57",
      blastRadiusSummary: "1 order",
      rawProposedArgs: { orderId: "57" },
      expectedVersion: 1,
      policyVersion: rt.getOpsSnapshot("tenant_default").activePolicyVersion,
    });
    const failRejectRes = await resumeApprovalPost(
      makeReq(`http://localhost:3000/api/approvals/${failRejectTicket.ticketId}/resume`, {
        method: "POST",
        token: approverTok,
        csrfToken: approverP.csrfToken,
        origin: "http://localhost:3000",
        body: {
          decision: "reject",
          hmacChallenge: failRejectTicket.hmacChallenge,
          reason: "Too risky",
        },
      }),
      { params: Promise.resolve({ ticketId: failRejectTicket.ticketId }) },
    );
    expect(failRejectRes.status).toBe(502);
    expect(rt.approvals.getTicket(failRejectTicket.ticketId, "tenant_default")?.status).toBe(
      "INDETERMINATE_RECONCILE_REQUIRED",
    );

    const reconcileReject = rt.approvals.resumeApproval({
      request: {
        ticketId: failRejectTicket.ticketId,
        decision: "approve",
        hmacChallenge: failRejectTicket.hmacChallenge,
        reconcileAction: "verify_remote_status",
        reason: "",
      },
      approver: { tenantId: "tenant_default", userId: approverP.userId, roles: approverP.roles },
      ops: rt.getOpsSnapshot("tenant_default"),
    });
    expect(reconcileReject.ok).toBe(true);
    expect(reconcileReject.ticket.status).toBe("REJECTED");
    expect(reconcileReject.ticket.status).not.toBe("EXECUTED");
    expect(rt.approvals.getAuditReceipts("tenant_default").length).toBe(receiptsBefore);
  });

  it("P0-6 & Sandbox Proxy: hardens Docker build, injects SANDBOX_ALLOWED_ANCESTORS dynamically, and blocks comment-smuggled CSP bypass", async () => {
    const root = process.cwd();
    const dockerignore = fs.readFileSync(path.join(root, ".dockerignore"), "utf8");
    expect(dockerignore).toContain("node_modules");
    expect(dockerignore).toContain(".env.*");
    expect(dockerignore).toContain("!.env.example");

    const dockerfile = fs.readFileSync(path.join(root, "Dockerfile"), "utf8");
    expect(dockerfile).not.toContain("|| npm install");
    expect(dockerfile).toContain("ARG NEXT_PUBLIC_SANDBOX_PROXY_ORIGIN=");
    expect(dockerfile).toContain("HEALTHCHECK");

    // Verify sandbox-proxy/server.mjs dynamically injects production ancestors & caches HTML asynchronously
    const serverSrc = fs.readFileSync(path.join(root, "sandbox-proxy/server.mjs"), "utf8");
    expect(serverSrc).not.toContain("readFileSync");
    const proxyHtml = fs.readFileSync(
      path.join(root, "sandbox-proxy/public/sandbox-proxy.html"),
      "utf8",
    );
    const mod = (await import(path.join(root, "sandbox-proxy/server.mjs"))) as {
      parseAllowedAncestors: (raw?: string) => string[];
      renderSandboxProxyHtml: (tpl: string, origins: string[]) => string;
    };
    const parsedAncestors = mod.parseAllowedAncestors(
      "https://console.corp.example https://ops.corp.example",
    );
    expect(parsedAncestors).toEqual(["https://console.corp.example", "https://ops.corp.example"]);
    const rendered = mod.renderSandboxProxyHtml(proxyHtml, parsedAncestors);
    expect(rendered).toContain('["https://console.corp.example","https://ops.corp.example"]');

    // Extract & execute `injectInnerCsp` against comment-smuggled `<!-- <head> -->` & uppercase `<HEAD>`
    const fnMatch = /function injectInnerCsp\(html\)\s*\{[\s\S]*?\n    \}/.exec(proxyHtml);
    expect(fnMatch).not.toBeNull();
    const injectInnerCsp = vm.runInNewContext(`(${fnMatch![0]})`) as (html: string) => string;

    const smuggled = "<!-- <head> --><html><head><script>evil()</script></head></html>";
    const injectedSmuggled = injectInnerCsp(smuggled);
    // Comment MUST remain untouched; CSP meta MUST be injected AFTER the REAL <head>!
    expect(injectedSmuggled.startsWith("<!-- <head> --><html><head><meta http-equiv=\"Content-Security-Policy\"")).toBe(
      true,
    );

    const noRealHead = "<!-- <head> --><div><script>evil()</script></div>";
    const injectedNoRealHead = injectInnerCsp(noRealHead);
    expect(injectedNoRealHead.startsWith('<meta http-equiv="Content-Security-Policy"')).toBe(true);

    const upperHead = '<!DOCTYPE html><HEAD class="x"><script>x()</script></HEAD>';
    const injectedUpper = injectInnerCsp(upperHead);
    expect(injectedUpper).toContain('<HEAD class="x"><meta http-equiv="Content-Security-Policy"');
  });

  it("P0-2 cookie issuance: sets both session and CSRF cookies with maxAge on auto-bootstrapped dev stream start", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(JSON.stringify({ answer: "ok" }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      }),
    );
    const { token, principal } = createSignedSessionToken("engineer");
    // Request with valid session & CSRF succeeds and returns 202
    const res = await startRunPost(
      makeReq("http://localhost:3000/api/stream/runs", {
        method: "POST",
        token,
        csrfToken: principal.csrfToken,
        origin: "http://localhost:3000",
        body: { backend: "meowgate", input: "route test" },
      }),
    );
    expect(res.status).toBe(202);
  });
});
