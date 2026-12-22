import { describe, expect, it } from "vitest";
import { buildNormalizedApprovalResumeRequest } from "@/server/adapters/backend-adapters";
import {
  buildBackendAuthHeaders,
  createSignedSessionToken,
  verifySignedSessionToken,
} from "@/server/auth/session";
import { canonicalizeJcs, fromBase64UrlUnpadded, sha256CanonicalHex } from "@/server/crypto/jcs";
import { redactObjectForApprovalUi, redactPiiFailClosed } from "@/server/crypto/pii-gateway";
import {
  ApprovalControlPlane,
  PinnedKeyRegistry,
  signDualAuthorityReceipt,
  verifyDualAuthorityChain,
} from "@/server/crypto/receipts";

describe("Cryptographic HITL Control Plane, Dual-Authority Receipts & Zero-Trust Auth", () => {
  it("enforces RFC 8785 JCS deterministic ordering and unpadded base64url", () => {
    expect(canonicalizeJcs({ b: 1, a: [true, null, -0] })).toBe('{"a":[true,null,0],"b":1}');
    expect(() => fromBase64UrlUnpadded("abc=")).toThrow(/INVALID_BASE64URL/);
  });

  it("redacts PII for Human Approval UI and fails CLOSED on detector outage", () => {
    const red = redactObjectForApprovalUi({
      phone: "13812345678",
      email: "zhang@starmall.cn",
      token: "sk-1234567890abcdefghij",
    });
    expect(red.redacted.phone).toBe("[REDACTED_PHONE]");
    expect(red.redacted.email).toBe("[REDACTED_EMAIL]");
    expect(red.redacted.token).toBe("[REDACTED_API_KEY]");
    expect(red.fieldsRedacted.sort()).toEqual(["email", "phone", "token"]);

    // Fail-Closed invariant: detector failure NEVER leaks plaintext!
    const failed = redactPiiFailClosed("Secret 13812345678", { forceFailureForTest: true });
    expect(failed.redactedText).toBe("[REDACTED_PII_GATEWAY_FAIL_CLOSED]");
    expect(failed.redactedText).not.toContain("13812345678");
  });

  it("enforces all 7 atomic resumeApproval checks: Kill Switch, Shedding, SoD, HMAC, TTL, Optimistic Lock, Replay & EMILIA", () => {
    const reg = PinnedKeyRegistry.createDefaultDevRegistry();
    const plane = new ApprovalControlPlane(reg, "test-hmac-secret-32-bytes-minimum");
    const baseOps = {
      killSwitchLevel: "normal" as const,
      sheddedTools: new Set<string>(),
      activePolicyVersion: "policy-v1",
    };

    const ticket = plane.createTicket({
      runId: "run_1",
      sessionId: "sess_1",
      backend: "meowflow",
      tenantId: "tenant_default",
      requesterId: "eng_lin",
      actionType: "commit_order",
      toolName: "erp_commit_project_order",
      targetResourceId: "order:1",
      riskTier: "L2_HIGH_RISK_WRITE",
      rawSummary: "Contact 13812345678 for order commit",
      blastRadiusSummary: "1 order",
      rawProposedArgs: { unit_price_cny: 210, quantity: 400 },
      editableFields: ["unit_price_cny"],
      expectedVersion: 2,
      policyVersion: "policy-v1",
      planHash: sha256CanonicalHex("plan_v2"),
    });

    // PII scrubbed from browser ticket view!
    expect(ticket.summaryRedacted).toContain("[REDACTED_PHONE]");

    // 1. Global Kill Switch blocks ALREADY-SUSPENDED pending ticket!
    const ksRes = plane.resumeApproval({
      request: { ticketId: ticket.ticketId, decision: "approve", hmacChallenge: ticket.hmacChallenge, reason: "" },
      approver: { tenantId: "tenant_default", userId: "dir_chen", roles: ["approver"] },
      ops: { ...baseOps, killSwitchLevel: "global_kill" },
    });
    expect(ksRes.ok).toBe(false);
    expect(ksRes.status).toBe(503);
    expect(ksRes.code).toBe("KILL_SWITCH_ACTIVE");

    // 2. Per-Tool Capability Shedding blocks target tool!
    const shedRes = plane.resumeApproval({
      request: { ticketId: ticket.ticketId, decision: "approve", hmacChallenge: ticket.hmacChallenge, reason: "" },
      approver: { tenantId: "tenant_default", userId: "dir_chen", roles: ["approver"] },
      ops: { ...baseOps, killSwitchLevel: "tool_shedding", sheddedTools: new Set(["erp_commit_project_order"]) },
    });
    expect(shedRes.ok).toBe(false);
    expect(shedRes.code).toBe("TOOL_DEGRADED");

    // 3. Segregation of Duties (SoD) blocks self-approval even if requester has approver role!
    const sodRes = plane.resumeApproval({
      request: { ticketId: ticket.ticketId, decision: "approve", hmacChallenge: ticket.hmacChallenge, reason: "" },
      approver: { tenantId: "tenant_default", userId: "eng_lin", roles: ["approver"] },
      ops: baseOps,
    });
    expect(sodRes.ok).toBe(false);
    expect(sodRes.status).toBe(403);
    expect(sodRes.code).toBe("DENIED_SELF_APPROVAL");

    // 4. Tampered HMAC challenge rejected!
    const tamperRes = plane.resumeApproval({
      request: {
        ticketId: ticket.ticketId,
        decision: "approve",
        hmacChallenge: `${ticket.hmacChallenge.slice(0, -4)}ffff`,
        reason: "",
      },
      approver: { tenantId: "tenant_default", userId: "dir_chen", roles: ["approver"] },
      ops: baseOps,
    });
    expect(tamperRes.ok).toBe(false);
    expect(tamperRes.code).toBe("HMAC_CHALLENGE_TAMPERED");

    // 5. Plan Hash drift rejected!
    const driftRes = plane.resumeApproval({
      request: {
        ticketId: ticket.ticketId,
        decision: "approve",
        hmacChallenge: ticket.hmacChallenge,
        expectedPlanHash: "0".repeat(64),
        reason: "",
      },
      approver: { tenantId: "tenant_default", userId: "dir_chen", roles: ["approver"] },
      ops: baseOps,
    });
    expect(driftRes.ok).toBe(false);
    expect(driftRes.code).toBe("PLAN_HASH_DRIFT");

    // 6. Locked field edit rejected; allowed edit recomputes digest & commits with Ed25519 Dual-Authority!
    const badEdit = plane.resumeApproval({
      request: {
        ticketId: ticket.ticketId,
        decision: "edit_and_approve",
        hmacChallenge: ticket.hmacChallenge,
        expectedPlanHash: ticket.planHash,
        editedArgs: { quantity: 999 }, // NOT in editableFields!
        reason: "",
      },
      approver: { tenantId: "tenant_default", userId: "dir_chen", roles: ["approver"] },
      ops: baseOps,
    });
    expect(badEdit.ok).toBe(false);
    expect(badEdit.code).toBe("EDITED_ARGS_VALIDATION_FAILED");

    const okCommit = plane.resumeApproval({
      request: {
        ticketId: ticket.ticketId,
        decision: "edit_and_approve",
        hmacChallenge: ticket.hmacChallenge,
        expectedPlanHash: ticket.planHash,
        editedArgs: { unit_price_cny: 215 },
        reason: "Adjusted floor price",
      },
      approver: { tenantId: "tenant_default", userId: "dir_chen", roles: ["approver"] },
      ops: baseOps,
    });
    expect(okCommit.ok).toBe(true);
    expect(okCommit.ticket.status).toBe("EXECUTED");
    expect(okCommit.humanReceipt?.receiptType).toBe("human.approval.v1");
    expect(okCommit.agentReceipt?.receiptType).toBe("agent.action.v1");

    // 7. Single-use idempotency blocks replay!
    const replayRes = plane.resumeApproval({
      request: { ticketId: ticket.ticketId, decision: "approve", hmacChallenge: ticket.hmacChallenge, reason: "" },
      approver: { tenantId: "tenant_default", userId: "dir_chen", roles: ["approver"] },
      ops: baseOps,
    });
    expect(replayRes.ok).toBe(false);
    expect(replayRes.status).toBe(409);
    expect(replayRes.code).toBe("IDEMPOTENCY_ALREADY_CONSUMED");
  });

  it("enforces Optimistic Lock, TTL Fail-Closed, EMILIA Reconciliation & PinnedKeyRegistry Confused-Deputy rejection", () => {
    const reg = PinnedKeyRegistry.createDefaultDevRegistry();
    const plane = new ApprovalControlPlane(reg, "test-hmac-secret-32-bytes-minimum");
    const baseOps = {
      killSwitchLevel: "normal" as const,
      sheddedTools: new Set<string>(),
      activePolicyVersion: "policy-v1",
    };

    // Optimistic Lock Conflict
    const tLock = plane.createTicket({
      runId: "run_lock",
      sessionId: "s1",
      backend: "meowwiki",
      tenantId: "tenant_default",
      requesterId: "eng_lin",
      actionType: "edit",
      toolName: "wiki_edit",
      targetResourceId: "slug:a",
      riskTier: "L2_HIGH_RISK_WRITE",
      rawSummary: "Edit",
      blastRadiusSummary: "1 page",
      rawProposedArgs: { x: 1 },
      expectedVersion: 1,
      policyVersion: "policy-v1",
    });
    plane.bumpResourceVersion(tLock.ticketId);
    const conflict = plane.resumeApproval({
      request: { ticketId: tLock.ticketId, decision: "approve", hmacChallenge: tLock.hmacChallenge, reason: "" },
      approver: { tenantId: "tenant_default", userId: "dir_chen", roles: ["approver"] },
      ops: baseOps,
    });
    expect(conflict.code).toBe("OPTIMISTIC_LOCK_CONFLICT");

    // TTL Expiry Fail-Closed (NEVER auto-approves!)
    const tExp = plane.createTicket({
      runId: "run_exp",
      sessionId: "s1",
      backend: "meowflow",
      tenantId: "tenant_default",
      requesterId: "eng_lin",
      actionType: "edit",
      toolName: "order",
      targetResourceId: "o:2",
      riskTier: "L2_HIGH_RISK_WRITE",
      rawSummary: "Expiring",
      blastRadiusSummary: "1",
      rawProposedArgs: { x: 1 },
      expectedVersion: 1,
      policyVersion: "policy-v1",
      ttlSeconds: 10,
    });
    const expRes = plane.resumeApproval({
      request: { ticketId: tExp.ticketId, decision: "approve", hmacChallenge: tExp.hmacChallenge, reason: "" },
      approver: { tenantId: "tenant_default", userId: "dir_chen", roles: ["approver"] },
      ops: baseOps,
      nowMs: Date.now() + 60_000,
    });
    expect(expRes.code).toBe("TICKET_EXPIRED_FAIL_CLOSED");
    expect(expRes.ticket.status).toBe("EXPIRED_CANCELLED");

    // EMILIA Indeterminate state forbids blind retry and requires explicit reconciliation
    const tEmilia = plane.createTicket({
      runId: "run_emilia",
      sessionId: "s1",
      backend: "meowflow",
      tenantId: "tenant_default",
      requesterId: "eng_lin",
      actionType: "pay",
      toolName: "erp_pay",
      targetResourceId: "cn:1",
      riskTier: "L3_CRITICAL_RESTRICTED",
      rawSummary: "Credit note",
      blastRadiusSummary: "1",
      rawProposedArgs: { amount: 12000 },
      expectedVersion: 1,
      policyVersion: "policy-v1",
      simulateIndeterminateCommit: true,
    });
    const r1 = plane.resumeApproval({
      request: { ticketId: tEmilia.ticketId, decision: "approve", hmacChallenge: tEmilia.hmacChallenge, reason: "" },
      approver: { tenantId: "tenant_default", userId: "dir_chen", roles: ["approver"] },
      ops: baseOps,
    });
    expect(r1.code).toBe("INDETERMINATE_RECONCILE_REQUIRED");
    const r2 = plane.resumeApproval({
      request: {
        ticketId: tEmilia.ticketId,
        decision: "approve",
        hmacChallenge: tEmilia.hmacChallenge,
        reconcileAction: "verify_remote_status",
        reason: "",
      },
      approver: { tenantId: "tenant_default", userId: "dir_chen", roles: ["approver"] },
      ops: baseOps,
    });
    expect(r2.ok).toBe(true);
    expect(r2.ticket.status).toBe("EXECUTED");

    // Confused Deputy: valid receipt for Action A rejected when checked against Action B digest!
    const digestA = sha256CanonicalHex({ action: "A" });
    const digestB = sha256CanonicalHex({ action: "B" });
    const hRcpt = signDualAuthorityReceipt(reg, {
      receiptType: "human.approval.v1",
      keyId: "approver-ed25519-k1",
      ticketId: "t1",
      tenantId: "tenant_default",
      policyVersion: "policy-v1",
      expectedVersion: 1,
      actionDigest: digestA,
      idempotencyKey: "k1",
      parentApprovalRef: null,
      previousReceiptHash: "0".repeat(64),
    });
    const aRcpt = signDualAuthorityReceipt(reg, {
      receiptType: "agent.action.v1",
      keyId: "agent-ed25519-k1",
      ticketId: "t1",
      tenantId: "tenant_default",
      policyVersion: "policy-v1",
      expectedVersion: 1,
      actionDigest: digestA,
      idempotencyKey: "k1",
      parentApprovalRef: hRcpt.receiptId,
      previousReceiptHash: sha256CanonicalHex(hRcpt),
    });
    const confused = verifyDualAuthorityChain(reg, {
      humanReceipt: hRcpt,
      agentReceipt: aRcpt,
      expectedActionDigest: digestB,
      activePolicyVersion: "policy-v1",
      expectedTenantId: "tenant_default",
    });
    expect(confused.ok).toBe(false);
    if (!confused.ok) expect(confused.code).toBe("CONFUSED_DEPUTY_DIGEST_MISMATCH");
  });

  it("issues signed HttpOnly session tokens and enforces Zero Token Passthrough across all 7 backends", () => {
    const { token, principal } = createSignedSessionToken("admin");
    expect(verifySignedSessionToken(token)?.userId).toBe("ops_admin");
    expect(verifySignedSessionToken(`${token.slice(0, -2)}00`)).toBeNull();

    const ragHeaders = buildBackendAuthHeaders("meowrag", principal, "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01");
    const wikiHeaders = buildBackendAuthHeaders("meowwiki", principal);
    const gateHeaders = buildBackendAuthHeaders("meowgate", principal);
    expect(ragHeaders.Authorization).not.toBe(wikiHeaders.Authorization); // Independent aud JWTs!
    expect(ragHeaders.traceparent).toContain("4bf92f3577b34da6a3ce929d0e0e4736");
    expect(gateHeaders["X-Audience"]).toBe("meowgate");
    expect(gateHeaders.Authorization).toMatch(/^Bearer v1\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/);
  });

  it("supports 4th HITL decision `respond` skipping tool execution without ever coercing to approved (C-06)", () => {
    const reg = PinnedKeyRegistry.createDefaultDevRegistry();
    const plane = new ApprovalControlPlane(reg, "test-hmac-secret-32-bytes-minimum");
    const baseOps = {
      killSwitchLevel: "normal" as const,
      sheddedTools: new Set<string>(),
      activePolicyVersion: "policy-v1",
    };
    const ticket = plane.createTicket({
      runId: "run_resp_1",
      sessionId: "sess_resp_1",
      backend: "meowflow",
      tenantId: "tenant_default",
      requesterId: "eng_lin",
      actionType: "write_config",
      toolName: "apply_prod_config",
      targetResourceId: "cfg:1",
      riskTier: "L2_HIGH_RISK_WRITE",
      rawSummary: "Update production threshold",
      blastRadiusSummary: "1 config entry",
      rawProposedArgs: { threshold: 90 },
      editableFields: ["threshold"],
      expectedVersion: 1,
      policyVersion: "policy-v1",
    });

    // Empty responseText MUST fail closed with 400 HUMAN_RESPONSE_REQUIRED
    const emptyRes = plane.resumeApproval({
      request: {
        ticketId: ticket.ticketId,
        decision: "respond",
        hmacChallenge: ticket.hmacChallenge,
        responseText: "   ",
        reason: "",
      },
      approver: { tenantId: "tenant_default", userId: "dir_chen", roles: ["approver"] },
      ops: baseOps,
    });
    expect(emptyRes.ok).toBe(false);
    expect(emptyRes.code).toBe("HUMAN_RESPONSE_REQUIRED");

    // Non-empty responseText transitions ticket to RESPONDED_BY_HUMAN with toolExecuted=false
    const okRes = plane.resumeApproval({
      request: {
        ticketId: ticket.ticketId,
        decision: "respond",
        hmacChallenge: ticket.hmacChallenge,
        responseText: "Handled out-of-band; skip automated tool call.",
        reason: "",
      },
      approver: { tenantId: "tenant_default", userId: "dir_chen", roles: ["approver"] },
      ops: baseOps,
    });
    expect(okRes.ok).toBe(true);
    expect(okRes.ticket.status).toBe("RESPONDED_BY_HUMAN");
    expect(okRes.executionOutcome).toMatchObject({
      responded: true,
      toolExecuted: false,
      responseText: "Handled out-of-band; skip automated tool call.",
    });

    // Dispatch adapter maps `respond` faithfully to MeowFlow/MeowHarness & fails closed to `rejected` on binary backends!
    const flowReq = buildNormalizedApprovalResumeRequest({
      backend: "meowflow",
      remoteRunId: "run_1",
      ticketId: ticket.ticketId,
      decision: "respond",
      hmacChallenge: ticket.hmacChallenge,
      reason: "",
      responseText: "Human direct reply",
    });
    expect(flowReq?.body).toMatchObject({ decision: "respond", response_text: "Human direct reply" });

    const harnessReq = buildNormalizedApprovalResumeRequest({
      backend: "meowharness",
      remoteRunId: "run_2",
      ticketId: ticket.ticketId,
      decision: "respond",
      hmacChallenge: ticket.hmacChallenge,
      reason: "",
      responseText: "Human direct reply",
    });
    expect(harnessReq?.body).toMatchObject({ decision: "respond", response_text: "Human direct reply" });

    const voiceReq = buildNormalizedApprovalResumeRequest({
      backend: "meowvoice",
      remoteRunId: "sess_1",
      ticketId: ticket.ticketId,
      decision: "respond",
      hmacChallenge: ticket.hmacChallenge,
      reason: "",
      responseText: "Human direct reply",
    });
    expect(voiceReq?.body.decision).toBe("rejected");
  });
});
