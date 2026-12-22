import { createHmac } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  applyCanonicalStreamEvent,
  bumpRunRevision,
  createInitialRunState,
} from "@/client/store/stream-reducer";
import {
  buildNormalizedAbortUrl,
  buildNormalizedApprovalResumeRequest,
  buildNormalizedKillSwitchRequest,
  buildNormalizedStartRequest,
  buildNormalizedSteerRequest,
  buildNormalizedStreamUrl,
  getBackendRegistry,
  normalizeBackendSseFrame,
} from "@/server/adapters/backend-adapters";
import { buildBackendAuthHeaders, createSignedSessionToken } from "@/server/auth/session";
import {
  canonicalizeJcs,
  fromBase64UrlUnpadded,
  sha256CanonicalHex,
  toBase64UrlUnpadded,
} from "@/server/crypto/jcs";
import {
  DEFAULT_MEOWHUB_HITL_HMAC_SECRET,
  DEFAULT_MEOWVOICE_HITL_HMAC_SECRET,
  verifyHmacUiChallenge,
} from "@/server/crypto/receipts";
import { ConsoleRuntime } from "@/server/runtime";
import { DurableEventLog, SSE_RESPONSE_HEADERS } from "@/server/streaming/event-log";
import { parseOrCreateTraceparent } from "@/server/telemetry/otel";

describe("Gapless SSE Replay, 3D Convergent Stream Reducer & 7-Backend Contract Adapters", () => {
  it("replays missed SSE events cleanly via Last-Event-ID with initial ping and zero duplicates", async () => {
    const log = new DurableEventLog(":memory:");
    log.append({ runId: "r1", sessionId: "s1", backend: "meowrag", type: "run_started", payload: {} });
    log.append({ runId: "r1", sessionId: "s1", backend: "meowrag", type: "text_delta", payload: { delta: "你好" } });
    log.append({ runId: "r1", sessionId: "s1", backend: "meowrag", type: "text_delta", payload: { delta: "MeowConsole" } });
    log.append({ runId: "r1", sessionId: "s1", backend: "meowrag", type: "run_completed", payload: { finishReason: "stop" } });

    expect(SSE_RESPONSE_HEADERS["X-Accel-Buffering"]).toBe("no");
    const ctrl = new AbortController();
    const stream = log.createSseResponseStream({
      runId: "r1",
      lastEventId: 2,
      signal: ctrl.signal,
    });
    const reader = stream.getReader();
    const decoder = new TextDecoder();
    let full = "";
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      full += decoder.decode(value, { stream: true });
    }

    expect(full.startsWith(": ping\n\n")).toBe(true);
    expect(full).not.toContain("id: 1\n");
    expect(full).not.toContain("id: 2\n");
    expect(full).toContain("id: 3\n");
    expect(full).toContain("id: 4\n");
  });

  it("enforces 3D convergent dedup, monotonic revision barge-in, tool state rank & reasoning-only detection", () => {
    let st = createInitialRunState({ runId: "r2", sessionId: "s2", backend: "meowrag" });

    // Start + Tool terminal -> stale partial-call MUST NOT clobber output-available!
    st = applyCanonicalStreamEvent(st, {
      seq: 1,
      epoch: 1,
      revision: 0,
      ts: 1000,
      runId: "r2",
      sessionId: "s2",
      backend: "meowrag",
      textBytes: 0,
      type: "tool_call_start",
      payload: { toolCallId: "tc1", toolName: "kb_search", riskTier: "L0_READ" },
    });
    st = applyCanonicalStreamEvent(st, {
      seq: 2,
      epoch: 1,
      revision: 0,
      ts: 1001,
      runId: "r2",
      sessionId: "s2",
      backend: "meowrag",
      textBytes: 0,
      type: "tool_call_result",
      payload: { toolCallId: "tc1", state: "output-available", outputPreview: "ok" },
    });
    // Duplicate seq 2 ignored
    const afterDup = applyCanonicalStreamEvent(st, {
      seq: 2,
      epoch: 1,
      revision: 0,
      ts: 1002,
      runId: "r2",
      sessionId: "s2",
      backend: "meowrag",
      textBytes: 0,
      type: "tool_call_result",
      payload: { toolCallId: "tc1", state: "output-error", outputPreview: "stale" },
    });
    expect(afterDup).toBe(st);

    // User Steer bumps revision -> late frame with revision=0 MUST be discarded!
    st = bumpRunRevision(st);
    expect(st.activeRevision).toBe(1);
    const afterStale = applyCanonicalStreamEvent(st, {
      seq: 3,
      epoch: 1,
      revision: 0,
      ts: 1003,
      runId: "r2",
      sessionId: "s2",
      backend: "meowrag",
      textBytes: 4,
      type: "text_delta",
      payload: { delta: "旧流帧" },
    });
    expect(afterStale.message.parts.filter((p) => p.type === "text")).toHaveLength(0);

    // Open Notebook 3-State Settlement: user abort preserves previously received text!
    st = applyCanonicalStreamEvent(st, {
      seq: 4,
      epoch: 1,
      revision: 1,
      ts: 1004,
      runId: "r2",
      sessionId: "s2",
      backend: "meowrag",
      textBytes: 9,
      type: "text_delta",
      payload: { delta: "保留内容" },
    });
    st = applyCanonicalStreamEvent(st, {
      seq: 5,
      epoch: 1,
      revision: 1,
      ts: 1005,
      runId: "r2",
      sessionId: "s2",
      backend: "meowrag",
      textBytes: 9,
      type: "run_aborted",
      payload: { finishReason: "user-stop" },
    });
    expect(st.turnState).toBe("resumable");
    expect(st.message.parts.some((p) => p.type === "text" && p.text === "保留内容")).toBe(true);

    // Reasoning-Only Empty-Answer detection
    let stThink = createInitialRunState({ runId: "r3", sessionId: "s3", backend: "meowrag" });
    stThink = applyCanonicalStreamEvent(stThink, {
      seq: 1,
      epoch: 1,
      revision: 0,
      ts: 1000,
      runId: "r3",
      sessionId: "s3",
      backend: "meowrag",
      textBytes: 0,
      type: "thinking_delta",
      payload: { blockId: "t1", delta: "深度思考完但耗尽了 max_tokens" },
    });
    stThink = applyCanonicalStreamEvent(stThink, {
      seq: 2,
      epoch: 1,
      revision: 0,
      ts: 1001,
      runId: "r3",
      sessionId: "s3",
      backend: "meowrag",
      textBytes: 0,
      type: "run_completed",
      payload: { finishReason: "stop" },
    });
    expect(stThink.message.reasoningOnlyEmptyAnswer).toBe(true);
  });

  it("normalizes all 7 sibling backend APIs & SSE envelopes cleanly", () => {
    expect(buildNormalizedStartRequest({ backend: "meowrag", input: "q", sessionId: "s" }).body).toHaveProperty("question", "q");
    expect(buildNormalizedStartRequest({ backend: "meowflow", input: "q", sessionId: "s" }).body).toHaveProperty("query", "q");
    expect(buildNormalizedStartRequest({ backend: "meowharness", input: "q", sessionId: "s", mode: "plan" }).body).toMatchObject({ prompt: "q", mode: "plan" });
    expect(buildNormalizedStartRequest({ backend: "meowgate", input: "q", sessionId: "s" }).body).toHaveProperty("text", "q");

    expect(buildNormalizedAbortUrl("meowrag", "r1")).toContain("/cancel");
    expect(buildNormalizedAbortUrl("meowflow", "r1")).toContain("/abort");
    expect(buildNormalizedAbortUrl("meowharness", "r1")).toContain("/abort");

    // All 7 backends standardized on `/healthz` + unified `{level, reason}` Kill Switch via MeowCore
    const registry = getBackendRegistry();
    for (const cfg of Object.values(registry)) {
      expect(cfg.healthPath).toBe("/healthz");
      expect(cfg.supportsKillSwitch).toBe(true);
      expect(buildNormalizedKillSwitchRequest(cfg.kind, "global_kill", "inc")?.body).toEqual({
        level: "global_kill",
        reason: "inc",
      });
    }
    expect(buildNormalizedKillSwitchRequest("meowflow", "tool_shedding", "inc")?.body).toEqual({
      level: "tool_shedding",
      reason: "inc",
    });

    // Wrapped MeowFlow RunEvent vs Raw MeowRAG payload
    const flowNorm = normalizeBackendSseFrame({
      backend: "meowflow",
      eventName: "token_delta",
      rawData: { seq: 3, run_id: "r1", event_type: "token_delta", payload: { delta: "hi" } },
    });
    expect(flowNorm).toEqual({ type: "text_delta", payload: { delta: "hi" } });

    // MeowHub `text_delta` with `{ content }` and MeowVoice `run_completed`
    const hubNorm = normalizeBackendSseFrame({
      backend: "meowhub",
      eventName: "text_delta",
      rawData: { seq: 2, run_id: "mhs_1", event_type: "text_delta", payload: { content: "hi" } },
    });
    expect(hubNorm).toEqual({ type: "text_delta", payload: { delta: "hi" } });

    const voiceDoneNorm = normalizeBackendSseFrame({
      backend: "meowvoice",
      eventName: "run_completed",
      rawData: { seq: 4, session_id: "vs_1", event_type: "run_completed", payload: { reason: "closed" } },
    });
    expect(voiceDoneNorm).toEqual({ type: "run_completed", payload: { reason: "closed" } });

    // MeowVoice single-turn stream appends `?once=true` (both default & explicit path without query)
    expect(buildNormalizedStreamUrl("meowvoice", "vs_1")).toBe(
      "http://127.0.0.1:8030/v1/sessions/vs_1/stream?once=true",
    );
    expect(buildNormalizedStreamUrl("meowvoice", "vs_1", "/v1/sessions/vs_1/stream")).toBe(
      "http://127.0.0.1:8030/v1/sessions/vs_1/stream?once=true",
    );
    expect(buildNormalizedStreamUrl("meowvoice", "vs_1", "/v1/sessions/vs_1/stream?once=false")).toBe(
      "http://127.0.0.1:8030/v1/sessions/vs_1/stream?once=false",
    );

    // Normalized steer requests across backends
    expect(buildNormalizedSteerRequest("meowflow", "r1", "focus")?.url).toBe(
      "http://127.0.0.1:8010/v1/runs/r1/steer",
    );
    expect(buildNormalizedSteerRequest("meowvoice", "vs_1", "switch topic")).toEqual({
      url: "http://127.0.0.1:8030/v1/sessions/vs_1/steer",
      body: { action: "barge_in", text: "switch topic" },
    });
    expect(buildNormalizedSteerRequest("meowhub", "hub_1", "switch topic")).toBeNull();
    expect(getBackendRegistry().meowgate.supportsStreaming).toBe(false);
    expect(getBackendRegistry().meowhub.supportsSteer).toBe(false);

    // Single-object MeowVoice citation_ready & snake_case call_id tool_call normalization
    const voiceCitation = normalizeBackendSseFrame({
      backend: "meowvoice",
      eventName: "citation_ready",
      rawData: {
        event_type: "citation_ready",
        payload: { doc_id: "kb-1", verbatim_quote: "SLA is 99.9%" },
      },
    });
    expect(voiceCitation.type).toBe("citation_ready");
    expect(Array.isArray(voiceCitation.payload.citations)).toBe(true);
    expect((voiceCitation.payload.citations as unknown[]).length).toBe(1);

    const ragTool = normalizeBackendSseFrame({
      backend: "meowrag",
      eventName: "tool_call",
      rawData: { tool: "kb_search", call_id: "call_99", args: { email: "ops@example.com" } },
    });
    expect(ragTool.type).toBe("tool_call_start");
    expect(ragTool.payload.toolCallId).toBe("call_99");
    expect(ragTool.payload.toolName).toBe("kb_search");
    expect(JSON.stringify(ragTool.payload.argsRedacted)).not.toContain("ops@example.com");
  });

  it("aligns backend auth headers for MeowGate (signed v1.), MeowVoice (admin vs user) & MeowHub", () => {
    const { principal: adminPrincipal } = createSignedSessionToken("admin");
    const { principal: engPrincipal } = createSignedSessionToken("engineer");

    // MeowGate: genuine signed `Bearer v1.<payload_b64>.<sig_b64>` verifiable with HMAC-SHA256
    const gateHeaders = buildBackendAuthHeaders("meowgate", adminPrincipal);
    expect(gateHeaders["X-Audience"]).toBe("meowgate");
    expect(gateHeaders.Authorization).toMatch(/^Bearer v1\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/);
    const [, payloadB64, sigB64] = gateHeaders.Authorization!.slice(7).split(".") as [
      string,
      string,
      string,
    ];
    const secret =
      (process.env.MEOWGATE_HMAC_SECRET ?? "").trim() ||
      "meowcore-dev-hmac-secret-must-be-32bytes-minimum!";
    const expectedSig = toBase64UrlUnpadded(
      createHmac("sha256", Buffer.from(secret, "utf8")).update(payloadB64, "ascii").digest(),
    );
    expect(sigB64).toBe(expectedSig);
    const claims = JSON.parse(fromBase64UrlUnpadded(payloadB64).toString("utf8")) as {
      audience: string;
      tenant_id: string;
      user_id: string;
      roles: string[];
      iat: number;
      exp: number;
    };
    expect(claims.audience).toBe("meowgate");
    expect(claims.tenant_id).toBe(adminPrincipal.tenantId);
    expect(claims.user_id).toBe(adminPrincipal.userId);
    expect(claims.roles).toContain("admin");
    expect(claims.exp).toBeGreaterThan(claims.iat);

    // MeowVoice: admin receives admin bearer token; non-admin engineer & approver receive scoped signed `v1.*` tokens!
    const { principal: approverPrincipal } = createSignedSessionToken("approver");
    const voiceAdminHeaders = buildBackendAuthHeaders("meowvoice", adminPrincipal);
    const voiceApproverHeaders = buildBackendAuthHeaders("meowvoice", approverPrincipal);
    const voiceEngHeaders = buildBackendAuthHeaders("meowvoice", engPrincipal);
    expect(voiceAdminHeaders.Authorization).toBe(
      `Bearer ${process.env.MEOWVOICE_ADMIN_BEARER_TOKEN || "meowvoice-dev-admin-token"}`,
    );
    for (const [hdrs, expectedPrincipal] of [
      [voiceApproverHeaders, approverPrincipal],
      [voiceEngHeaders, engPrincipal],
    ] as const) {
      expect(hdrs.Authorization).toMatch(/^Bearer v1\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/);
      const [, vPayloadB64] = hdrs.Authorization!.slice(7).split(".") as [string, string, string];
      const vClaims = JSON.parse(fromBase64UrlUnpadded(vPayloadB64).toString("utf8")) as {
        audience: string;
        tenant_id: string;
        user_id: string;
        roles: string[];
      };
      expect(vClaims.audience).toBe("meowvoice");
      expect(vClaims.tenant_id).toBe(expectedPrincipal.tenantId);
      expect(vClaims.user_id).toBe(expectedPrincipal.userId);
      expect(vClaims.roles).toEqual(expectedPrincipal.roles);
      expect(vClaims.roles).not.toContain("admin");
    }

    // P0-05: MeowHub ALWAYS receives a signed `v1.*` Bearer token carrying caller's actual tenant_id & roles
    // (including "admin" for admins, avoiding static admin_bearer_token's hardcoded org-default mismatch!)
    const hubHeaders = buildBackendAuthHeaders("meowhub", adminPrincipal);
    expect(hubHeaders.Authorization).toMatch(/^Bearer v1\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/);
    const [, hubAdminPayloadB64] = hubHeaders.Authorization!.slice(7).split(".") as [string, string, string];
    const hubAdminClaims = JSON.parse(fromBase64UrlUnpadded(hubAdminPayloadB64).toString("utf8")) as {
      audience: string;
      tenant_id: string;
      user_id: string;
      roles: string[];
    };
    expect(hubAdminClaims.audience).toBe("meowhub");
    expect(hubAdminClaims.tenant_id).toBe(adminPrincipal.tenantId);
    expect(hubAdminClaims.user_id).toBe(adminPrincipal.userId);
    expect(hubAdminClaims.roles).toContain("admin");
    const hubApproverHeaders = buildBackendAuthHeaders("meowhub", approverPrincipal);
    expect(hubApproverHeaders.Authorization).toMatch(/^Bearer v1\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/);
  });

  it("starts with pure empty state, forks sessions losslessly, and records single-side SERVER cost only", () => {
    const rt = new ConsoleRuntime(":memory:");
    const { principal } = createSignedSessionToken("engineer");
    const trace = parseOrCreateTraceparent();

    // Pure template starts with 0 pre-seeded sessions, approvals, conflicts, or wiki pages
    expect(rt.listSessions(principal)).toHaveLength(0);
    expect(rt.listConflicts(principal.tenantId)).toHaveLength(0);
    expect(rt.listMemories(principal.tenantId)).toHaveLength(0);
    expect(rt.getWikiWorkbench(principal.tenantId).pages).toHaveLength(0);

    const sess = rt.getOrCreateSession(principal, undefined, "meowflow", "Workflow Session");
    rt.appendSessionMessage(principal, sess.sessionId, {
      id: "msg_parent_1",
      role: "user",
      createdAt: new Date().toISOString(),
      backend: "meowflow",
      parts: [{ type: "text", partId: "p1", text: "Run approval flow", phase: "final" }],
      citations: [],
      conflicts: [],
      refused: false,
      reasoningOnlyEmptyAnswer: false,
      needsHumanVerification: false,
      degradedBadges: [],
    });

    rt.telemetry.recordSpan({
      traceId: trace.traceId,
      spanId: "span_srv_1",
      operation: "chat.stream",
      backend: "meowflow",
      tenantId: principal.tenantId,
      spanKind: "SERVER",
      status: "UNSET",
      stopReason: "stop",
      durationMs: 120,
      costMicroUsd: "1200",
      cacheHitRatio: 0.85,
    });
    rt.telemetry.recordSpan({
      traceId: trace.traceId,
      spanId: "span_cli_1",
      operation: "chat.stream",
      backend: "meowflow",
      tenantId: principal.tenantId,
      spanKind: "CLIENT",
      status: "UNSET",
      stopReason: "stop",
      durationMs: 120,
      costMicroUsd: "1200",
      cacheHitRatio: 0.85,
    });

    // Streaming UNSET span MUST NOT trigger false alerts; single-side SERVER cost = 1200n (not 2x)!
    const spans = rt.telemetry.listSpans(principal.tenantId);
    expect(spans[0]?.status).toBe("UNSET");
    expect(spans[0]?.alertTriggered).toBe(false);
    expect(rt.telemetry.getTotalServerCostMicroUsd(principal.tenantId)).toBe(1200n);

    // Lossless Fork remaps fresh message UUIDs without mutating parent
    const parentMsgs = rt.getSessionMessages(principal, sess.sessionId)!;
    const forked = rt.forkSession(principal, sess.sessionId)!;
    const forkedMsgs = rt.getSessionMessages(principal, forked.sessionId)!;
    expect(forkedMsgs.length).toBe(parentMsgs.length);
    expect(forkedMsgs[0]?.id).not.toBe(parentMsgs[0]?.id);
  });

  it("aligns MeowVoice & MeowHub HITL approval dispatch tokens cryptographically with backend algorithms", () => {
    const prevVoiceSecret = process.env.MEOWVOICE_HITL_HMAC_SECRET;
    const prevHubSecret = process.env.MEOWHUB_HITL_HMAC_SECRET;

    try {
      delete process.env.MEOWVOICE_HITL_HMAC_SECRET;
      delete process.env.MEOWHUB_HITL_HMAC_SECRET;

      // 1. MeowVoice minted fallback JCS challenge matches CryptoApprovalBridge.verifyAndResolve exactly
      const voiceArgs = { utterance: "批准高危工单发运", tenant_id: "org-default" };
      const voiceExpectedDigest = sha256CanonicalHex({
        tool_name: "submit_l2_action",
        args: voiceArgs,
      });
      const voicePlanHash = sha256CanonicalHex({
        session_id: "vs_align_1",
        tool_call_id: "tc_voice_1",
        action_digest: voiceExpectedDigest,
      });
      const voiceReq = buildNormalizedApprovalResumeRequest({
        backend: "meowvoice",
        remoteRunId: "vs_align_1",
        ticketId: "apr_voice_align_1",
        decision: "approved",
        hmacChallenge: "console-ui-challenge-must-not-be-forwarded",
        reason: "Approved by supervisor",
        expectedPlanHash: voicePlanHash,
        tenantId: "org-default",
        toolName: "submit_l2_action",
        args: voiceArgs,
      });
      expect(voiceReq?.url).toBe("http://127.0.0.1:8030/v1/sessions/vs_align_1/approve");
      expect(voiceReq?.body.hmac_challenge).not.toBe("console-ui-challenge-must-not-be-forwarded");
      expect(voiceReq?.body.expected_plan_hash).toBe(voicePlanHash);
      const voiceVerify = verifyHmacUiChallenge(
        String(voiceReq?.body.hmac_challenge ?? ""),
        DEFAULT_MEOWVOICE_HITL_HMAC_SECRET,
        {
          ticketId: "apr_voice_align_1",
          tenantId: "org-default",
          actionDigest: voiceExpectedDigest,
          expectedVersion: 1,
          policyVersion: "v1",
        },
      );
      expect(voiceVerify.ok).toBe(true);

      // 1b. MeowVoice honors MEOWVOICE_HITL_HMAC_SECRET env override & forwards captured remoteHmacChallenge verbatim
      process.env.MEOWVOICE_HITL_HMAC_SECRET = "meowvoice-custom-hitl-secret-32bytes-min!!";
      const voiceEnvReq = buildNormalizedApprovalResumeRequest({
        backend: "meowvoice",
        remoteRunId: "vs_align_1",
        ticketId: "apr_voice_align_2",
        decision: "approved",
        hmacChallenge: "console-ui-challenge",
        reason: "ok",
        tenantId: "org-default",
        toolName: "submit_l2_action",
        args: voiceArgs,
      });
      expect(
        verifyHmacUiChallenge(
          String(voiceEnvReq?.body.hmac_challenge ?? ""),
          "meowvoice-custom-hitl-secret-32bytes-min!!",
          {
            ticketId: "apr_voice_align_2",
            tenantId: "org-default",
            actionDigest: voiceExpectedDigest,
            expectedVersion: 1,
            policyVersion: "v1",
          },
        ).ok,
      ).toBe(true);

      const capturedVoiceChal = "eyJ0aWNrZXRJZCI6ImFwcl8xIn0." + "a".repeat(64);
      const voiceForwarded = buildNormalizedApprovalResumeRequest({
        backend: "meowvoice",
        remoteRunId: "vs_align_1",
        ticketId: "apr_voice_align_3",
        decision: "approved",
        hmacChallenge: "console-ui-challenge",
        reason: "ok",
        remoteHmacChallenge: capturedVoiceChal,
      });
      expect(voiceForwarded?.body.hmac_challenge).toBe(capturedVoiceChal);

      // 2. MeowHub minted fallback signature matches signApprovalHmacArray byte-for-byte
      const hubArgs = { release: "service-v1.0.0", target: "prod-cluster" };
      const hubInputDigest = sha256CanonicalHex(hubArgs);
      const hubActionDigest = sha256CanonicalHex({
        tool_name: "deploy_prod_release",
        args: hubArgs,
      });
      const hubPlanHash = sha256CanonicalHex({
        session_id: "mhs_align_1",
        tool_call_id: "tc_hub_1",
        action_digest: hubActionDigest,
        assignment_version: 1,
      });
      const expectedHubArrayPayload = canonicalizeJcs([
        "meowhub-tool-approval-v2",
        "mhapr_align_1",
        "tc_hub_1",
        "deploy_prod_release",
        hubInputDigest,
        hubPlanHash,
      ]);
      const expectedHubMacDefault = createHmac(
        "sha256",
        Buffer.from(DEFAULT_MEOWHUB_HITL_HMAC_SECRET, "utf8"),
      )
        .update(expectedHubArrayPayload, "utf8")
        .digest("hex");

      const hubReq = buildNormalizedApprovalResumeRequest({
        backend: "meowhub",
        remoteRunId: "mhs_align_1",
        ticketId: "mhapr_align_1",
        decision: "approved",
        hmacChallenge: "console-ui-challenge-must-not-be-forwarded",
        reason: "Approved release",
        toolCallId: "tc_hub_1",
        toolName: "deploy_prod_release",
        args: hubArgs,
        assignmentVersion: 1,
      });
      expect(hubReq?.url).toBe("http://127.0.0.1:8040/v1/sessions/mhs_align_1/approve");
      expect(hubReq?.body.hmac_signature).toBe(expectedHubMacDefault);
      expect(String(hubReq?.body.hmac_signature)).toMatch(/^[0-9a-f]{64}$/);

      // 2b. MeowHub honors dedicated MEOWHUB_HITL_HMAC_SECRET env override & forwards captured remoteHmacSignature verbatim
      process.env.MEOWHUB_HITL_HMAC_SECRET = "meowhub-custom-hitl-secret-must-be-32bytes!";
      const expectedHubMacCustom = createHmac(
        "sha256",
        Buffer.from("meowhub-custom-hitl-secret-must-be-32bytes!", "utf8"),
      )
        .update(expectedHubArrayPayload, "utf8")
        .digest("hex");
      const hubEnvReq = buildNormalizedApprovalResumeRequest({
        backend: "meowhub",
        remoteRunId: "mhs_align_1",
        ticketId: "mhapr_align_1",
        decision: "approved",
        hmacChallenge: "console-ui-challenge",
        reason: "ok",
        toolCallId: "tc_hub_1",
        toolName: "deploy_prod_release",
        args: hubArgs,
        inputDigest: hubInputDigest,
        expectedPlanHash: hubPlanHash,
      });
      expect(hubEnvReq?.body.hmac_signature).toBe(expectedHubMacCustom);

      const capturedHubSig = "f".repeat(64);
      const hubForwarded = buildNormalizedApprovalResumeRequest({
        backend: "meowhub",
        remoteRunId: "mhs_align_1",
        ticketId: "mhapr_align_2",
        decision: "approved",
        hmacChallenge: "console-ui-challenge",
        reason: "ok",
        remoteHmacSignature: capturedHubSig,
      });
      expect(hubForwarded?.body.hmac_signature).toBe(capturedHubSig);

      // 3. ApprovalControlPlane keeps upstream secrets server-side only (stripped from browser view)
      const rt = new ConsoleRuntime(":memory:");
      const publicView = rt.approvals.createTicket({
        ticketId: "mhapr_sse_1",
        runId: "run_hub_1",
        sessionId: "sess_hub_1",
        backend: "meowhub",
        tenantId: "tenant_default",
        requesterId: "eng_lin",
        actionType: "meowhub_hitl_approval",
        toolName: "deploy_prod_release",
        targetResourceId: "meowhub:mhs_align_1",
        riskTier: "L2_HIGH_RISK_WRITE",
        rawSummary: "Deploy release",
        blastRadiusSummary: "prod-cluster",
        rawProposedArgs: hubArgs,
        expectedVersion: 1,
        policyVersion: "policy-v1",
        planHash: hubPlanHash,
        remoteHmacSignature: capturedHubSig,
        remoteToolCallId: "tc_hub_1",
        remoteInputDigest: hubInputDigest,
      });
      expect("remoteHmacSignature" in publicView).toBe(false);
      expect("remoteHmacChallenge" in publicView).toBe(false);
      const dispatchCtx = rt.approvals.getDispatchContext("mhapr_sse_1", "tenant_default");
      expect(dispatchCtx?.remoteHmacSignature).toBe(capturedHubSig);
      expect(dispatchCtx?.remoteToolCallId).toBe("tc_hub_1");
      expect(dispatchCtx?.remoteInputDigest).toBe(hubInputDigest);
      expect(dispatchCtx?.planHash).toBe(hubPlanHash);
    } finally {
      if (prevVoiceSecret === undefined) delete process.env.MEOWVOICE_HITL_HMAC_SECRET;
      else process.env.MEOWVOICE_HITL_HMAC_SECRET = prevVoiceSecret;
      if (prevHubSecret === undefined) delete process.env.MEOWHUB_HITL_HMAC_SECRET;
      else process.env.MEOWHUB_HITL_HMAC_SECRET = prevHubSecret;
    }
  });
});
