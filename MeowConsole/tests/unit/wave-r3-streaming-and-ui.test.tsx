// @vitest-environment jsdom
import React from "react";
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { NextRequest } from "next/server";
import { POST as startRunPost } from "@/app/api/stream/runs/route";
import { GET as wikiGet } from "@/app/api/wiki/route";
import {
  applyCanonicalStreamEvent,
  createInitialRunState,
} from "@/client/store/stream-reducer";
import { consumeGaplessSseStream } from "@/client/transport/gapless-sse";
import { ApprovalCard } from "@/components/hitl/ApprovalCard";
import { SignInGate } from "@/components/auth/SignInGate";
import { MCPAppHost } from "@/components/mcp-apps/MCPAppHost";
import { SafeMarkdown } from "@/components/stream/SafeMarkdown";
import { ToolCallCard } from "@/components/stream/ThinkingAndToolCards";
import { createSignedSessionToken, SESSION_COOKIE_NAME } from "@/server/auth/session";
import { ConsoleRuntime, getConsoleRuntime } from "@/server/runtime";
import { DurableEventLog } from "@/server/streaming/event-log";
import { normalizeAndSanitizeMermaid } from "@/shared/security-guards";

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

describe("Wave R3 P1 Streaming, EventLog, Reducer, UI & Sandbox Regression Suite", () => {
  const origWikiUrl = process.env.MEOWWIKI_URL;
  const origNodeEnv = process.env.NODE_ENV;

  afterEach(() => {
    vi.restoreAllMocks();
    if (origWikiUrl === undefined) delete process.env.MEOWWIKI_URL;
    else process.env.MEOWWIKI_URL = origWikiUrl;
    const env = process.env as Record<string, string | undefined>;
    if (origNodeEnv === undefined) delete env.NODE_ENV;
    else env.NODE_ENV = origNodeEnv;
  });

  it("P1: emits redacted approval_required { ticket } (zero raw HMAC), resets SSE event on blank line, survives malformed JSON & persists assistant reply", async () => {
    const rawUpstreamSecretChal = "eyJzZWNyZXQiOiJ1cHN0cmVhbSJ9." + "9".repeat(64);
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      const method = init?.method ?? "GET";
      if (url.endsWith(":8030/v1/sessions") && method === "POST") {
        return new Response(
          JSON.stringify({ run_id: "vs_p1_live", stream_url: "/v1/sessions/vs_p1_live/stream" }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.endsWith(":8030/v1/sessions/vs_p1_live/stream?once=true") && method === "GET") {
        const sse = sseStreamFromChunks([
          // Malformed JSON frame MUST be skipped cleanly without aborting stream
          `event: text_delta\ndata: {not-valid-json\n\n`,
          // Valid text_delta followed by blank line (resets curEvent = "message")
          `event: text_delta\ndata: ${JSON.stringify({ seq: 1, session_id: "vs_p1_live", event_type: "text_delta", payload: { delta: "Hello from live SSE." } })}\n\n`,
          // Wrapped approval_required with raw upstream HMAC challenge
          `event: approval_required\ndata: ${JSON.stringify({
            seq: 2,
            session_id: "vs_p1_live",
            event_type: "approval_required",
            payload: {
              ticket_id: "tkt_p1_live_1",
              tool_name: "transfer_funds",
              hmac_challenge: rawUpstreamSecretChal,
              summary: "Call 13812345678 before transfer",
              args: { phone: "13812345678", amount: 100 },
            },
          })}\n\n`,
          `event: run_completed\ndata: ${JSON.stringify({ seq: 3, session_id: "vs_p1_live", event_type: "run_completed", payload: { finishReason: "stop" } })}\n\n`,
        ]);
        return new Response(sse, {
          status: 200,
          headers: { "Content-Type": "text/event-stream; charset=utf-8" },
        });
      }
      return new Response("unexpected", { status: 404 });
    });

    const { token, principal } = createSignedSessionToken("engineer");
    const req = new NextRequest("http://localhost:3000/api/stream/runs", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        origin: "http://localhost:3000",
        "x-csrf-token": principal.csrfToken,
        cookie: `${SESSION_COOKIE_NAME}=${token}`,
      },
      body: JSON.stringify({ backend: "meowvoice", input: "Start live approval test" }),
    });
    const res = await startRunPost(req);
    expect(res.status).toBe(202);
    const { runId, sessionId } = (await res.json()) as { runId: string; sessionId: string };

    const rt = getConsoleRuntime();
    let events = rt.eventLog.replayAfter(runId, 0);
    for (let i = 0; i < 40 && !events.some((e) => e.type === "run_completed"); i++) {
      await new Promise((r) => setTimeout(r, 15));
      events = rt.eventLog.replayAfter(runId, 0);
    }

    const aprEv = events.find((e) => e.type === "approval_required");
    expect(aprEv).toBeDefined();
    expect(aprEv?.payload.ticket).toBeDefined();
    const serialized = JSON.stringify(aprEv?.payload);
    // Raw upstream HMAC challenge and raw phone PII MUST NOT leak into SSE eventLog!
    expect(serialized).not.toContain(rawUpstreamSecretChal);
    expect(serialized).not.toContain("13812345678");
    expect(serialized).toContain("[REDACTED_PHONE]");

    // Completed assistant text MUST be persisted to session messages!
    const msgs = rt.getSessionMessages(principal, sessionId) ?? [];
    expect(msgs.some((m) => m.role === "assistant" && JSON.stringify(m.parts).includes("Hello from live SSE."))).toBe(
      true,
    );
  });

  it("P1: emits terminal run_aborted on abortRun, cleans up SSE stream on cancel(), and caps completed runs", async () => {
    const rt = new ConsoleRuntime(":memory:");
    rt.registerActiveRun({
      runId: "run_abort_ev",
      sessionId: "sess_abort",
      tenantId: "tenant_default",
      ownerId: "eng_lin",
      backend: "meowflow",
    });
    expect(rt.abortRun("run_abort_ev", "tenant_default")).toBe(true);
    const evs = rt.eventLog.replayAfter("run_abort_ev", 0);
    expect(evs.some((e) => e.type === "run_aborted")).toBe(true);
    expect(rt.eventLog.isTerminal("run_abort_ev")).toBe(true);

    // ReadableStream cancel() cleans up subscriber & heartbeat timer immediately
    const log = new DurableEventLog(":memory:", 12);
    const ctrl = new AbortController();
    const stream = log.createSseResponseStream({
      runId: "run_cancel_test",
      lastEventId: 0,
      signal: ctrl.signal,
      heartbeatIntervalMs: 50,
    });
    const reader = stream.getReader();
    const firstChunk = await reader.read();
    expect(firstChunk.done).toBe(false);
    expect(log.getActiveSubscriberCount("run_cancel_test")).toBe(1);
    await reader.cancel();
    expect(log.getActiveSubscriberCount("run_cancel_test")).toBe(0);

    // Completed runs are capped at maxCompletedRuns (12)
    for (let i = 0; i < 20; i++) {
      log.append({
        runId: `run_cap_${i}`,
        sessionId: "s",
        backend: "meowrag",
        type: "run_completed",
        payload: { finishReason: "stop" },
      });
    }
    expect(log.getTrackedCompletedCount()).toBeLessThanOrEqual(12);
  });

  it("P1: stream-reducer preserves tool_call_args_delta, blocks late deltas post-result, and accepts single-object citation_ready", () => {
    let st = createInitialRunState({ runId: "r_p1", sessionId: "s_p1", backend: "meowvoice" });
    st = applyCanonicalStreamEvent(st, {
      seq: 1,
      epoch: 1,
      revision: 0,
      ts: 1000,
      runId: "r_p1",
      sessionId: "s_p1",
      backend: "meowvoice",
      textBytes: 0,
      type: "tool_call_start",
      payload: { toolCallId: "tc_1", toolName: "lookup_policy", riskTier: "L0_READ" },
    });
    st = applyCanonicalStreamEvent(st, {
      seq: 2,
      epoch: 1,
      revision: 0,
      ts: 1001,
      runId: "r_p1",
      sessionId: "s_p1",
      backend: "meowvoice",
      textBytes: 0,
      type: "tool_call_args_delta",
      payload: { toolCallId: "tc_1", delta: '{"query":' },
    });
    st = applyCanonicalStreamEvent(st, {
      seq: 3,
      epoch: 1,
      revision: 0,
      ts: 1002,
      runId: "r_p1",
      sessionId: "s_p1",
      backend: "meowvoice",
      textBytes: 0,
      type: "tool_call_args_delta",
      payload: { toolCallId: "tc_1", delta: '"SLA"}' },
    });
    const toolPart = st.message.parts.find((p) => p.type === "tool");
    expect(toolPart?.type === "tool" ? toolPart.tool.argsPartialRaw : "").toBe('{"query":"SLA"}');

    // Terminal result blocks late args_delta
    st = applyCanonicalStreamEvent(st, {
      seq: 4,
      epoch: 1,
      revision: 0,
      ts: 1003,
      runId: "r_p1",
      sessionId: "s_p1",
      backend: "meowvoice",
      textBytes: 0,
      type: "tool_call_result",
      payload: { toolCallId: "tc_1", state: "output-available", outputPreview: "done" },
    });
    st = applyCanonicalStreamEvent(st, {
      seq: 5,
      epoch: 1,
      revision: 0,
      ts: 1004,
      runId: "r_p1",
      sessionId: "s_p1",
      backend: "meowvoice",
      textBytes: 0,
      type: "tool_call_args_delta",
      payload: { toolCallId: "tc_1", delta: "SHOULD_BE_IGNORED" },
    });
    const toolPartAfter = st.message.parts.find((p) => p.type === "tool");
    expect(toolPartAfter?.type === "tool" ? toolPartAfter.tool.argsPartialRaw : "").toBe(
      '{"query":"SLA"}',
    );

    // Single-object citation_ready from MeowVoice
    st = applyCanonicalStreamEvent(st, {
      seq: 6,
      epoch: 1,
      revision: 0,
      ts: 1005,
      runId: "r_p1",
      sessionId: "s_p1",
      backend: "meowvoice",
      textBytes: 0,
      type: "citation_ready",
      payload: {
        handle: "chunk://1",
        doc_id: "voice_kb_1",
        title: "Voice Runbook",
        verbatim_quote: "Always verify identity before transfer.",
      },
    });
    expect(st.message.citations).toHaveLength(1);
    expect(st.message.citations[0]?.title).toBe("Voice Runbook");
    expect(st.message.citations[0]?.verbatimQuote).toBe("Always verify identity before transfer.");
  });

  it("P1: gapless-sse cancels reader on SSE_CHUNK_IDLE_TIMEOUT and exits retry backoff promptly on abort", async () => {
    let cancelCalled = false;
    vi.spyOn(globalThis, "fetch").mockImplementation(async () => {
      const stalledStream = new ReadableStream<Uint8Array>({
        cancel() {
          cancelCalled = true;
        },
      });
      return new Response(stalledStream, {
        status: 200,
        headers: { "Content-Type": "text/event-stream" },
      });
    });

    const ctrl = new AbortController();
    const startMs = Date.now();
    // Abort 60ms after start (during backoff after 25ms idle timeout!)
    setTimeout(() => ctrl.abort(), 60);
    const result = await consumeGaplessSseStream({
      url: "http://localhost:3000/api/stream/runs/stalled",
      signal: ctrl.signal,
      chunkIdleTimeoutMs: 25,
      maxReconnectAttempts: 4,
      onEvent: () => {},
    });
    const elapsedMs = Date.now() - startMs;
    expect(cancelCalled).toBe(true);
    expect(elapsedMs).toBeLessThan(400);
    expect(result.reconnects).toBeGreaterThanOrEqual(1);
  });

  it("P1: queries live MeowWiki in GET /api/wiki when MEOWWIKI_URL is configured and falls back cleanly when offline", async () => {
    process.env.MEOWWIKI_URL = "http://127.0.0.1:8020";
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url.endsWith("/v1/wiki/pages")) {
        return new Response(
          JSON.stringify({
            pages: [{ slug: "runbooks/deploy", title: "Deploy Runbook", type: "runbook", summary: "Summary" }],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.includes("/v1/wiki/pages/runbooks%2Fdeploy")) {
        return new Response(
          JSON.stringify({
            content: "# Deploy Runbook\n<!-- human-locked -->\nAlways run CI.",
            outlinks: ["concepts/ci"],
            backlinks: [],
            line_count: 3,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.endsWith("/v1/wiki/docmap")) {
        return new Response(
          JSON.stringify({
            nodes: [{ id: "runbooks/deploy", label: "Deploy Runbook", pagerank: 0.9 }],
            edges: [],
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      return new Response("not found", { status: 404 });
    });

    const { token } = createSignedSessionToken("engineer");
    const liveRes = await wikiGet(
      new NextRequest("http://localhost:3000/api/wiki", {
        headers: { cookie: `${SESSION_COOKIE_NAME}=${token}` },
      }),
    );
    expect(liveRes.status).toBe(200);
    const liveJson = (await liveRes.json()) as {
      obsidianSyncStatus: string;
      pages: Array<{ slug: string; humanLocked: boolean; markdown: string }>;
    };
    expect(liveJson.obsidianSyncStatus).toContain("connected");
    expect(liveJson.pages).toHaveLength(1);
    expect(liveJson.pages[0]?.slug).toBe("runbooks/deploy");
    expect(liveJson.pages[0]?.humanLocked).toBe(true);

    // Offline fallback returns tenant's local workbench snapshot cleanly
    vi.spyOn(globalThis, "fetch").mockRejectedValue(new Error("ECONNREFUSED"));
    const fallbackRes = await wikiGet(
      new NextRequest("http://localhost:3000/api/wiki", {
        headers: { cookie: `${SESSION_COOKIE_NAME}=${token}` },
      }),
    );
    expect(fallbackRes.status).toBe(200);
    const fallbackJson = (await fallbackRes.json()) as { pages: unknown[] };
    expect(Array.isArray(fallbackJson.pages)).toBe(true);
  });

  it("P1 UI: renders argsPartialRaw, guards invalid numeric edits & beforeScan BiDi, blocks non-HTTPS image consent, sanitizes case-insensitive Mermaid SVG/HTML, and enforces MCPAppHost same-origin & theme separation", async () => {
    // 1. Mermaid case-insensitive HTML & <svg blocking
    const evilMermaid = 'graph TD\n  A[<SVG OnLoad="alert(1)"><SCRIPT>x()</SCRIPT>] --> B';
    const normM = normalizeAndSanitizeMermaid(evilMermaid);
    expect(normM.blockedDirectives.length).toBeGreaterThanOrEqual(1);
    expect(normM.code.toLowerCase()).not.toContain("<svg");
    expect(normM.code.toLowerCase()).not.toContain("<script");
    expect(normM.code.toLowerCase()).not.toContain("onload=");

    // 2. SafeMarkdown blocks "信任并加载" consent button on non-HTTPS / malformed image URLs
    const { unmount: unmountMd } = render(
      <SafeMarkdown markdown={"![http](http://insecure.example/x.png)\n\n![js](javascript:alert(1))\n\n![https](https://untrusted.example/ok.png)"} />,
    );
    const consentButtons = screen.getAllByRole("button", { name: "信任并加载" });
    // ONLY the valid https:// image gets the consent button — http:// and javascript: NEVER do!
    expect(consentButtons).toHaveLength(1);
    unmountMd();

    // 3. ToolCallCard renders argsPartialRaw when expanded
    const { unmount: unmountTool } = render(
      <ToolCallCard
        tool={{
          toolCallId: "tc_stream_1",
          toolName: "search_kb",
          riskTier: "L0_READ",
          state: "partial-call",
          argsRedacted: {},
          argsPartialRaw: '{"q":"partial_streaming"}',
          truncated: false,
        }}
        sessionId="s1"
        theme="dark"
        csrfToken="csrf1"
      />,
    );
    fireEvent.click(screen.getByRole("button"));
    expect(screen.getByTestId("tool-args-tc_stream_1")).toHaveTextContent("partial_streaming");
    unmountTool();

    // 4. ApprovalCard shows beforeScan BiDi findings AND rejects invalid numeric edit without calling fetch
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    const { unmount: unmountApr } = render(
      <ApprovalCard
        csrfToken="csrf_t"
        currentUserId="dir_chen"
        ticket={{
          ticketId: "apr_p1_ui",
          runId: "r1",
          sessionId: "s1",
          backend: "meowflow",
          tenantId: "tenant_default",
          requesterId: "eng_lin",
          actionType: "update",
          toolName: "update_quota",
          targetResourceId: "q:1",
          riskTier: "L2_HIGH_RISK_WRITE",
          irreversible: false,
          summaryRedacted: "Update quota",
          blastRadiusSummary: "1 tenant",
          proposedArgsRedacted: { limit: 100 },
          editableFields: ["limit"],
          diffs: [
            {
              fieldOrPath: "config.ts",
              before: "limit = 100 // \u202eHIDDEN",
              after: "limit = 200",
              irreversible: false,
            },
          ],
          expectedVersion: 1,
          policyVersion: "policy-v1",
          assignmentVersion: 1,
          actionDigest: "abcdef1234567890",
          idempotencyKey: "k1",
          status: "PENDING",
          createdAt: new Date().toISOString(),
          expiresAt: new Date(Date.now() + 600_000).toISOString(),
          hmacChallenge: "payload.0123456789abcdef0123456789abcdef",
          piiFieldsRedacted: [],
          slaTier: "sync",
        }}
      />,
    );
    expect(screen.getByText(/BiDi 字符检出 \(U\+202E\)/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "编辑参数后批准" }));
    const limitInput = screen.getByDisplayValue("100");
    fireEvent.change(limitInput, { target: { value: "not-a-number" } });
    fireEvent.click(screen.getByRole("button", { name: "保存修改并双权威签批" }));
    expect(screen.getByTestId("approval-feedback-apr_p1_ui")).toHaveTextContent("INVALID_NUMERIC_EDIT");
    expect(fetchSpy).not.toHaveBeenCalled();
    unmountApr();

    // 5. MCPAppHost blocks same-origin sandbox iframe rendering completely!
    const { unmount: unmountSame } = render(
      <MCPAppHost
        resourceUri="ui://test/app"
        title="Same Origin Test"
        expectedSha256={"a".repeat(64)}
        allowedTools={[]}
        sessionId="s1"
        theme="dark"
        csrfToken="csrf1"
        sandboxOriginOverride={window.location.origin}
      />,
    );
    expect(screen.getByTestId("mcp-app-same-origin-blocked")).toBeInTheDocument();
    expect(document.querySelector("iframe")).toBeNull();
    unmountSame();

    // 6. MCPAppHost separates theme sync from sandbox/mount and hides self-test button in production
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(JSON.stringify({ html: "<div>safe</div>" }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      }),
    );
    const posted: Array<{ msg: { method?: string; params?: Record<string, unknown> }; target: string }> = [];
    const distinctOrigin = "https://sandbox.isolated.example";
    const { rerender } = render(
      <MCPAppHost
        resourceUri="ui://test/app2"
        title="Distinct Origin App"
        expectedSha256={"b".repeat(64)}
        allowedTools={["create_quote"]}
        sessionId="s1"
        theme="dark"
        csrfToken="csrf1"
        sandboxOriginOverride={distinctOrigin}
      />,
    );
    const iframe = document.querySelector("iframe")!;
    expect(iframe).not.toBeNull();
    const fakeWin = {
      postMessage: (msg: { method?: string; params?: Record<string, unknown> }, target: string) => {
        posted.push({ msg, target });
      },
    } as unknown as Window;
    Object.defineProperty(iframe, "contentWindow", { value: fakeWin, configurable: true });

    // Signal proxy ready & mounted
    act(() => {
      window.dispatchEvent(
        new MessageEvent("message", {
          origin: distinctOrigin,
          source: fakeWin,
          data: { jsonrpc: "2.0", method: "sandbox/ready" },
        }),
      );
    });
    await waitFor(() => {
      expect(posted.some((p) => p.msg.method === "sandbox/mount")).toBe(true);
    });
    act(() => {
      window.dispatchEvent(
        new MessageEvent("message", {
          origin: distinctOrigin,
          source: fakeWin,
          data: { jsonrpc: "2.0", method: "sandbox/mounted" },
        }),
      );
    });

    const mountCountBefore = posted.filter((p) => p.msg.method === "sandbox/mount").length;
    rerender(
      <MCPAppHost
        resourceUri="ui://test/app2"
        title="Distinct Origin App"
        expectedSha256={"b".repeat(64)}
        allowedTools={["create_quote"]}
        sessionId="s1"
        theme="light"
        csrfToken="csrf1"
        sandboxOriginOverride={distinctOrigin}
      />,
    );
    await waitFor(() => {
      expect(posted.some((p) => p.msg.method === "ui/theme" && p.msg.params?.theme === "light")).toBe(
        true,
      );
    });
    // Toggling theme MUST NOT re-send sandbox/mount!
    expect(posted.filter((p) => p.msg.method === "sandbox/mount").length).toBe(mountCountBefore);

    // 7. MCPAppHost wraps mcp/callTool fetch in try/catch and returns JSON-RPC error instead of crashing
    vi.spyOn(globalThis, "fetch").mockRejectedValueOnce(new Error("NETWORK_DOWN"));
    act(() => {
      window.dispatchEvent(
        new MessageEvent("message", {
          origin: distinctOrigin,
          source: fakeWin,
          data: {
            jsonrpc: "2.0",
            id: "req_err_1",
            method: "mcp/callTool",
            params: { toolName: "create_quote", arguments: { total: 100 } },
          },
        }),
      );
    });
    await waitFor(() => {
      expect(
        posted.some(
          (p) =>
            (p.msg as { id?: string; error?: { code?: number } }).id === "req_err_1" &&
            (p.msg as { error?: { code?: number } }).error?.code === -32000,
        ),
      ).toBe(true);
    });
    expect(screen.getByTestId("mcp-app-bridge-log")).toHaveTextContent("NETWORK_DOWN");

    // 8. Production hides self-test rug-pull button
    const env = process.env as Record<string, string | undefined>;
    env.NODE_ENV = "production";
    rerender(
      <MCPAppHost
        resourceUri="ui://test/app2"
        title="Distinct Origin App"
        expectedSha256={"b".repeat(64)}
        allowedTools={["create_quote"]}
        sessionId="s1"
        theme="light"
        csrfToken="csrf1"
        sandboxOriginOverride={distinctOrigin}
      />,
    );
    expect(screen.queryByText(/攻防自测/)).toBeNull();
  });

  it("P0-1 & P2 UI: SignInGate authenticates via POST /api/auth/login and MCPAppHost handles non-OK HTML fetch", async () => {
    // 1. SignInGate surfaces 401 error and calls onAuthenticated on 200
    const onAuthenticated = vi.fn();
    vi.spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ error: "INVALID_CREDENTIALS", message: "Wrong passcode" }), {
          status: 401,
          headers: { "Content-Type": "application/json" },
        }),
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            principal: {
              tenantId: "tenant_default",
              userId: "ops_admin",
              displayName: "ops_admin",
              roles: ["engineer", "support", "sales"],
            },
            csrfToken: "csrf_prod_123",
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        ),
      );

    const { unmount } = render(<SignInGate onAuthenticated={onAuthenticated} />);
    expect(screen.getByTestId("production-signin-card")).toBeInTheDocument();
    const passInput = screen.getByLabelText(/登录口令/);
    fireEvent.change(passInput, { target: { value: "bad-passcode-1234" } });
    fireEvent.click(screen.getByRole("button", { name: /使用口令登录/ }));

    await waitFor(() => {
      expect(screen.getByTestId("signin-error")).toHaveTextContent("INVALID_CREDENTIALS");
    });
    expect(onAuthenticated).not.toHaveBeenCalled();

    fireEvent.change(passInput, { target: { value: "valid-prod-passcode-9999" } });
    fireEvent.click(screen.getByRole("button", { name: /使用口令登录/ }));
    await waitFor(() => {
      expect(onAuthenticated).toHaveBeenCalledWith(
        expect.objectContaining({ csrfToken: "csrf_prod_123" }),
      );
    });
    unmount();

    // 2. MCPAppHost surfaces HTTP 404 from /api/mcp-apps as failure log instead of silently succeeding
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(JSON.stringify({ error: "UNKNOWN_MCP_APP_URI" }), {
        status: 404,
        headers: { "Content-Type": "application/json" },
      }),
    );
    const { unmount: unmountHost } = render(
      <MCPAppHost
        resourceUri="ui://missing/app"
        title="Missing App"
        expectedSha256={"c".repeat(64)}
        allowedTools={[]}
        sessionId="s1"
        theme="dark"
        csrfToken="csrf1"
        sandboxOriginOverride="https://sandbox.isolated.example"
      />,
    );
    await waitFor(() => {
      expect(screen.getByTestId("mcp-app-bridge-log")).toHaveTextContent("拉取 MCP App HTML 失败");
    });
    unmountHost();
  });
});
