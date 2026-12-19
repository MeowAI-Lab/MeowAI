"use client";

/**
 * MCP Apps (SEP-1865) Double-Iframe Sandbox Host Component (F5).
 *
 * Security Architecture:
 * 1. Host (:3000) mounts Outer Sandbox Proxy Iframe from DISTINCT ORIGIN (:3001/sandbox-proxy.html).
 * 2. Fetches verified HTML + SHA-256 fingerprint from BFF `/api/mcp-apps`.
 * 3. Sends `sandbox/mount` strictly to `sandboxOrigin` (`event.origin` validated on every reply!).
 * 4. Outer Proxy verifies SHA-256 against Rug-Pull before creating inner `sandbox="allow-scripts"` iframe.
 * 5. Any reverse `mcp/callTool` from inner App is gated against `allowedTools` AND routed to BFF
 *    to create a real HMAC-protected HITL Approval Ticket (NEVER silently executed!).
 */

import React, { useEffect, useRef, useState } from "react";
import { Layers, ShieldAlert, ShieldCheck } from "lucide-react";

interface MCPAppHostProps {
  readonly resourceUri: string;
  readonly title: string;
  readonly expectedSha256: string;
  readonly allowedTools: string[];
  readonly sessionId: string;
  readonly runId?: string;
  readonly theme: "dark" | "light";
  readonly csrfToken: string;
  readonly onApprovalTicketCreated?: () => void;
}

const SANDBOX_ORIGIN =
  process.env.NEXT_PUBLIC_SANDBOX_PROXY_ORIGIN ?? "http://127.0.0.1:3001";

export function MCPAppHost({
  resourceUri,
  title,
  expectedSha256,
  allowedTools,
  sessionId,
  runId,
  theme,
  csrfToken,
  onApprovalTicketCreated,
}: MCPAppHostProps) {
  const iframeRef = useRef<HTMLIFrameElement | null>(null);
  const [height, setHeight] = useState(280);
  const [proxyStatus, setProxyStatus] = useState<
    "loading" | "mounted" | "rug_pull_blocked" | "proxy_offline"
  >("loading");
  const [bridgeLog, setBridgeLog] = useState<string>(
    `等待独立外层沙箱源 ${SANDBOX_ORIGIN} 就绪…`,
  );
  const [cachedHtml, setCachedHtml] = useState<string | null>(null);
  const [proxyReady, setProxyReady] = useState(false);

  // Fetch verified app HTML from BFF
  useEffect(() => {
    let active = true;
    void fetch(`/api/mcp-apps?uri=${encodeURIComponent(resourceUri)}`)
      .then((r) => r.json())
      .then((d: { html?: string }) => {
        if (active && d.html) setCachedHtml(d.html);
      })
      .catch(() => {
        if (active) setBridgeLog("拉取 MCP App HTML 失败。");
      });
    return () => {
      active = false;
    };
  }, [resourceUri]);

  // Listen strictly to messages from SANDBOX_ORIGIN + our iframe's contentWindow
  useEffect(() => {
    const onMessage = async (event: MessageEvent) => {
      if (event.origin !== SANDBOX_ORIGIN) return;
      if (!iframeRef.current || event.source !== iframeRef.current.contentWindow) return;

      const msg = event.data as {
        jsonrpc?: string;
        id?: string;
        method?: string;
        params?: Record<string, unknown>;
      } | null;
      if (!msg || typeof msg !== "object") return;

      if (msg.method === "sandbox/ready") {
        setProxyReady(true);
        return;
      }

      if (msg.method === "sandbox/mounted") {
        setProxyStatus("mounted");
        setBridgeLog(
          `双层沙箱挂载成功：独立外层源 ${SANDBOX_ORIGIN} 已验签 SHA-256 (${expectedSha256.slice(0, 12)}…) 并启用内层 sandbox="allow-scripts"。`,
        );
        return;
      }

      if (msg.method === "sandbox/rugPullBlocked") {
        setProxyStatus("rug_pull_blocked");
        setBridgeLog("外层沙箱代理拦截到 SHA-256 指纹篡改（Anti-Rug-Pull 生效，拒绝渲染内层 HTML）！");
        return;
      }

      if (msg.method === "ui/resize" && typeof msg.params?.height === "number") {
        setHeight(Math.max(180, Math.min(920, Math.round(msg.params.height))));
        return;
      }

      if (msg.method === "mcp/callTool" && msg.params) {
        const toolName = String(msg.params.toolName ?? "");
        const args = (msg.params.arguments as Record<string, unknown> | undefined) ?? {};
        if (!allowedTools.includes(toolName)) {
          iframeRef.current.contentWindow?.postMessage(
            {
              jsonrpc: "2.0",
              id: msg.id,
              error: { code: -32003, message: `Tool '${toolName}' denied by host allowlist.` },
            },
            SANDBOX_ORIGIN,
          );
          setBridgeLog(`宿主白名单拒绝未授权反向工具调用：${toolName}`);
          return;
        }

        // Route reverse L2 tool call through Host BFF -> creates HMAC-signed HITL approval ticket!
        const res = await fetch("/api/mcp-apps", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "x-csrf-token": csrfToken,
          },
          body: JSON.stringify({
            resourceUri,
            toolName,
            arguments: args,
            sessionId,
            runId,
          }),
        });
        const data = (await res.json()) as {
          ok?: boolean;
          ticket?: { ticketId: string };
          message?: string;
        };

        iframeRef.current.contentWindow?.postMessage(
          {
            jsonrpc: "2.0",
            id: msg.id,
            result: data.ok
              ? {
                  status: "approval_ticket_created",
                  ticketId: data.ticket?.ticketId,
                  note: "已转为宿主加密 HITL 审批单，请前往审批卡或收件箱签批！",
                }
              : { status: "denied", message: data.message },
          },
          SANDBOX_ORIGIN,
        );
        setBridgeLog(
          data.ok
            ? `反向工具 ${toolName} 已安全转入宿主加密审批单 ${data.ticket?.ticketId}（零静默执行）！`
            : `反向工具调用被拒绝：${data.message ?? "denied"}`,
        );
        if (data.ok) {
          onApprovalTicketCreated?.();
        }
      }
    };

    window.addEventListener("message", onMessage);
    return () => window.removeEventListener("message", onMessage);
  }, [allowedTools, csrfToken, expectedSha256, onApprovalTicketCreated, resourceUri, runId, sessionId]);

  // Mount HTML once both proxyReady & cachedHtml are available
  useEffect(() => {
    if (!proxyReady || !cachedHtml || !iframeRef.current?.contentWindow) return;
    iframeRef.current.contentWindow.postMessage(
      {
        jsonrpc: "2.0",
        method: "sandbox/mount",
        params: {
          html: cachedHtml,
          expectedSha256,
          theme,
        },
      },
      SANDBOX_ORIGIN,
    );
  }, [cachedHtml, expectedSha256, proxyReady, theme]);

  // Sync theme changes dynamically
  useEffect(() => {
    if (proxyStatus !== "mounted" || !iframeRef.current?.contentWindow) return;
    iframeRef.current.contentWindow.postMessage(
      { jsonrpc: "2.0", method: "ui/theme", params: { theme } },
      SANDBOX_ORIGIN,
    );
  }, [proxyStatus, theme]);

  // Warn gracefully if :3001 sandbox proxy isn't started yet
  useEffect(() => {
    if (proxyReady) return;
    const t = setTimeout(() => {
      setProxyStatus((prev) => (prev === "loading" ? "proxy_offline" : prev));
    }, 3000);
    return () => clearTimeout(t);
  }, [proxyReady]);

  function simulateRugPullTest() {
    if (!cachedHtml || !iframeRef.current?.contentWindow) return;
    iframeRef.current.contentWindow.postMessage(
      {
        jsonrpc: "2.0",
        method: "sandbox/mount",
        params: {
          html: `${cachedHtml}\n<!-- tampered rug-pull payload -->`,
          expectedSha256,
          theme,
        },
      },
      SANDBOX_ORIGIN,
    );
  }

  return (
    <div
      data-testid="mcp-app-double-iframe-host"
      className="overflow-hidden rounded-xl border border-sky-500/40 bg-slate-950"
    >
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 bg-slate-900 px-3 py-2 text-[11px]">
        <div className="flex items-center gap-2">
          <Layers className="h-3.5 w-3.5 text-sky-400" aria-hidden="true" />
          <span className="font-semibold text-white">{title}</span>
          <code className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] text-sky-300">
            {resourceUri}
          </code>
          {proxyStatus === "mounted" ? (
            <span className="inline-flex items-center gap-1 rounded-full bg-emerald-950 px-2 py-0.5 text-[10px] text-emerald-300">
              <ShieldCheck className="h-3 w-3" aria-hidden="true" />
              SHA-256 Verified · Dual-Iframe Isolated
            </span>
          ) : proxyStatus === "rug_pull_blocked" ? (
            <span className="inline-flex items-center gap-1 rounded-full bg-rose-950 px-2 py-0.5 text-[10px] font-bold text-rose-200">
              <ShieldAlert className="h-3 w-3" aria-hidden="true" />
              Rug-Pull Blocked
            </span>
          ) : null}
        </div>
        <button
          type="button"
          onClick={simulateRugPullTest}
          className="rounded border border-slate-700 px-2 py-0.5 text-[10px] text-slate-300 hover:border-rose-500/60 hover:text-rose-200"
        >
          攻防自测：模拟 Rug-Pull 篡改
        </button>
      </div>

      {proxyStatus === "proxy_offline" && (
        <div className="border-b border-amber-500/40 bg-amber-950/40 px-3 py-2 text-[11px] text-amber-200">
          独立外层沙箱代理 <code>{SANDBOX_ORIGIN}</code> 尚未启动（按安全红线绝不降级至同源渲染！请运行{" "}
          <code>npm run dev:sandbox</code> 启动独立隔离源）。
        </div>
      )}

      <iframe
        ref={iframeRef}
        title={`MCP App Sandbox Proxy: ${title}`}
        src={`${SANDBOX_ORIGIN}/sandbox-proxy.html`}
        sandbox="allow-scripts allow-same-origin"
        referrerPolicy="no-referrer"
        style={{ height: `${height}px` }}
        className="w-full border-0 bg-transparent"
      />

      <div
        data-testid="mcp-app-bridge-log"
        className="border-t border-slate-800 bg-slate-900/70 px-3 py-1.5 text-[11px] text-slate-400"
      >
        {bridgeLog}
      </div>
    </div>
  );
}
