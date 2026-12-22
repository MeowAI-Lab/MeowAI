"use client";

/**
 * Async HITL Approval Inbox & Dual-Authority Ed25519 Audit Receipt Ledger (`/inbox`).
 */

import React, { useCallback, useEffect, useState } from "react";
import { Inbox, KeyRound } from "lucide-react";
import type { ApprovalTicketView, DualAuthorityReceipt } from "@/shared/crypto-types";
import { SignInGate } from "@/components/auth/SignInGate";
import { ApprovalCard } from "@/components/hitl/ApprovalCard";
import { TopNavBar, type ClientPrincipal } from "@/components/workspace/TopNavBar";
import { useTheme } from "@/components/ThemeProvider";

export default function ApprovalInboxPage() {
  const [principal, setPrincipal] = useState<ClientPrincipal | null>(null);
  const [csrfToken, setCsrfToken] = useState("");
  const [devPersonaSwitchEnabled, setDevPersonaSwitchEnabled] = useState(false);
  const [authRequired, setAuthRequired] = useState(false);
  const [errorBanner, setErrorBanner] = useState<string | null>(null);
  const { theme, toggleTheme } = useTheme();
  const [tickets, setTickets] = useState<ApprovalTicketView[]>([]);
  const [receipts, setReceipts] = useState<DualAuthorityReceipt[]>([]);
  const [killSwitchLevel, setKillSwitchLevel] = useState("normal");

  const loadAll = useCallback(async () => {
    const authRes = await fetch("/api/auth/persona");
    if (authRes.status === 401) {
      setPrincipal(null);
      setCsrfToken("");
      setAuthRequired(true);
      return;
    }
    if (authRes.ok) {
      const a = (await authRes.json()) as {
        principal: ClientPrincipal;
        csrfToken: string;
        devPersonaSwitchEnabled?: boolean;
      };
      setPrincipal(a.principal);
      setCsrfToken(a.csrfToken);
      setDevPersonaSwitchEnabled(Boolean(a.devPersonaSwitchEnabled));
      setAuthRequired(false);
    }
    const aprRes = await fetch("/api/approvals");
    if (aprRes.ok) {
      const d = (await aprRes.json()) as {
        tickets: ApprovalTicketView[];
        auditReceipts: DualAuthorityReceipt[];
        ops: { killSwitchLevel: string };
      };
      setTickets(d.tickets);
      setReceipts(d.auditReceipts);
      setKillSwitchLevel(d.ops.killSwitchLevel);
    }
  }, []);

  useEffect(() => {
    let active = true;
    const run = async () => {
      const authRes = await fetch("/api/auth/persona");
      if (!active) return;
      if (authRes.status === 401) {
        if (active) {
          setPrincipal(null);
          setCsrfToken("");
          setAuthRequired(true);
        }
        return;
      }
      if (authRes.ok) {
        const a = (await authRes.json()) as {
          principal: ClientPrincipal;
          csrfToken: string;
          devPersonaSwitchEnabled?: boolean;
        };
        if (active) {
          setPrincipal(a.principal);
          setCsrfToken(a.csrfToken);
          setDevPersonaSwitchEnabled(Boolean(a.devPersonaSwitchEnabled));
          setAuthRequired(false);
        }
      }
      const aprRes = await fetch("/api/approvals");
      if (!active) return;
      if (aprRes.ok) {
        const d = (await aprRes.json()) as {
          tickets: ApprovalTicketView[];
          auditReceipts: DualAuthorityReceipt[];
          ops: { killSwitchLevel: string };
        };
        if (active) {
          setTickets(d.tickets);
          setReceipts(d.auditReceipts);
          setKillSwitchLevel(d.ops.killSwitchLevel);
        }
      }
    };
    void run();
    return () => {
      active = false;
    };
  }, []);

  async function handleSwitchPersona(persona: "engineer" | "approver" | "admin") {
    setErrorBanner(null);
    try {
      const res = await fetch("/api/auth/persona", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          ...(csrfToken ? { "x-csrf-token": csrfToken } : {}),
        },
        body: JSON.stringify({ persona }),
      });
      if (res.ok) {
        const d = (await res.json()) as {
          principal: ClientPrincipal;
          csrfToken: string;
          devPersonaSwitchEnabled?: boolean;
        };
        setPrincipal(d.principal);
        setCsrfToken(d.csrfToken);
        setDevPersonaSwitchEnabled(Boolean(d.devPersonaSwitchEnabled));
        setAuthRequired(false);
        await loadAll();
      } else {
        const err = (await res.json().catch(() => ({}))) as { error?: string; message?: string };
        setErrorBanner(
          `[HTTP ${res.status} ${err.error ?? "PERSONA_SWITCH_FAILED"}] ${err.message ?? "切换登录角色失败。"}`,
        );
      }
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : "切换登录角色时网络异常。");
    }
  }

  async function handleLogout() {
    await fetch("/api/auth/logout", {
      method: "POST",
      headers: { "x-csrf-token": csrfToken },
    });
    setPrincipal(null);
    setCsrfToken("");
    setTickets([]);
    setReceipts([]);
    setAuthRequired(true);
  }

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <TopNavBar
        principal={principal}
        onSwitchPersona={handleSwitchPersona}
        devPersonaSwitchEnabled={devPersonaSwitchEnabled}
        onLogout={handleLogout}
        theme={theme}
        onToggleTheme={toggleTheme}
        pendingApprovalCount={
          tickets.filter(
            (t) => t.status === "PENDING" || t.status === "INDETERMINATE_RECONCILE_REQUIRED",
          ).length
        }
        killSwitchLevel={killSwitchLevel}
      />

      {authRequired ? (
        <SignInGate
          onAuthenticated={async ({ principal: p, csrfToken: c }) => {
            setPrincipal(p);
            setCsrfToken(c);
            setAuthRequired(false);
            await loadAll();
          }}
        />
      ) : (
      <main className="mx-auto max-w-5xl space-y-6 px-4 py-6">
        {errorBanner && (
          <div
            role="alert"
            className="rounded-xl border border-rose-500/50 bg-rose-950/60 px-4 py-2 text-xs text-rose-100"
          >
            {errorBanner}
          </div>
        )}
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h1 className="flex items-center gap-2 text-lg font-bold text-white">
              <Inbox className="h-5 w-5 text-amber-400" aria-hidden="true" />
              <span>异步 HITL 审批收件箱与双权威回执账本</span>
            </h1>
            <p className="mt-1 text-xs text-slate-400">
              覆盖小时级长等待工单（SLA T+4h/12h/24h 超时 Fail-Closed）、SoD 防自批、HMAC-SHA256 挑战防篡改与 EMILIA 不确定态安全对账。
            </p>
          </div>
        </div>

        <section className="space-y-3">
          {tickets.map((t) => (
            <ApprovalCard
              key={t.ticketId}
              ticket={t}
              csrfToken={csrfToken}
              currentUserId={principal?.userId}
              onResolved={() => void loadAll()}
            />
          ))}
        </section>

        <section className="rounded-2xl border border-slate-800 bg-slate-900/60 p-4">
          <h2 className="mb-3 flex items-center gap-2 text-sm font-semibold text-emerald-300">
            <KeyRound className="h-4 w-4" aria-hidden="true" />
            <span>不可篡改 JCS (RFC 8785) + Ed25519 双权威审计回执链 ({receipts.length})</span>
          </h2>
          {receipts.length === 0 ? (
            <p className="text-xs text-slate-400">
              尚无已签批回执。请先在右上角切换为 <strong>陈总监 (approver)</strong> 或{" "}
              <strong>运维管理员</strong> 并批准上方任一工单，即可在此观察哈希链式双权威回执。
            </p>
          ) : (
            <div className="space-y-2">
              {receipts.map((r) => (
                <div
                  key={r.receiptId}
                  className="rounded-lg border border-slate-800 bg-slate-950 p-2.5 font-mono text-[11px] text-slate-300"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2 text-emerald-300">
                    <span>
                      [{r.receiptType}] {r.receiptId} · key={r.keyId}
                    </span>
                    <span className="text-slate-500">{r.issuedAtUtc}</span>
                  </div>
                  <div className="mt-1 truncate text-slate-400">
                    action_digest={r.actionDigest} · prev={r.previousReceiptHash.slice(0, 16)}… · sig={r.signatureB64Url.slice(0, 24)}…
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>
      </main>
      )}
    </div>
  );
}
