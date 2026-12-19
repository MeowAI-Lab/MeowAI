"use client";

/**
 * Async HITL Approval Inbox & Dual-Authority Ed25519 Audit Receipt Ledger (`/inbox`).
 */

import React, { useCallback, useEffect, useState } from "react";
import { Inbox, KeyRound } from "lucide-react";
import type { ApprovalTicketView, DualAuthorityReceipt } from "@/shared/crypto-types";
import { ApprovalCard } from "@/components/hitl/ApprovalCard";
import { TopNavBar, type ClientPrincipal } from "@/components/workspace/TopNavBar";

export default function ApprovalInboxPage() {
  const [principal, setPrincipal] = useState<ClientPrincipal | null>(null);
  const [csrfToken, setCsrfToken] = useState("");
  const [theme, setTheme] = useState<"dark" | "light">("dark");
  const [tickets, setTickets] = useState<ApprovalTicketView[]>([]);
  const [receipts, setReceipts] = useState<DualAuthorityReceipt[]>([]);
  const [killSwitchLevel, setKillSwitchLevel] = useState("normal");

  const loadAll = useCallback(async () => {
    const [authRes, aprRes] = await Promise.all([
      fetch("/api/auth/persona"),
      fetch("/api/approvals"),
    ]);
    if (authRes.ok) {
      const a = (await authRes.json()) as { principal: ClientPrincipal; csrfToken: string };
      setPrincipal(a.principal);
      setCsrfToken(a.csrfToken);
    }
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
    void loadAll();
  }, [loadAll]);

  async function handleSwitchPersona(persona: "engineer" | "approver" | "admin") {
    const res = await fetch("/api/auth/persona", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ persona }),
    });
    if (res.ok) {
      const d = (await res.json()) as { principal: ClientPrincipal; csrfToken: string };
      setPrincipal(d.principal);
      setCsrfToken(d.csrfToken);
    }
  }

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <TopNavBar
        principal={principal}
        onSwitchPersona={handleSwitchPersona}
        theme={theme}
        onToggleTheme={() => setTheme((t) => (t === "dark" ? "light" : "dark"))}
        pendingApprovalCount={
          tickets.filter(
            (t) => t.status === "PENDING" || t.status === "INDETERMINATE_RECONCILE_REQUIRED",
          ).length
        }
        killSwitchLevel={killSwitchLevel}
      />

      <main className="mx-auto max-w-5xl space-y-6 px-4 py-6">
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
    </div>
  );
}
