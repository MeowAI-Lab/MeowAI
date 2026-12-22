"use client";

/**
 * Shared Top Navigation Bar + Persona Switcher (HttpOnly Cookie Auth) + AI Compliance Badge.
 */

import React from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import {
  Activity,
  BookMarked,
  Inbox,
  LogOut,
  MessageSquare,
  Moon,
  Shield,
  Sun,
  UserCheck,
} from "lucide-react";
import { formatMicroUsd } from "@/shared/cost-math";

export interface ClientPrincipal {
  readonly tenantId: string;
  readonly userId: string;
  readonly displayName: string;
  readonly roles: readonly string[];
}

interface TopNavBarProps {
  readonly principal: ClientPrincipal | null;
  readonly onSwitchPersona: (persona: "engineer" | "approver" | "admin") => Promise<void>;
  readonly devPersonaSwitchEnabled?: boolean;
  readonly onLogout?: () => Promise<void>;
  readonly theme: "dark" | "light";
  readonly onToggleTheme: () => void;
  readonly totalCostMicroUsd?: string;
  readonly cacheHitRatio?: number;
  readonly pendingApprovalCount?: number;
  readonly killSwitchLevel?: string;
}

export function TopNavBar({
  principal,
  onSwitchPersona,
  devPersonaSwitchEnabled = false,
  onLogout,
  theme,
  onToggleTheme,
  totalCostMicroUsd = "0",
  cacheHitRatio,
  pendingApprovalCount = 0,
  killSwitchLevel = "normal",
}: TopNavBarProps) {
  const pathname = usePathname();
  const activePersona: "engineer" | "approver" | "admin" = principal?.roles.includes("admin")
    ? "admin"
    : principal?.roles.includes("approver")
      ? "approver"
      : "engineer";

  const navItems = [
    { href: "/", label: "流式工作台", icon: MessageSquare },
    { href: "/inbox", label: `审批收件箱 (${pendingApprovalCount})`, icon: Inbox },
    { href: "/wiki", label: "Wiki 图谱与多视图", icon: BookMarked },
    { href: "/ops", label: "运维止损与成本", icon: Activity },
  ];

  return (
    <header className="sticky top-0 z-30 border-b border-slate-800 bg-slate-950/95 backdrop-blur">
      {killSwitchLevel !== "normal" && (
        <div
          role="alert"
          data-testid="global-killswitch-banner"
          className="flex items-center justify-center gap-2 bg-rose-700 px-3 py-1 text-xs font-semibold text-white"
        >
          <Shield className="h-3.5 w-3.5" aria-hidden="true" />
          <span>紧急止损模式生效：{killSwitchLevel.toUpperCase()}（新推理或受控写工具已实时阻断）</span>
        </div>
      )}
      <div className="mx-auto flex flex-wrap items-center justify-between gap-2 px-4 py-2">
        <div className="flex flex-wrap items-center gap-3">
          <Link href="/" className="flex items-center gap-2 font-bold text-white">
            <span className="flex h-7 w-7 items-center justify-center rounded-lg bg-sky-500/20 text-sky-400">
              M
            </span>
            <span className="text-sm tracking-tight">MeowConsole</span>
          </Link>
          <span className="rounded-full border border-sky-500/30 bg-sky-950/50 px-2 py-0.5 text-[10px] text-sky-300">
            AI 辅助交互 · AG-UI 1.0 / UIMessage v2
          </span>
          <nav aria-label="主导航" className="flex flex-wrap items-center gap-1">
            {navItems.map(({ href, label, icon: Icon }) => {
              const active = pathname === href;
              return (
                <Link
                  key={href}
                  href={href}
                  className={`inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1.5 text-xs font-medium transition ${
                    active
                      ? "bg-sky-500/20 text-sky-200"
                      : "text-slate-400 hover:bg-slate-900 hover:text-slate-100"
                  }`}
                >
                  <Icon className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>{label}</span>
                </Link>
              );
            })}
          </nav>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs">
          {/* Exact BigInt Micro-USD Cost & Prompt Cache Hit Meter */}
          <div className="hidden items-center gap-2 rounded-lg border border-slate-800 bg-slate-900 px-2.5 py-1 font-mono text-[11px] text-slate-300 sm:flex">
            <span title="精确整数微美元累计成本（零浮点漂移）">
              Cost: <strong className="text-emerald-300">{formatMicroUsd(BigInt(totalCostMicroUsd || "0"))}</strong>
            </span>
            {cacheHitRatio !== undefined && (
              <span className="border-l border-slate-700 pl-2">
                Cache:{" "}
                <strong className={cacheHitRatio >= 0.5 ? "text-sky-300" : "text-amber-300"}>
                  {Math.round(cacheHitRatio * 100)}%
                </strong>
              </span>
            )}
          </div>

          {/* Dev Persona Role Switcher (only shown when explicitly enabled by server!) */}
          {devPersonaSwitchEnabled ? (
            <label className="flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-2 py-1 text-[11px] text-slate-200">
              <UserCheck className="h-3.5 w-3.5 text-amber-400" aria-hidden="true" />
              <span className="sr-only">切换角色</span>
              <select
                aria-label="切换登录角色"
                data-testid="persona-switcher"
                value={activePersona}
                onChange={(e) =>
                  void onSwitchPersona(e.target.value as "engineer" | "approver" | "admin")
                }
                className="bg-transparent text-xs text-slate-100 focus:outline-none"
              >
                <option value="engineer" className="bg-slate-900">
                  林工 (engineer)
                </option>
                <option value="approver" className="bg-slate-900">
                  陈总监 (approver · SoD)
                </option>
                <option value="admin" className="bg-slate-900">
                  运维管理员 (admin)
                </option>
              </select>
            </label>
          ) : (
            principal && (
              <span
                data-testid="active-principal-badge"
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-800 bg-slate-900 px-2.5 py-1 text-[11px] text-slate-300"
              >
                <UserCheck className="h-3.5 w-3.5 text-sky-400" aria-hidden="true" />
                <span>{principal.displayName}</span>
              </span>
            )
          )}

          {principal && onLogout && (
            <button
              type="button"
              onClick={() => void onLogout()}
              aria-label="退出登录"
              data-testid="logout-button"
              className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 px-2 py-1 text-[11px] text-slate-300 hover:bg-slate-800 hover:text-white"
            >
              <LogOut className="h-3.5 w-3.5" aria-hidden="true" />
              <span className="hidden sm:inline">退出</span>
            </button>
          )}

          <button
            type="button"
            onClick={onToggleTheme}
            aria-label="切换主题（同步至 MCP App 沙箱）"
            className="rounded-lg border border-slate-700 bg-slate-900 p-1.5 text-slate-300 hover:bg-slate-800"
          >
            {theme === "dark" ? (
              <Sun className="h-3.5 w-3.5" aria-hidden="true" />
            ) : (
              <Moon className="h-3.5 w-3.5" aria-hidden="true" />
            )}
          </button>
        </div>
      </div>
    </header>
  );
}
