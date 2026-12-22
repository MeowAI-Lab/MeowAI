"use client";

import React, { useState } from "react";
import { KeyRound, Lock, ShieldCheck } from "lucide-react";
import type { ClientPrincipal } from "@/components/workspace/TopNavBar";

interface SignInGateProps {
  readonly onAuthenticated: (auth: {
    readonly principal: ClientPrincipal;
    readonly csrfToken: string;
  }) => Promise<void> | void;
}

export function SignInGate({ onAuthenticated }: SignInGateProps) {
  const [userId, setUserId] = useState("eng_lin");
  const [passcode, setPasscode] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  async function submitPasscodeLogin(e: React.FormEvent) {
    e.preventDefault();
    setErrorMsg(null);
    setSubmitting(true);
    try {
      // P0-06: Only send userId + passcode; tenantId & roles are strictly assigned server-side!
      const res = await fetch("/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          userId: userId.trim(),
          passcode,
        }),
      });
      const data = (await res.json().catch(() => ({}))) as {
        principal?: ClientPrincipal;
        csrfToken?: string;
        error?: string;
        message?: string;
      };
      if (!res.ok || !data.principal || !data.csrfToken) {
        setErrorMsg(
          `[HTTP ${res.status} ${data.error ?? "LOGIN_FAILED"}] ${data.message ?? "登录失败，请核对口令或服务端认证配置。"}`,
        );
        return;
      }
      setPasscode("");
      await onAuthenticated({ principal: data.principal, csrfToken: data.csrfToken });
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "网络请求失败，请重试。");
    } finally {
      setSubmitting(false);
    }
  }

  async function submitOidcProxyLogin() {
    setErrorMsg(null);
    setSubmitting(true);
    try {
      const res = await fetch("/api/auth/login", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({}),
      });
      const data = (await res.json().catch(() => ({}))) as {
        principal?: ClientPrincipal;
        csrfToken?: string;
        error?: string;
        message?: string;
      };
      if (!res.ok || !data.principal || !data.csrfToken) {
        setErrorMsg(
          `[HTTP ${res.status} ${data.error ?? "OIDC_FAILED"}] ${data.message ?? "OIDC 反向代理登录不可用。"}`,
        );
        return;
      }
      await onAuthenticated({ principal: data.principal, csrfToken: data.csrfToken });
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "OIDC 登录请求失败。");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div
      data-testid="production-signin-card"
      className="flex min-h-[calc(100vh-56px)] items-center justify-center bg-slate-950 px-4 py-10 text-slate-100"
    >
      <div className="w-full max-w-md rounded-2xl border border-slate-800 bg-slate-900/80 p-6 shadow-2xl">
        <div className="mb-5 flex items-center gap-3">
          <span className="flex h-10 w-10 items-center justify-center rounded-xl bg-sky-500/20 text-sky-300">
            <Lock className="h-5 w-5" aria-hidden="true" />
          </span>
          <div>
            <h1 className="text-base font-bold text-white">MeowConsole 身份认证</h1>
            <p className="text-xs text-slate-400">
              当前处于严格生产模式（Fail-Closed），请先完成身份签发以获取 HttpOnly 会话凭证。
            </p>
          </div>
        </div>

        {errorMsg && (
          <div
            role="alert"
            data-testid="signin-error"
            className="mb-4 rounded-xl border border-rose-500/50 bg-rose-950/50 px-3 py-2 text-xs text-rose-200"
          >
            {errorMsg}
          </div>
        )}

        <form onSubmit={(e) => void submitPasscodeLogin(e)} className="space-y-3 text-xs">
          <div>
            <label htmlFor="signin-userid" className="mb-1 block font-medium text-slate-300">
              用户标识 (User ID)
            </label>
            <input
              id="signin-userid"
              type="text"
              required
              value={userId}
              onChange={(e) => setUserId(e.target.value)}
              placeholder="例如 eng_lin / dir_chen / ops_admin"
              className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100 focus:border-sky-500 focus:outline-none"
            />
          </div>

          <p className="rounded-xl border border-slate-800 bg-slate-950/70 px-3 py-2 text-[11px] text-slate-400">
            租户（Tenant）与角色权限由服务端权威目录（<code>MEOWCONSOLE_USERS_JSON</code> /{" "}
            <code>MEOWCONSOLE_PASSCODE_*</code> / OIDC）签发，客户端不可自声明提权。
          </p>

          <div>
            <label htmlFor="signin-passcode" className="mb-1 block font-medium text-slate-300">
              登录口令 (MEOWCONSOLE_LOGIN_PASSCODE)
            </label>
            <input
              id="signin-passcode"
              type="password"
              required
              autoComplete="current-password"
              value={passcode}
              onChange={(e) => setPasscode(e.target.value)}
              placeholder="请输入服务端配置的登录口令"
              className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 text-slate-100 focus:border-sky-500 focus:outline-none"
            />
          </div>

          <button
            type="submit"
            disabled={submitting || !userId.trim() || !passcode}
            className="inline-flex w-full items-center justify-center gap-1.5 rounded-xl bg-sky-600 px-4 py-2.5 text-xs font-semibold text-white hover:bg-sky-500 disabled:opacity-50"
          >
            <KeyRound className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{submitting ? "验证并签发会话中…" : "使用口令登录 MeowConsole"}</span>
          </button>
        </form>

        <div className="mt-4 border-t border-slate-800 pt-4">
          <button
            type="button"
            disabled={submitting}
            onClick={() => void submitOidcProxyLogin()}
            className="inline-flex w-full items-center justify-center gap-1.5 rounded-xl border border-slate-700 bg-slate-950 px-4 py-2 text-xs font-medium text-slate-200 hover:bg-slate-800 disabled:opacity-50"
          >
            <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
            <span>通过 OIDC 反向代理信任头登录</span>
          </button>
        </div>
      </div>
    </div>
  );
}
