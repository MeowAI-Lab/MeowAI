"use client";

import React from "react";
import Link from "next/link";
import { AlertTriangle, RotateCcw } from "lucide-react";

interface ErrorBoundaryProps {
  readonly error: Error & { digest?: string };
  readonly reset: () => void;
}

export default function GlobalErrorBoundary({ error, reset }: ErrorBoundaryProps) {
  return (
    <div
      role="alert"
      data-testid="console-error-boundary"
      className="flex min-h-screen items-center justify-center bg-slate-950 p-6 text-slate-100"
    >
      <div className="w-full max-w-md space-y-4 rounded-2xl border border-rose-500/40 bg-slate-900/90 p-6 shadow-xl">
        <div className="flex items-center gap-2 text-rose-300">
          <AlertTriangle className="h-5 w-5 shrink-0" aria-hidden="true" />
          <h1 className="text-base font-bold text-white">界面运行异常（已安全隔离）</h1>
        </div>
        <p className="text-xs leading-relaxed text-slate-300">
          当前视图遇到未预期错误，敏感堆栈与凭据已自动隐藏。您可以重试当前页面或返回主工作台。
        </p>
        {error.digest && (
          <div className="rounded-lg bg-slate-950 px-3 py-1.5 font-mono text-[11px] text-slate-400">
            Error Digest: {error.digest}
          </div>
        )}
        <div className="flex flex-wrap items-center gap-2 pt-1 text-xs">
          <button
            type="button"
            onClick={reset}
            className="inline-flex items-center gap-1.5 rounded-lg bg-sky-600 px-3.5 py-2 font-semibold text-white hover:bg-sky-500"
          >
            <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
            <span>重试加载</span>
          </button>
          <Link
            href="/"
            className="rounded-lg border border-slate-700 bg-slate-950 px-3.5 py-2 font-medium text-slate-200 hover:bg-slate-800"
          >
            返回主工作台
          </Link>
        </div>
      </div>
    </div>
  );
}
