import React from "react";
import Link from "next/link";

export default function ConsoleNotFound() {
  return (
    <div
      data-testid="console-not-found"
      className="flex min-h-screen items-center justify-center bg-slate-950 p-6 text-slate-100"
    >
      <div className="w-full max-w-md space-y-4 rounded-2xl border border-slate-800 bg-slate-900/90 p-6 text-center shadow-xl">
        <div className="font-mono text-3xl font-bold text-sky-400">404</div>
        <h1 className="text-base font-semibold text-white">页面不存在</h1>
        <p className="text-xs text-slate-400">
          您访问的控制面路由不存在或已被移除，请选择以下入口返回。
        </p>
        <div className="flex flex-wrap justify-center gap-2 pt-2 text-xs">
          <Link
            href="/"
            className="rounded-lg bg-sky-600 px-3.5 py-2 font-semibold text-white hover:bg-sky-500"
          >
            主工作台
          </Link>
          <Link
            href="/inbox"
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-200 hover:bg-slate-800"
          >
            审批收件箱
          </Link>
          <Link
            href="/wiki"
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-200 hover:bg-slate-800"
          >
            Wiki 工作台
          </Link>
          <Link
            href="/ops"
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-slate-200 hover:bg-slate-800"
          >
            运维止损台
          </Link>
        </div>
      </div>
    </div>
  );
}
