import React from "react";

export default function ConsoleLoading() {
  return (
    <div
      role="status"
      aria-live="polite"
      data-testid="console-loading-state"
      className="flex min-h-screen flex-col items-center justify-center gap-3 bg-slate-950 text-slate-300"
    >
      <div className="h-7 w-7 animate-spin rounded-full border-2 border-slate-700 border-t-sky-400" />
      <p className="text-xs tracking-wide text-slate-400">正在加载 MeowConsole 控制面…</p>
    </div>
  );
}
