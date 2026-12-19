import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "MeowConsole · 全栈流式交互前端 + 加密 HITL 审批控制面",
  description:
    "Universal Streaming Agent Shell (AG-UI 1.0 + UIMessageStream v2), Cryptographic HITL Control Plane, Citation Provenance & MCP Apps Double-Iframe Sandbox.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="zh-CN">
      <body className="min-h-screen bg-slate-950 text-slate-100 antialiased">
        {children}
      </body>
    </html>
  );
}
