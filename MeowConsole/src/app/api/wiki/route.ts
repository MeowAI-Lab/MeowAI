import { NextRequest, NextResponse } from "next/server";
import { resolvePrincipalFromRequest, verifyMutationSecurity } from "@/server/auth/session";
import { getConsoleRuntime } from "@/server/runtime";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET(req: NextRequest): Promise<NextResponse> {
  resolvePrincipalFromRequest(req);
  return NextResponse.json(getConsoleRuntime().getWikiWorkbench());
}

/** Export compiled `SKILL.md` bundle (MeowWiki knowledge-as-code export). */
export async function POST(req: NextRequest): Promise<NextResponse> {
  const { principal } = resolvePrincipalFromRequest(req);
  const sec = verifyMutationSecurity(req, principal);
  if (!sec.ok) return NextResponse.json({ error: sec.error }, { status: sec.status });

  const wb = getConsoleRuntime().getWikiWorkbench();
  const skillMarkdown = [
    "---",
    "name: enterprise-wiki",
    'description: "USE FOR: tenant knowledge lookup and compiled runbook reference. DO NOT USE FOR: unauthorized write mutations."',
    "---",
    "",
    "# Enterprise Compiled Wiki Skill",
    "",
    ...wb.pages.map((p) => `## [[${p.slug}|${p.title}]]\n\n${p.markdown}\n`),
  ].join("\n");

  return new NextResponse(skillMarkdown, {
    status: 200,
    headers: {
      "Content-Type": "text/markdown; charset=utf-8",
      "Content-Disposition": 'attachment; filename="enterprise-wiki-SKILL.md"',
      "Cache-Control": "no-store",
    },
  });
}
