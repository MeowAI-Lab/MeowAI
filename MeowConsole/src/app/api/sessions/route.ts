import { NextRequest, NextResponse } from "next/server";
import { resolvePrincipalFromRequest } from "@/server/auth/session";
import { getConsoleRuntime } from "@/server/runtime";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET(req: NextRequest): Promise<NextResponse> {
  const { principal } = resolvePrincipalFromRequest(req);
  const q = req.nextUrl.searchParams.get("q") ?? "";
  const items = getConsoleRuntime().listSessions(principal, q);
  return NextResponse.json({ items });
}
