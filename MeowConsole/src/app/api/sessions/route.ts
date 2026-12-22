import { NextRequest, NextResponse } from "next/server";
import { attachSessionCookies, resolvePrincipalFromRequest } from "@/server/auth/session";
import { getConsoleRuntime } from "@/server/runtime";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET(req: NextRequest): Promise<NextResponse> {
  const auth = resolvePrincipalFromRequest(req);
  if (!auth.ok) {
    return NextResponse.json({ error: auth.error, message: auth.message }, { status: auth.status });
  }
  const { principal, newlyIssuedCookie } = auth;
  const q = req.nextUrl.searchParams.get("q") ?? "";
  const items = getConsoleRuntime().listSessions(principal, q);
  const res = NextResponse.json({ items });
  if (newlyIssuedCookie) {
    attachSessionCookies(res, newlyIssuedCookie, principal.csrfToken);
  }
  return res;
}
