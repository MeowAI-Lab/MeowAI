import { NextRequest, NextResponse } from "next/server";
import {
  clearSessionCookies,
  resolvePrincipalFromRequest,
  verifyMutationSecurity,
} from "@/server/auth/session";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function POST(req: NextRequest): Promise<NextResponse> {
  const auth = resolvePrincipalFromRequest(req);
  if (!auth.ok) {
    return NextResponse.json({ error: auth.error, message: auth.message }, { status: auth.status });
  }
  const sec = verifyMutationSecurity(req, auth.principal);
  if (!sec.ok) {
    return NextResponse.json({ error: sec.error }, { status: sec.status });
  }
  const res = NextResponse.json({ ok: true, loggedOut: true });
  return clearSessionCookies(res);
}
