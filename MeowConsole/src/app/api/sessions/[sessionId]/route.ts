import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import {
  attachSessionCookies,
  resolvePrincipalFromRequest,
  verifyMutationSecurity,
} from "@/server/auth/session";
import { getConsoleRuntime } from "@/server/runtime";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET(
  req: NextRequest,
  context: { params: Promise<{ sessionId: string }> },
): Promise<NextResponse> {
  const auth = resolvePrincipalFromRequest(req);
  if (!auth.ok) {
    return NextResponse.json({ error: auth.error, message: auth.message }, { status: auth.status });
  }
  const { principal, newlyIssuedCookie } = auth;
  const { sessionId } = await context.params;
  const messages = getConsoleRuntime().getSessionMessages(principal, sessionId);
  if (!messages) return NextResponse.json({ error: "SESSION_NOT_FOUND" }, { status: 404 });
  const res = NextResponse.json({ sessionId, messages });
  if (newlyIssuedCookie) {
    attachSessionCookies(res, newlyIssuedCookie, principal.csrfToken);
  }
  return res;
}

const PatchSchema = z.object({
  title: z.string().min(1).max(80).optional(),
  tags: z.array(z.string().max(24)).max(10).optional(),
});

export async function PATCH(
  req: NextRequest,
  context: { params: Promise<{ sessionId: string }> },
): Promise<NextResponse> {
  const auth = resolvePrincipalFromRequest(req);
  if (!auth.ok) {
    return NextResponse.json({ error: auth.error, message: auth.message }, { status: auth.status });
  }
  const { principal } = auth;
  const sec = verifyMutationSecurity(req, principal);
  if (!sec.ok) return NextResponse.json({ error: sec.error }, { status: sec.status });

  const parsed = PatchSchema.safeParse(await req.json().catch(() => null));
  if (!parsed.success) return NextResponse.json({ error: "INVALID_PATCH" }, { status: 400 });

  const { sessionId } = await context.params;
  const updated = getConsoleRuntime().renameOrTagSession(principal, sessionId, parsed.data);
  if (!updated) return NextResponse.json({ error: "SESSION_NOT_FOUND" }, { status: 404 });
  return NextResponse.json({ session: updated });
}

export async function DELETE(
  req: NextRequest,
  context: { params: Promise<{ sessionId: string }> },
): Promise<NextResponse> {
  const auth = resolvePrincipalFromRequest(req);
  if (!auth.ok) {
    return NextResponse.json({ error: auth.error, message: auth.message }, { status: auth.status });
  }
  const { principal } = auth;
  const sec = verifyMutationSecurity(req, principal);
  if (!sec.ok) return NextResponse.json({ error: sec.error }, { status: sec.status });

  const { sessionId } = await context.params;
  const ok = getConsoleRuntime().softDeleteSession(principal, sessionId);
  return NextResponse.json({ deleted: ok }, { status: ok ? 200 : 404 });
}
