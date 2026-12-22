import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { resolvePrincipalFromRequest, verifyMutationSecurity } from "@/server/auth/session";
import { getConsoleRuntime } from "@/server/runtime";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const ForkSchema = z.object({ upToMessageId: z.string().optional() });

export async function POST(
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

  const parsed = ForkSchema.safeParse(await req.json().catch(() => ({})));
  const { sessionId } = await context.params;
  const forked = getConsoleRuntime().forkSession(
    principal,
    sessionId,
    parsed.success ? parsed.data.upToMessageId : undefined,
  );
  if (!forked) return NextResponse.json({ error: "SESSION_NOT_FOUND" }, { status: 404 });
  return NextResponse.json({ session: forked }, { status: 201 });
}
