import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { resolvePrincipalFromRequest, verifyMutationSecurity } from "@/server/auth/session";
import { getConsoleRuntime } from "@/server/runtime";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const FeedbackSchema = z.object({
  traceId: z.string().min(4).max(64),
  runId: z.string().min(2).max(64),
  kind: z.enum(["explicit_thumbs", "operator_edit_diff", "approval_rejection", "implicit_frustration"]),
  score: z.number().min(0).max(1),
  reason: z.string().max(500).optional(),
});

export async function POST(req: NextRequest): Promise<NextResponse> {
  const auth = resolvePrincipalFromRequest(req);
  if (!auth.ok) {
    return NextResponse.json({ error: auth.error, message: auth.message }, { status: auth.status });
  }
  const { principal } = auth;
  const sec = verifyMutationSecurity(req, principal);
  if (!sec.ok) return NextResponse.json({ error: sec.error }, { status: sec.status });

  const parsed = FeedbackSchema.safeParse(await req.json().catch(() => null));
  if (!parsed.success) {
    return NextResponse.json({ error: "INVALID_FEEDBACK" }, { status: 400 });
  }
  const saved = getConsoleRuntime().telemetry.recordFeedback({
    ...parsed.data,
    tenantId: principal.tenantId,
  });
  return NextResponse.json({ ok: true, feedback: saved }, { status: 201 });
}
