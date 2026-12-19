import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { resolvePrincipalFromRequest, verifyMutationSecurity } from "@/server/auth/session";
import { getConsoleRuntime } from "@/server/runtime";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const SteerSchema = z.object({ instruction: z.string().min(1).max(2000) });

export async function POST(
  req: NextRequest,
  context: { params: Promise<{ runId: string }> },
): Promise<NextResponse> {
  const { principal } = resolvePrincipalFromRequest(req);
  const sec = verifyMutationSecurity(req, principal);
  if (!sec.ok) return NextResponse.json({ error: sec.error }, { status: sec.status });

  const parsed = SteerSchema.safeParse(await req.json().catch(() => null));
  if (!parsed.success) {
    return NextResponse.json({ error: "INVALID_STEER_INSTRUCTION" }, { status: 400 });
  }
  const { runId } = await context.params;
  const result = getConsoleRuntime().steerRun(runId, principal.tenantId, parsed.data.instruction);
  return NextResponse.json({ runId, ...result }, { status: result.ok ? 200 : 404 });
}
