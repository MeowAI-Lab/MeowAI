import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { resolvePrincipalFromRequest, verifyMutationSecurity } from "@/server/auth/session";
import { getConsoleRuntime } from "@/server/runtime";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET(req: NextRequest): Promise<NextResponse> {
  resolvePrincipalFromRequest(req);
  const runtimeSvc = getConsoleRuntime();
  const spillUri = req.nextUrl.searchParams.get("spillUri");
  if (spillUri) {
    return NextResponse.json({
      spillUri,
      content: runtimeSvc.getSpillBlob(spillUri),
    });
  }
  return NextResponse.json({
    conflicts: runtimeSvc.listConflicts(),
    memories: runtimeSvc.listMemories(),
  });
}

const ActionSchema = z.discriminatedUnion("action", [
  z.object({
    action: z.literal("resolve_conflict"),
    conflictId: z.string(),
    resolution: z.enum(["resolved_a", "resolved_b", "marked_obsolete"]),
    note: z.string().max(300).default(""),
  }),
  z.object({
    action: z.literal("update_memory"),
    memoryId: z.string(),
    content: z.string().min(1).max(1000),
  }),
  z.object({
    action: z.literal("forget_memory"),
    memoryId: z.string(),
  }),
  z.object({
    action: z.literal("forget_all_memories"),
  }),
]);

export async function POST(req: NextRequest): Promise<NextResponse> {
  const { principal } = resolvePrincipalFromRequest(req);
  const sec = verifyMutationSecurity(req, principal);
  if (!sec.ok) return NextResponse.json({ error: sec.error }, { status: sec.status });

  const parsed = ActionSchema.safeParse(await req.json().catch(() => null));
  if (!parsed.success) {
    return NextResponse.json({ error: "INVALID_PROVENANCE_ACTION" }, { status: 400 });
  }

  const runtimeSvc = getConsoleRuntime();
  const data = parsed.data;
  if (data.action === "resolve_conflict") {
    const updated = runtimeSvc.resolveConflict(
      data.conflictId,
      data.resolution,
      principal.userId,
      data.note,
    );
    if (!updated) return NextResponse.json({ error: "CONFLICT_NOT_FOUND" }, { status: 404 });
    return NextResponse.json({ conflict: updated });
  }
  if (data.action === "update_memory") {
    const updated = runtimeSvc.updateMemory(data.memoryId, data.content);
    if (!updated) return NextResponse.json({ error: "MEMORY_NOT_FOUND" }, { status: 404 });
    return NextResponse.json({ memory: updated });
  }
  if (data.action === "forget_memory") {
    return NextResponse.json(runtimeSvc.forgetMemory(data.memoryId));
  }
  return NextResponse.json(runtimeSvc.forgetAllMemories());
}
