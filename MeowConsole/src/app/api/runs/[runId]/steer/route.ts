import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import {
  buildBackendAuthHeaders,
  resolvePrincipalFromRequest,
  verifyMutationSecurity,
} from "@/server/auth/session";
import {
  buildNormalizedSteerRequest,
  getBackendRegistry,
} from "@/server/adapters/backend-adapters";
import { getConsoleRuntime } from "@/server/runtime";
import { parseOrCreateTraceparent } from "@/server/telemetry/otel";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const SteerSchema = z.object({ instruction: z.string().min(1).max(2000) });

export async function POST(
  req: NextRequest,
  context: { params: Promise<{ runId: string }> },
): Promise<NextResponse> {
  const auth = resolvePrincipalFromRequest(req);
  if (!auth.ok) {
    return NextResponse.json({ error: auth.error, message: auth.message }, { status: auth.status });
  }
  const { principal } = auth;
  const sec = verifyMutationSecurity(req, principal);
  if (!sec.ok) return NextResponse.json({ error: sec.error }, { status: sec.status });

  const parsed = SteerSchema.safeParse(await req.json().catch(() => null));
  if (!parsed.success) {
    return NextResponse.json({ error: "INVALID_STEER_INSTRUCTION" }, { status: 400 });
  }
  const { runId } = await context.params;
  const runtimeSvc = getConsoleRuntime();
  if (!runtimeSvc.canAccessRun(principal, runId)) {
    return NextResponse.json(
      { error: "RUN_NOT_FOUND", message: "Run not found in caller scope." },
      { status: 404 },
    );
  }
  const existingRun = runtimeSvc.getActiveRun(runId, principal.tenantId);
  if (
    existingRun &&
    existingRun.backend !== "agui_external" &&
    !getBackendRegistry()[existingRun.backend].supportsSteer
  ) {
    return NextResponse.json(
      {
        error: "STEER_UNSUPPORTED_BY_BACKEND",
        message: `Backend '${existingRun.backend}' does not support mid-flight steer.`,
      },
      { status: 400 },
    );
  }
  const result = runtimeSvc.steerRun(runId, principal.tenantId, parsed.data.instruction);
  if (!result.ok) {
    return NextResponse.json({ runId, ...result }, { status: 404 });
  }

  let remoteForwarded = false;
  const activeRun = runtimeSvc.getActiveRun(runId, principal.tenantId);
  if (activeRun && activeRun.remoteRunId && activeRun.backend !== "agui_external") {
    const trace = parseOrCreateTraceparent(req.headers.get("traceparent"));
    try {
      const steerReq = buildNormalizedSteerRequest(
        activeRun.backend,
        activeRun.remoteRunId,
        parsed.data.instruction,
      );
      if (steerReq) {
        const res = await fetch(steerReq.url, {
          method: "POST",
          headers: {
            ...buildBackendAuthHeaders(activeRun.backend, principal, trace.traceparent),
            "Content-Type": "application/json",
          },
          body: JSON.stringify(steerReq.body),
          redirect: "error",
          signal: AbortSignal.timeout(1500),
        });
        remoteForwarded = res.ok;
      }
    } catch {
      // Best-effort remote steer: never fail local steer if remote ID is invalid or offline
    }
  }

  return NextResponse.json({ runId, ...result, remoteForwarded }, { status: 200 });
}
