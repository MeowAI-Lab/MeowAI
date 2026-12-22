import { NextRequest, NextResponse } from "next/server";
import {
  buildBackendAuthHeaders,
  resolvePrincipalFromRequest,
  verifyMutationSecurity,
} from "@/server/auth/session";
import { buildNormalizedAbortUrl } from "@/server/adapters/backend-adapters";
import { getConsoleRuntime } from "@/server/runtime";
import { parseOrCreateTraceparent } from "@/server/telemetry/otel";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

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

  const { runId } = await context.params;
  const runtimeSvc = getConsoleRuntime();
  if (!runtimeSvc.canAccessRun(principal, runId)) {
    return NextResponse.json(
      { error: "RUN_NOT_FOUND", message: "Run not found in caller scope." },
      { status: 404 },
    );
  }
  const activeRun = runtimeSvc.getActiveRun(runId, principal.tenantId);
  const aborted = runtimeSvc.abortRun(runId, principal.tenantId);

  let remoteForwarded = false;
  if (aborted && activeRun && activeRun.remoteRunId && activeRun.backend !== "agui_external") {
    const trace = parseOrCreateTraceparent(req.headers.get("traceparent"));
    try {
      const abortUrl = buildNormalizedAbortUrl(activeRun.backend, activeRun.remoteRunId);
      if (abortUrl) {
        const res = await fetch(abortUrl, {
          method: "POST",
          headers: {
            ...buildBackendAuthHeaders(activeRun.backend, principal, trace.traceparent),
            "Content-Type": "application/json",
          },
          body: JSON.stringify({ reason: "user_abort" }),
          redirect: "error",
          signal: AbortSignal.timeout(1500),
        });
        remoteForwarded = res.ok;
      }
    } catch {
      // Best-effort remote abort: never fail local abort if remote ID is invalid or offline
    }
  }

  return NextResponse.json({ runId, aborted, remoteForwarded });
}
