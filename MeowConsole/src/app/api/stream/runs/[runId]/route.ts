import { NextRequest } from "next/server";
import { resolvePrincipalFromRequest } from "@/server/auth/session";
import { getConsoleRuntime } from "@/server/runtime";
import { SSE_RESPONSE_HEADERS } from "@/server/streaming/event-log";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET(
  req: NextRequest,
  context: { params: Promise<{ runId: string }> },
): Promise<Response> {
  const auth = resolvePrincipalFromRequest(req);
  if (!auth.ok) {
    return new Response(JSON.stringify({ error: auth.error, message: auth.message }), {
      status: auth.status,
      headers: { "Content-Type": "application/json" },
    });
  }
  const { principal } = auth;
  const { runId } = await context.params;
  const runtimeSvc = getConsoleRuntime();

  // P0-3: Strictly enforce tenantId + owner isolation even AFTER run events exist in eventLog!
  if (!runtimeSvc.canAccessRun(principal, runId)) {
    return new Response(
      JSON.stringify({ error: "RUN_NOT_FOUND", message: "Run not found in caller tenant scope." }),
      { status: 404, headers: { "Content-Type": "application/json" } },
    );
  }

  const headerLastId = req.headers.get("last-event-id");
  const queryAfter = req.nextUrl.searchParams.get("after");
  const lastEventId = Math.max(0, Number.parseInt(headerLastId ?? queryAfter ?? "0", 10) || 0);

  const stream = runtimeSvc.eventLog.createSseResponseStream({
    runId,
    lastEventId,
    signal: req.signal,
    heartbeatIntervalMs: 15_000,
  });

  return new Response(stream, {
    status: 200,
    headers: SSE_RESPONSE_HEADERS,
  });
}
