import { NextRequest, NextResponse } from "next/server";
import {
  SESSION_COOKIE_NAME,
  verifySignedSessionToken,
} from "@/server/auth/session";
import { probeAllBackendsHealth } from "@/server/adapters/backend-adapters";
import { getConsoleRuntime } from "@/server/runtime";
import { parseOrCreateTraceparent } from "@/server/telemetry/otel";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET(req: NextRequest): Promise<NextResponse> {
  const probeBackends = req.nextUrl.searchParams.get("probe") === "1";
  const wantDetails = probeBackends || req.nextUrl.searchParams.get("detail") === "1";

  // Shallow container healthcheck (`GET /api/ops/health` without `?probe=1` / `?detail=1`):
  // lightweight, unauthenticated, zero internal spans/feedbacks/backend probes.
  if (!wantDetails) {
    return NextResponse.json({
      ok: true,
      status: "ok",
      service: "MeowConsole",
      version: "0.1.0",
      backends: [],
    });
  }

  // Detailed ops telemetry and `?probe=1` strictly require a verified authenticated session!
  const rawCookie = req.cookies.get(SESSION_COOKIE_NAME)?.value;
  const principal = verifySignedSessionToken(rawCookie);
  if (!principal) {
    return NextResponse.json(
      {
        error: "UNAUTHORIZED",
        message: "Authenticated session is required for backend health probes and detailed ops telemetry.",
      },
      { status: 401 },
    );
  }

  const trace = parseOrCreateTraceparent(req.headers.get("traceparent"));
  const runtimeSvc = getConsoleRuntime();

  const backends = probeBackends
    ? await probeAllBackendsHealth(principal, trace.traceparent)
    : [];

  const ops = runtimeSvc.getOpsSnapshot(principal.tenantId);
  const totalServerCostMicroUsd = runtimeSvc.telemetry
    .getTotalServerCostMicroUsd(principal.tenantId)
    .toString();

  return NextResponse.json({
    ok: true,
    status: "ok",
    service: "MeowConsole",
    version: "0.1.0",
    sandboxProxyOrigin: process.env.NEXT_PUBLIC_SANDBOX_PROXY_ORIGIN ?? "http://127.0.0.1:3001",
    traceparent: trace.traceparent,
    ops: {
      killSwitchLevel: ops.killSwitchLevel,
      killSwitchReason: ops.killSwitchReason,
      sheddedTools: Array.from(ops.sheddedTools),
      activePolicyVersion: ops.activePolicyVersion,
      spendCapMicroUsd: ops.spendCapMicroUsd,
      totalServerCostMicroUsd,
      quotaHardExceeded: ops.quotaHardExceeded,
    },
    backends,
    spans: runtimeSvc.telemetry.listSpans(principal.tenantId, 20),
    feedbacks: runtimeSvc.telemetry.listFeedbacks(principal.tenantId, 20),
  });
}
