import { NextRequest, NextResponse } from "next/server";
import { resolvePrincipalFromRequest } from "@/server/auth/session";
import { probeAllBackendsHealth } from "@/server/adapters/backend-adapters";
import { getConsoleRuntime } from "@/server/runtime";
import { parseOrCreateTraceparent } from "@/server/telemetry/otel";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET(req: NextRequest): Promise<NextResponse> {
  const { principal } = resolvePrincipalFromRequest(req);
  const trace = parseOrCreateTraceparent(req.headers.get("traceparent"));
  const runtimeSvc = getConsoleRuntime();
  const probeBackends = req.nextUrl.searchParams.get("probe") === "1";

  const backends = probeBackends
    ? await probeAllBackendsHealth(principal, trace.traceparent)
    : [];

  const ops = runtimeSvc.getOpsSnapshot();
  const totalServerCostMicroUsd = runtimeSvc.telemetry
    .getTotalServerCostMicroUsd(principal.tenantId)
    .toString();

  return NextResponse.json({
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
