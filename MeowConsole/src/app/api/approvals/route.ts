import { NextRequest, NextResponse } from "next/server";
import { resolvePrincipalFromRequest } from "@/server/auth/session";
import { getConsoleRuntime } from "@/server/runtime";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET(req: NextRequest): Promise<NextResponse> {
  const { principal } = resolvePrincipalFromRequest(req);
  const runtimeSvc = getConsoleRuntime();
  const tickets = runtimeSvc.approvals.listTickets(principal.tenantId);
  const auditReceipts = runtimeSvc.approvals.getAuditReceipts().slice(-20);
  return NextResponse.json({
    tickets,
    auditReceipts,
    ops: {
      killSwitchLevel: runtimeSvc.getOpsSnapshot().killSwitchLevel,
      sheddedTools: Array.from(runtimeSvc.getOpsSnapshot().sheddedTools),
      activePolicyVersion: runtimeSvc.getOpsSnapshot().activePolicyVersion,
    },
  });
}
