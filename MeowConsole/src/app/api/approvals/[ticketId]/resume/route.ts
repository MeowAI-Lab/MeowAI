import { NextRequest, NextResponse } from "next/server";
import { ApprovalSubmitRequestSchema } from "@/shared/crypto-types";
import { resolvePrincipalFromRequest, verifyMutationSecurity } from "@/server/auth/session";
import { getConsoleRuntime } from "@/server/runtime";
import { parseOrCreateTraceparent } from "@/server/telemetry/otel";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function POST(
  req: NextRequest,
  context: { params: Promise<{ ticketId: string }> },
): Promise<NextResponse> {
  const { principal } = resolvePrincipalFromRequest(req);
  const sec = verifyMutationSecurity(req, principal);
  if (!sec.ok) return NextResponse.json({ error: sec.error }, { status: sec.status });

  const { ticketId } = await context.params;
  const rawBody = (await req.json().catch(() => null)) as Record<string, unknown> | null;
  const parsed = ApprovalSubmitRequestSchema.safeParse({
    ...(rawBody ?? {}),
    ticketId,
  });
  if (!parsed.success) {
    return NextResponse.json(
      { error: "INVALID_APPROVAL_PAYLOAD", issues: parsed.error.issues },
      { status: 400 },
    );
  }

  const runtimeSvc = getConsoleRuntime();
  const ops = runtimeSvc.getOpsSnapshot();
  const trace = parseOrCreateTraceparent(req.headers.get("traceparent"));

  const result = runtimeSvc.approvals.resumeApproval({
    request: parsed.data,
    approver: {
      tenantId: principal.tenantId,
      userId: principal.userId,
      roles: principal.roles,
    },
    ops,
  });

  if (result.ok) {
    runtimeSvc.eventLog.append({
      runId: result.ticket.runId,
      sessionId: result.ticket.sessionId,
      backend: "meowflow",
      type: "approval_resolved",
      payload: {
        ticketId: result.ticket.ticketId,
        status: result.ticket.status,
        approverId: principal.userId,
        decision: parsed.data.decision,
        humanReceiptId: result.humanReceipt?.receiptId,
        agentReceiptId: result.agentReceipt?.receiptId,
      },
      traceparent: trace.traceparent,
    });

    if (parsed.data.decision === "reject") {
      runtimeSvc.telemetry.recordFeedback({
        traceId: trace.traceId,
        runId: result.ticket.runId,
        tenantId: principal.tenantId,
        kind: "approval_rejection",
        score: 0,
        reason: parsed.data.reason || "Operator rejected high-risk action",
      });
    }
  }

  return NextResponse.json(result, { status: result.status });
}
