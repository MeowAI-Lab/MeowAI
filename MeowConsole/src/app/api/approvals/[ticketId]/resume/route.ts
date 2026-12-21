import { NextRequest, NextResponse } from "next/server";
import { ApprovalSubmitRequestSchema } from "@/shared/crypto-types";
import type { BackendKind } from "@/shared/protocol";
import {
  buildBackendAuthHeaders,
  resolvePrincipalFromRequest,
  verifyMutationSecurity,
} from "@/server/auth/session";
import { buildNormalizedApprovalResumeRequest } from "@/server/adapters/backend-adapters";
import { getConsoleRuntime } from "@/server/runtime";
import { parseOrCreateTraceparent } from "@/server/telemetry/otel";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const VALID_BACKENDS: ReadonlySet<string> = new Set<BackendKind>([
  "meowrag",
  "meowwiki",
  "meowflow",
  "meowharness",
  "meowgate",
  "meowvoice",
  "meowhub",
  "agui_external",
]);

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

  if (!result.ok) {
    return NextResponse.json(result, { status: result.status });
  }

  // W1-10: Use ticket's true originating backend & forward signed decision to the real backend!
  const ticketBackend: BackendKind = VALID_BACKENDS.has(result.ticket.backend)
    ? (result.ticket.backend as BackendKind)
    : "meowflow";
  const activeRun = runtimeSvc.getActiveRun(result.ticket.runId, principal.tenantId);
  const remoteRunId = activeRun?.remoteRunId ?? result.ticket.runId;
  const normalizedDecision: "approved" | "rejected" | "respond" =
    parsed.data.decision === "reject"
      ? "rejected"
      : parsed.data.decision === "respond"
        ? "respond"
        : "approved";

  const dispatchReq = buildNormalizedApprovalResumeRequest({
    backend: result.ticket.backend,
    remoteRunId,
    ticketId: result.ticket.ticketId,
    decision: normalizedDecision,
    hmacChallenge: parsed.data.hmacChallenge,
    reason: parsed.data.reason,
    responseText: parsed.data.responseText,
    expectedPlanHash: parsed.data.expectedPlanHash,
  });

  let backendDispatch: {
    readonly dispatched: boolean;
    readonly backend: string;
    readonly url?: string;
    readonly ok: boolean;
    readonly status?: number;
    readonly error?: string;
  } = { dispatched: false, backend: ticketBackend, ok: true };

  if (dispatchReq) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 3000);
    try {
      const upstream = await fetch(dispatchReq.url, {
        method: "POST",
        headers: {
          ...buildBackendAuthHeaders(dispatchReq.backend, principal, trace.traceparent),
          "Content-Type": "application/json",
        },
        body: JSON.stringify(dispatchReq.body),
        signal: controller.signal,
      });
      clearTimeout(timer);
      if (!upstream.ok) {
        const errText = await upstream.text().catch(() => "");
        const updatedTicket =
          runtimeSvc.approvals.markIndeterminate(
            result.ticket.ticketId,
            `Backend ${dispatchReq.backend} returned HTTP ${upstream.status}: ${errText.slice(0, 180)}`,
          ) ?? result.ticket;
        return NextResponse.json(
          {
            ok: false,
            code: "BACKEND_RESUME_FAILED",
            message: `Upstream ${dispatchReq.backend} rejected approval resume (HTTP ${upstream.status}).`,
            ticket: updatedTicket,
            backendDispatch: {
              dispatched: true,
              backend: dispatchReq.backend,
              url: dispatchReq.url,
              ok: false,
              status: upstream.status,
              error: errText.slice(0, 180),
            },
          },
          { status: 502 },
        );
      }
      backendDispatch = {
        dispatched: true,
        backend: dispatchReq.backend,
        url: dispatchReq.url,
        ok: true,
        status: upstream.status,
      };
    } catch (err) {
      clearTimeout(timer);
      const errMsg = err instanceof Error ? err.message : "CONNECTION_FAILED";
      const updatedTicket =
        runtimeSvc.approvals.markIndeterminate(
          result.ticket.ticketId,
          `Backend ${dispatchReq.backend} unreachable during resume: ${errMsg}`,
        ) ?? result.ticket;
      return NextResponse.json(
        {
          ok: false,
          code: "BACKEND_UNREACHABLE",
          message: `Upstream ${dispatchReq.backend} unreachable during approval resume: ${errMsg}`,
          ticket: updatedTicket,
          backendDispatch: {
            dispatched: true,
            backend: dispatchReq.backend,
            url: dispatchReq.url,
            ok: false,
            error: errMsg,
          },
        },
        { status: 502 },
      );
    }
  }

  runtimeSvc.eventLog.append({
    runId: result.ticket.runId,
    sessionId: result.ticket.sessionId,
    backend: ticketBackend,
    type: "approval_resolved",
    payload: {
      ticketId: result.ticket.ticketId,
      status: result.ticket.status,
      approverId: principal.userId,
      decision: parsed.data.decision,
      backend: ticketBackend,
      responseText: parsed.data.decision === "respond" ? parsed.data.responseText ?? parsed.data.reason : undefined,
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

  return NextResponse.json({ ...result, backendDispatch }, { status: result.status });
}
