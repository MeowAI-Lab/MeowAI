import { randomUUID } from "node:crypto";
import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { resolvePrincipalFromRequest, verifyMutationSecurity } from "@/server/auth/session";
import { getConsoleRuntime } from "@/server/runtime";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export async function GET(req: NextRequest): Promise<NextResponse> {
  resolvePrincipalFromRequest(req);
  const uri = req.nextUrl.searchParams.get("uri");
  if (!uri) {
    return NextResponse.json({ error: "MISSING_MCP_APP_URI" }, { status: 400 });
  }
  const app = getConsoleRuntime().getMcpApp(uri);
  if (!app) {
    return NextResponse.json({ error: "UNKNOWN_MCP_APP_URI" }, { status: 404 });
  }
  return NextResponse.json({
    resourceUri: app.resourceUri,
    title: app.title,
    mimeType: "text/html+mcp",
    sha256Fingerprint: app.sha256Fingerprint,
    html: app.html,
    allowedTools: app.allowedTools,
  });
}

const ReverseToolSchema = z.object({
  resourceUri: z.string(),
  toolName: z.string(),
  arguments: z.record(z.unknown()).default({}),
  sessionId: z.string().default("sess_mcp_app"),
  runId: z.string().optional(),
});

/**
 * Mediates reverse `mcp/callTool` invoked from inside the Double-Iframe MCP App.
 * Deny-by-Default allowlist; L2 writes NEVER execute silently — they mint a real HMAC-protected HITL ticket!
 */
export async function POST(req: NextRequest): Promise<NextResponse> {
  const { principal } = resolvePrincipalFromRequest(req);
  const sec = verifyMutationSecurity(req, principal);
  if (!sec.ok) return NextResponse.json({ error: sec.error }, { status: sec.status });

  const parsed = ReverseToolSchema.safeParse(await req.json().catch(() => null));
  if (!parsed.success) {
    return NextResponse.json({ error: "INVALID_MCP_APP_TOOL_CALL" }, { status: 400 });
  }

  const { resourceUri, toolName, arguments: args, sessionId, runId } = parsed.data;
  const runtimeSvc = getConsoleRuntime();
  if (!runtimeSvc.isMcpAppToolAllowed(resourceUri, toolName)) {
    return NextResponse.json(
      {
        error: "MCP_APP_TOOL_DENIED",
        message: `Tool '${toolName}' is not in the host deny-by-default allowlist for '${resourceUri}'.`,
      },
      { status: 403 },
    );
  }

  const ops = runtimeSvc.getOpsSnapshot();
  const ticket = runtimeSvc.approvals.createTicket({
    runId: runId ?? `run_mcpapp_${randomUUID().slice(0, 8)}`,
    sessionId,
    backend: "meowharness",
    tenantId: principal.tenantId,
    requesterId: principal.userId,
    actionType: "mcp_app_reverse_tool",
    toolName,
    targetResourceId: `mcpapp:${resourceUri}`,
    riskTier: "L2_HIGH_RISK_WRITE",
    irreversible: false,
    reversibleRollbackHint: "反向工具调用处于审批门禁态，签批前不会产生任何外部副作用。",
    rawSummary: `MCP App [${resourceUri}] 反向请求执行 L2 工具 ${toolName}。`,
    blastRadiusSummary: "由双层 iframe 沙箱反向发起，经 Host 强制路由至加密 HITL 审批门禁（零静默执行）。",
    rawProposedArgs: args,
    editableFields: Object.keys(args),
    diffs: [
      {
        fieldOrPath: `mcp_app.${toolName}`,
        before: "(未提交)",
        after: JSON.stringify(args),
        irreversible: false,
      },
    ],
    expectedVersion: 1,
    policyVersion: ops.activePolicyVersion,
    slaTier: "sync",
  });

  return NextResponse.json({
    ok: true,
    requiresApproval: true,
    ticket,
  });
}
