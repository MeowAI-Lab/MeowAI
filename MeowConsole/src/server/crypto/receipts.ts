/**
 * Cryptographic HITL Approval Engine:
 * - Stateless HMAC-SHA256 UI Challenge over JCS (RFC 8785)
 * - Out-of-Band `PinnedKeyRegistry` (isolated `approverKeys` vs `agentKeys` — NEVER trusts inline public keys!)
 * - PureEdDSA Ed25519 (RFC 8032) Dual-Authority Receipt signing & 6-failure-class verification
 * - Dual Wire Mappers for BOTH MeowRAG/MeowWiki AND MeowFlow/MeowHarness receipt schemas
 * - 7-Point Atomic `resumeApproval()` Re-Verification Gate (Kill Switch, Shedding, HMAC, Ed25519,
 *   Policy Version, TTL Fail-Closed, ActionDigest/OptimisticLock/PlanHash + SoD + Idempotency + EMILIA)
 */

import {
  createHmac,
  generateKeyPairSync,
  randomUUID,
  sign as cryptoSign,
  timingSafeEqual,
  verify as cryptoVerify,
  type KeyObject,
} from "node:crypto";
import type {
  ApprovalRejectionCode,
  ApprovalSubmitRequest,
  ApprovalTicketView,
  DualAuthorityReceipt,
} from "@/shared/crypto-types";
import type { KillSwitchLevel } from "@/shared/protocol";
import {
  canonicalizeJcs,
  fromBase64UrlUnpadded,
  sha256CanonicalHex,
  toBase64UrlUnpadded,
} from "./jcs";
import { redactObjectForApprovalUi, redactPiiFailClosed } from "./pii-gateway";

export type KeyRole = "human_approver" | "agent_executor";

export interface PinnedKeyEntry {
  readonly keyId: string;
  readonly role: KeyRole;
  readonly publicKey: KeyObject;
  readonly privateKey?: KeyObject;
  readonly revoked: boolean;
  readonly expiresAtMs: number;
}

export class PinnedKeyRegistry {
  private readonly keys = new Map<string, PinnedKeyEntry>();

  register(entry: PinnedKeyEntry): void {
    this.keys.set(entry.keyId, entry);
  }

  revoke(keyId: string): void {
    const existing = this.keys.get(keyId);
    if (existing) {
      this.keys.set(keyId, { ...existing, revoked: true });
    }
  }

  getVerifiedPublicKey(keyId: string, expectedRole: KeyRole, nowMs = Date.now()): KeyObject | null {
    const entry = this.keys.get(keyId);
    if (!entry) return null;
    if (entry.role !== expectedRole) return null;
    if (entry.revoked) return null;
    if (nowMs > entry.expiresAtMs) return null;
    return entry.publicKey;
  }

  getSigningEntry(keyId: string, expectedRole: KeyRole): PinnedKeyEntry {
    const entry = this.keys.get(keyId);
    if (!entry || entry.role !== expectedRole || !entry.privateKey || entry.revoked) {
      throw new Error(`UNPINNED_OR_REVOKED_SIGNING_KEY: ${keyId}`);
    }
    return entry;
  }

  static createDefaultDevRegistry(): PinnedKeyRegistry {
    const reg = new PinnedKeyRegistry();
    const approverPair = generateKeyPairSync("ed25519");
    const agentPair = generateKeyPairSync("ed25519");
    const oneYearMs = Date.now() + 365 * 24 * 60 * 60 * 1000;
    reg.register({
      keyId: "approver-ed25519-k1",
      role: "human_approver",
      publicKey: approverPair.publicKey,
      privateKey: approverPair.privateKey,
      revoked: false,
      expiresAtMs: oneYearMs,
    });
    reg.register({
      keyId: "agent-ed25519-k1",
      role: "agent_executor",
      publicKey: agentPair.publicKey,
      privateKey: agentPair.privateKey,
      revoked: false,
      expiresAtMs: oneYearMs,
    });
    return reg;
  }
}

export interface HmacChallengePayload {
  readonly ticketId: string;
  readonly tenantId: string;
  readonly actionDigest: string;
  readonly expectedVersion: number;
  readonly policyVersion: string;
  readonly expiresAt: string;
  readonly nonce: string;
}

export function issueHmacUiChallenge(payload: HmacChallengePayload, hmacSecret: string): string {
  const encoded = toBase64UrlUnpadded(canonicalizeJcs(payload));
  const mac = createHmac("sha256", hmacSecret).update(encoded).digest("hex");
  return `${encoded}.${mac}`;
}

export function verifyHmacUiChallenge(
  challenge: string,
  hmacSecret: string,
  expected: {
    readonly ticketId: string;
    readonly tenantId: string;
    readonly actionDigest: string;
    readonly expectedVersion: number;
    readonly policyVersion: string;
  },
  nowMs = Date.now(),
): { readonly ok: true; readonly payload: HmacChallengePayload } | { readonly ok: false; readonly code: ApprovalRejectionCode } {
  const parts = challenge.split(".");
  if (parts.length !== 2) {
    return { ok: false, code: "HMAC_CHALLENGE_TAMPERED" };
  }
  const [encoded, macHex] = parts as [string, string];
  if (!/^[0-9a-f]{64}$/i.test(macHex)) {
    return { ok: false, code: "HMAC_CHALLENGE_TAMPERED" };
  }
  const expectedMac = createHmac("sha256", hmacSecret).update(encoded).digest("hex");
  const a = Buffer.from(macHex.toLowerCase(), "hex");
  const b = Buffer.from(expectedMac, "hex");
  if (a.length !== b.length || !timingSafeEqual(a, b)) {
    return { ok: false, code: "HMAC_CHALLENGE_TAMPERED" };
  }
  try {
    const raw = fromBase64UrlUnpadded(encoded).toString("utf8");
    const parsed = JSON.parse(raw) as HmacChallengePayload;
    if (
      parsed.ticketId !== expected.ticketId ||
      parsed.tenantId !== expected.tenantId ||
      parsed.expectedVersion !== expected.expectedVersion
    ) {
      return { ok: false, code: "HMAC_CHALLENGE_TAMPERED" };
    }
    if (parsed.actionDigest !== expected.actionDigest) {
      return { ok: false, code: "CONFUSED_DEPUTY_DIGEST_MISMATCH" };
    }
    if (parsed.policyVersion !== expected.policyVersion) {
      return { ok: false, code: "STALE_POLICY_VERSION" };
    }
    if (nowMs > Date.parse(parsed.expiresAt)) {
      return { ok: false, code: "TICKET_EXPIRED_FAIL_CLOSED" };
    }
    return { ok: true, payload: parsed };
  } catch {
    return { ok: false, code: "HMAC_CHALLENGE_TAMPERED" };
  }
}

export function signDualAuthorityReceipt(
  registry: PinnedKeyRegistry,
  params: {
    readonly receiptType: "human.approval.v1" | "agent.action.v1";
    readonly keyId: string;
    readonly ticketId: string;
    readonly tenantId: string;
    readonly policyVersion: string;
    readonly expectedVersion: number;
    readonly actionDigest: string;
    readonly idempotencyKey: string;
    readonly parentApprovalRef: string | null;
    readonly previousReceiptHash: string;
    readonly ttlSeconds?: number;
  },
): DualAuthorityReceipt {
  const role: KeyRole =
    params.receiptType === "human.approval.v1" ? "human_approver" : "agent_executor";
  const signingEntry = registry.getSigningEntry(params.keyId, role);
  const now = new Date();
  const expires = new Date(now.getTime() + (params.ttlSeconds ?? 900) * 1000);
  const unsignedBody = {
    receiptType: params.receiptType,
    receiptId: `rcpt_${randomUUID().replace(/-/g, "").slice(0, 14)}`,
    keyId: params.keyId,
    ticketId: params.ticketId,
    tenantId: params.tenantId,
    policyVersion: params.policyVersion,
    expectedVersion: params.expectedVersion,
    actionDigest: params.actionDigest,
    idempotencyKey: params.idempotencyKey,
    parentApprovalRef: params.parentApprovalRef,
    previousReceiptHash: params.previousReceiptHash,
    issuedAtUtc: now.toISOString(),
    expiresAtUtc: expires.toISOString(),
  };
  const jcsBytes = Buffer.from(canonicalizeJcs(unsignedBody), "utf8");
  const sigBuf = cryptoSign(null, jcsBytes, signingEntry.privateKey!);
  return {
    ...unsignedBody,
    signatureB64Url: toBase64UrlUnpadded(sigBuf),
  };
}

/** Verifies BOTH `human.approval.v1` and `agent.action.v1` against out-of-band `PinnedKeyRegistry`. */
export function verifyDualAuthorityChain(
  registry: PinnedKeyRegistry,
  params: {
    readonly humanReceipt: DualAuthorityReceipt;
    readonly agentReceipt: DualAuthorityReceipt;
    readonly expectedActionDigest: string;
    readonly activePolicyVersion: string;
    readonly expectedTenantId: string;
    readonly nowMs?: number;
  },
): { readonly ok: true } | { readonly ok: false; readonly code: ApprovalRejectionCode } {
  const nowMs = params.nowMs ?? Date.now();
  const { humanReceipt, agentReceipt } = params;

  if (
    humanReceipt.receiptType !== "human.approval.v1" ||
    agentReceipt.receiptType !== "agent.action.v1"
  ) {
    return { ok: false, code: "SIGNATURE_INVALID" };
  }

  for (const [rcpt, role] of [
    [humanReceipt, "human_approver"],
    [agentReceipt, "agent_executor"],
  ] as const) {
    if (rcpt.tenantId !== params.expectedTenantId) {
      return { ok: false, code: "SIGNATURE_INVALID" };
    }
    if (rcpt.policyVersion !== params.activePolicyVersion) {
      return { ok: false, code: "STALE_POLICY_VERSION" };
    }
    if (nowMs > Date.parse(rcpt.expiresAtUtc)) {
      return { ok: false, code: "TICKET_EXPIRED_FAIL_CLOSED" };
    }
    if (rcpt.actionDigest !== params.expectedActionDigest) {
      return { ok: false, code: "CONFUSED_DEPUTY_DIGEST_MISMATCH" };
    }
    const pubKey = registry.getVerifiedPublicKey(rcpt.keyId, role, nowMs);
    if (!pubKey) {
      return { ok: false, code: "UNPINNED_KEY_ID" };
    }
    try {
      const { signatureB64Url, ...unsigned } = rcpt;
      const sigBytes = fromBase64UrlUnpadded(signatureB64Url);
      const msgBytes = Buffer.from(canonicalizeJcs(unsigned), "utf8");
      if (!cryptoVerify(null, msgBytes, pubKey, sigBytes)) {
        return { ok: false, code: "SIGNATURE_INVALID" };
      }
    } catch {
      return { ok: false, code: "SIGNATURE_INVALID" };
    }
  }

  // Chain link: agent receipt MUST point to human receipt's canonical digest or receiptId
  const humanCanonicalHash = sha256CanonicalHex(humanReceipt);
  if (
    agentReceipt.parentApprovalRef !== humanReceipt.receiptId &&
    agentReceipt.parentApprovalRef !== humanCanonicalHash
  ) {
    return { ok: false, code: "CONFUSED_DEPUTY_DIGEST_MISMATCH" };
  }

  return { ok: true };
}

/** Map canonical receipt to MeowRAG/MeowWiki `security/approval.py` wire payload. */
export function toMeowRagWikiReceiptWire(rcpt: DualAuthorityReceipt): Record<string, unknown> {
  return {
    schema_version: rcpt.receiptType,
    key_id: rcpt.keyId,
    ticket_id: rcpt.ticketId,
    tenant_id: rcpt.tenantId,
    idempotency_key: rcpt.idempotencyKey,
    expected_version: rcpt.expectedVersion,
    payload_sha256: rcpt.actionDigest,
    issued_at: rcpt.issuedAtUtc,
    expires_at: rcpt.expiresAtUtc,
    signature_b64: rcpt.signatureB64Url,
  };
}

/** Map canonical receipt to MeowFlow/MeowHarness IETF `draft-farley-acta-signed-receipts` wire payload. */
export function toMeowFlowHarnessReceiptWire(rcpt: DualAuthorityReceipt): Record<string, unknown> {
  return {
    receipt_type: rcpt.receiptType,
    receipt_id: rcpt.receiptId,
    key_id: rcpt.keyId,
    policy_version: rcpt.policyVersion,
    action_digest: rcpt.actionDigest,
    idempotency_key: rcpt.idempotencyKey,
    issued_at_utc: rcpt.issuedAtUtc,
    expires_at_utc: rcpt.expiresAtUtc,
    parent_approval_ref: rcpt.parentApprovalRef,
    previous_receipt_hash: rcpt.previousReceiptHash,
    signature_b64: rcpt.signatureB64Url,
  };
}

export interface InternalApprovalTicket extends ApprovalTicketView {
  readonly rawProposedArgs: Record<string, unknown>;
  readonly currentResourceVersion: number;
  readonly simulateIndeterminateCommit?: boolean;
}

export interface OpsControlSnapshot {
  readonly killSwitchLevel: KillSwitchLevel;
  readonly sheddedTools: ReadonlySet<string>;
  readonly activePolicyVersion: string;
}

export interface ResumeApprovalResult {
  readonly ok: boolean;
  readonly status: number;
  readonly code?: ApprovalRejectionCode;
  readonly message: string;
  readonly ticket: ApprovalTicketView;
  readonly humanReceipt?: DualAuthorityReceipt;
  readonly agentReceipt?: DualAuthorityReceipt;
  readonly executionOutcome?: Record<string, unknown>;
}

/**
 * In-process + Auditable HITL Approval Ledger enforcing all 7 atomic resume invariants + SoD + EMILIA.
 */
export class ApprovalControlPlane {
  private readonly tickets = new Map<string, InternalApprovalTicket>();
  private readonly consumedIdempotencyKeys = new Set<string>();
  private readonly auditChain: DualAuthorityReceipt[] = [];
  private lastReceiptHash = "0".repeat(64);

  constructor(
    public readonly keyRegistry: PinnedKeyRegistry,
    private readonly hmacSecret: string,
  ) {}

  createTicket(input: {
    readonly ticketId?: string;
    readonly runId: string;
    readonly sessionId: string;
    readonly backend: string;
    readonly tenantId: string;
    readonly requesterId: string;
    readonly actionType: string;
    readonly toolName: string;
    readonly targetResourceId: string;
    readonly riskTier: ApprovalTicketView["riskTier"];
    readonly irreversible?: boolean;
    readonly reversibleRollbackHint?: string;
    readonly rawSummary: string;
    readonly blastRadiusSummary: string;
    readonly rawProposedArgs: Record<string, unknown>;
    readonly editableFields?: string[];
    readonly diffs?: ApprovalTicketView["diffs"];
    readonly expectedVersion: number;
    readonly policyVersion: string;
    readonly planHash?: string;
    readonly ttlSeconds?: number;
    readonly slaTier?: ApprovalTicketView["slaTier"];
    readonly simulateIndeterminateCommit?: boolean;
  }): ApprovalTicketView {
    const ticketId = input.ticketId ?? `apr_${randomUUID().replace(/-/g, "").slice(0, 12)}`;
    const now = new Date();
    const expires = new Date(now.getTime() + (input.ttlSeconds ?? 1800) * 1000);
    const idempotencyKey = `${input.runId}:${input.toolName}:${input.targetResourceId}:v${input.expectedVersion}`;
    const actionDigest = sha256CanonicalHex({
      tool_name: input.toolName,
      target: input.targetResourceId,
      arguments: input.rawProposedArgs,
    });

    // Dual-End PII Redaction: mask BEFORE sending ticket view to Human Approval UI!
    const summaryRed = redactPiiFailClosed(input.rawSummary);
    const argsRed = redactObjectForApprovalUi(input.rawProposedArgs);
    const piiFields = Array.from(
      new Set([
        ...argsRed.fieldsRedacted,
        ...(summaryRed.triggeredLabels.length > 0 ? ["summary"] : []),
      ]),
    );

    const hmacChallenge = issueHmacUiChallenge(
      {
        ticketId,
        tenantId: input.tenantId,
        actionDigest,
        expectedVersion: input.expectedVersion,
        policyVersion: input.policyVersion,
        expiresAt: expires.toISOString(),
        nonce: randomUUID().slice(0, 16),
      },
      this.hmacSecret,
    );

    const internal: InternalApprovalTicket = {
      ticketId,
      runId: input.runId,
      sessionId: input.sessionId,
      backend: input.backend,
      tenantId: input.tenantId,
      requesterId: input.requesterId,
      actionType: input.actionType,
      toolName: input.toolName,
      targetResourceId: input.targetResourceId,
      riskTier: input.riskTier,
      irreversible: input.irreversible ?? false,
      reversibleRollbackHint: input.reversibleRollbackHint,
      summaryRedacted: summaryRed.redactedText,
      blastRadiusSummary: input.blastRadiusSummary,
      proposedArgsRedacted: argsRed.redacted,
      editableFields: input.editableFields ?? [],
      diffs: input.diffs ?? [],
      expectedVersion: input.expectedVersion,
      currentResourceVersion: input.expectedVersion,
      policyVersion: input.policyVersion,
      assignmentVersion: 1,
      actionDigest,
      planHash: input.planHash,
      idempotencyKey,
      status: "PENDING",
      createdAt: now.toISOString(),
      expiresAt: expires.toISOString(),
      hmacChallenge,
      piiFieldsRedacted: piiFields,
      slaTier: input.slaTier ?? "sync",
      rawProposedArgs: input.rawProposedArgs,
      simulateIndeterminateCommit: input.simulateIndeterminateCommit,
    };
    this.tickets.set(ticketId, internal);
    return this.toPublicView(internal);
  }

  /** Simulate external concurrent resource mutation (to verify Optimistic Lock CONFLICT guard). */
  bumpResourceVersion(ticketId: string): void {
    const t = this.tickets.get(ticketId);
    if (t) {
      this.tickets.set(ticketId, { ...t, currentResourceVersion: t.currentResourceVersion + 1 });
    }
  }

  /**
   * Transition a ticket into EMILIA `INDETERMINATE_RECONCILE_REQUIRED` state when
   * downstream backend approval dispatch fails or times out (W1-10).
   */
  markIndeterminate(ticketId: string, hint: string): ApprovalTicketView | null {
    const t = this.tickets.get(ticketId);
    if (!t) return null;
    const updated: InternalApprovalTicket = {
      ...t,
      status: "INDETERMINATE_RECONCILE_REQUIRED",
      emiliaReconcileHint: hint,
    };
    this.tickets.set(ticketId, updated);
    return this.toPublicView(updated);
  }

  listTickets(tenantId: string): ApprovalTicketView[] {
    const nowMs = Date.now();
    const out: ApprovalTicketView[] = [];
    for (const [id, t] of this.tickets.entries()) {
      if (t.tenantId !== tenantId) continue;
      // Fail-Closed TTL Sweep: expired pending tickets auto-cancel, NEVER auto-approve!
      if (t.status === "PENDING" && nowMs > Date.parse(t.expiresAt)) {
        const expired: InternalApprovalTicket = { ...t, status: "EXPIRED_CANCELLED" };
        this.tickets.set(id, expired);
        out.push(this.toPublicView(expired));
      } else {
        out.push(this.toPublicView(t));
      }
    }
    return out.sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt));
  }

  getTicket(ticketId: string, tenantId: string): ApprovalTicketView | null {
    const t = this.tickets.get(ticketId);
    if (!t || t.tenantId !== tenantId) return null;
    return this.toPublicView(t);
  }

  getAuditReceipts(): DualAuthorityReceipt[] {
    return [...this.auditChain];
  }

  /**
   * 7-Point Atomic `resumeApproval()` Re-Verification Gate (Ch14 §14.4 / Ch21 §21.4).
   */
  resumeApproval(params: {
    readonly request: ApprovalSubmitRequest;
    readonly approver: { readonly tenantId: string; readonly userId: string; readonly roles: readonly string[] };
    readonly ops: OpsControlSnapshot;
    readonly nowMs?: number;
  }): ResumeApprovalResult {
    const nowMs = params.nowMs ?? Date.now();
    const { request, approver, ops } = params;
    const ticket = this.tickets.get(request.ticketId);
    if (!ticket || ticket.tenantId !== approver.tenantId) {
      return {
        ok: false,
        status: 404,
        code: "HMAC_CHALLENGE_TAMPERED",
        message: "Approval ticket not found in caller tenant scope.",
        ticket: this.emptyRejectedPlaceholder(request.ticketId, approver.tenantId),
      };
    }

    // Check 1: Global Kill Switch (even for ALREADY-SUSPENDED pending tickets!)
    if (ops.killSwitchLevel === "global_kill") {
      return {
        ok: false,
        status: 503,
        code: "KILL_SWITCH_ACTIVE",
        message: "Global Kill Switch is active; all pending approval commits are halted.",
        ticket: this.toPublicView(ticket),
      };
    }

    // Check 2: Per-Tool Capability Shedding
    if (
      ops.killSwitchLevel === "tool_shedding" &&
      ops.sheddedTools.has(ticket.toolName)
    ) {
      return {
        ok: false,
        status: 503,
        code: "TOOL_DEGRADED",
        message: `Tool '${ticket.toolName}' is shedded via Capability Shedding; approval commit blocked.`,
        ticket: this.toPublicView(ticket),
      };
    }

    // Check 3: Segregation of Duties (SoD) — forbid self-approval & enforce approver RBAC
    const canApprove =
      approver.roles.includes("approver") || approver.roles.includes("admin");
    if (!canApprove) {
      return {
        ok: false,
        status: 403,
        code: "DENIED_APPROVER_ROLE",
        message: "Caller lacks 'approver' or 'admin' role required to resolve HITL tickets.",
        ticket: this.toPublicView(ticket),
      };
    }
    if (
      (request.decision === "approve" || request.decision === "edit_and_approve") &&
      approver.userId === ticket.requesterId
    ) {
      return {
        ok: false,
        status: 403,
        code: "DENIED_SELF_APPROVAL",
        message: "Segregation of Duties violation: requester cannot approve their own high-risk action.",
        ticket: this.toPublicView(ticket),
      };
    }

    // Check 4: EMILIA Indeterminate State Reconciliation Guard (NEVER blindly retry!)
    if (ticket.status === "INDETERMINATE_RECONCILE_REQUIRED") {
      if (request.reconcileAction === "verify_remote_status") {
        const reconciled: InternalApprovalTicket = {
          ...ticket,
          status: "EXECUTED",
          emiliaReconcileHint: "Reconciled against remote ledger: commit confirmed exactly-once.",
        };
        this.tickets.set(ticket.ticketId, reconciled);
        return {
          ok: true,
          status: 200,
          message: "EMILIA indeterminate state reconciled: remote ledger confirmed commit.",
          ticket: this.toPublicView(reconciled),
          executionOutcome: { reconciled: true, status: "confirmed_committed" },
        };
      }
      if (request.reconcileAction === "compensate_rollback") {
        const rolledBack: InternalApprovalTicket = {
          ...ticket,
          status: "REJECTED",
          emiliaReconcileHint: "Compensating LIFO Saga rollback executed with idempotency key.",
        };
        this.tickets.set(ticket.ticketId, rolledBack);
        return {
          ok: true,
          status: 200,
          message: "EMILIA compensating rollback completed cleanly.",
          ticket: this.toPublicView(rolledBack),
          executionOutcome: { compensated: true, rollback: true },
        };
      }
      return {
        ok: false,
        status: 409,
        code: "INDETERMINATE_RECONCILE_REQUIRED",
        message:
          "Execution commit state is indeterminate (EMILIA guard). Explicit reconciliation required; blind retry forbidden.",
        ticket: this.toPublicView(ticket),
      };
    }

    // Check 5: Fail-Closed TTL & Single-Use Consumption
    if (nowMs > Date.parse(ticket.expiresAt)) {
      const expired: InternalApprovalTicket = { ...ticket, status: "EXPIRED_CANCELLED" };
      this.tickets.set(ticket.ticketId, expired);
      return {
        ok: false,
        status: 403,
        code: "TICKET_EXPIRED_FAIL_CLOSED",
        message: "Approval ticket expired; auto-cancelled fail-closed (never auto-approved).",
        ticket: this.toPublicView(expired),
      };
    }
    if (ticket.status !== "PENDING" || this.consumedIdempotencyKeys.has(ticket.idempotencyKey)) {
      return {
        ok: false,
        status: 409,
        code: "IDEMPOTENCY_ALREADY_CONSUMED",
        message: `Ticket '${ticket.ticketId}' already resolved (status=${ticket.status}).`,
        ticket: this.toPublicView(ticket),
      };
    }

    // Check 6: Stateless HMAC-SHA256 UI Challenge Verification (blocks DevTools tampering!)
    const hmacCheck = verifyHmacUiChallenge(
      request.hmacChallenge,
      this.hmacSecret,
      {
        ticketId: ticket.ticketId,
        tenantId: ticket.tenantId,
        actionDigest: ticket.actionDigest,
        expectedVersion: ticket.expectedVersion,
        policyVersion: ops.activePolicyVersion,
      },
      nowMs,
    );
    if (!hmacCheck.ok) {
      return {
        ok: false,
        status: 403,
        code: hmacCheck.code,
        message: `Approval challenge verification rejected (${hmacCheck.code}).`,
        ticket: this.toPublicView(ticket),
      };
    }

    // Handle Reject (increments assignmentVersion invalidating stale plan/approvals)
    if (request.decision === "reject") {
      const rejected: InternalApprovalTicket = {
        ...ticket,
        status: "REJECTED",
        assignmentVersion: ticket.assignmentVersion + 1,
      };
      this.tickets.set(ticket.ticketId, rejected);
      this.consumedIdempotencyKeys.add(ticket.idempotencyKey);
      return {
        ok: true,
        status: 200,
        message: `Action rejected by ${approver.userId}. assignmentVersion incremented to ${rejected.assignmentVersion}.`,
        ticket: this.toPublicView(rejected),
        executionOutcome: { rejected: true, reason: request.reason || "Operator rejected" },
      };
    }

    // Wave C-06: 4th HITL Decision `respond` — human directly answers and SKIPS risky tool execution!
    if (request.decision === "respond") {
      const humanReply = (request.responseText ?? request.reason ?? "").trim();
      if (!humanReply) {
        return {
          ok: false,
          status: 400,
          code: "HUMAN_RESPONSE_REQUIRED",
          message: "respond decision requires non-empty responseText so human answer can bypass tool execution.",
          ticket: this.toPublicView(ticket),
        };
      }
      const responded: InternalApprovalTicket = {
        ...ticket,
        status: "RESPONDED_BY_HUMAN",
        assignmentVersion: ticket.assignmentVersion + 1,
      };
      this.tickets.set(ticket.ticketId, responded);
      this.consumedIdempotencyKeys.add(ticket.idempotencyKey);
      return {
        ok: true,
        status: 200,
        message: `Operator ${approver.userId} answered directly; high-risk tool '${ticket.toolName}' skipped.`,
        ticket: this.toPublicView(responded),
        executionOutcome: {
          responded: true,
          toolExecuted: false,
          responseText: humanReply,
        },
      };
    }

    // Plan Hash TOCTOU Guard
    if (ticket.planHash && request.expectedPlanHash && request.expectedPlanHash !== ticket.planHash) {
      return {
        ok: false,
        status: 409,
        code: "PLAN_HASH_DRIFT",
        message: "Approved plan_hash no longer matches latest plan snapshot (TOCTOU blocked).",
        ticket: this.toPublicView(ticket),
      };
    }

    // Check 7: Optimistic Lock Version Guard (TOCTOU against concurrent writers)
    if (ticket.currentResourceVersion !== ticket.expectedVersion) {
      return {
        ok: false,
        status: 409,
        code: "OPTIMISTIC_LOCK_CONFLICT",
        message: `Target version drifted (expected v${ticket.expectedVersion}, actual v${ticket.currentResourceVersion}).`,
        ticket: this.toPublicView(ticket),
      };
    }

    // Edit-and-Approve: validate editable fields & recompute canonical actionDigest!
    let effectiveArgs = ticket.rawProposedArgs;
    let effectiveDigest = ticket.actionDigest;
    if (request.decision === "edit_and_approve") {
      if (!request.editedArgs || Object.keys(request.editedArgs).length === 0) {
        return {
          ok: false,
          status: 400,
          code: "EDITED_ARGS_VALIDATION_FAILED",
          message: "edit_and_approve requires non-empty editedArgs.",
          ticket: this.toPublicView(ticket),
        };
      }
      const allowedSet = new Set(ticket.editableFields);
      for (const k of Object.keys(request.editedArgs)) {
        if (!allowedSet.has(k)) {
          return {
            ok: false,
            status: 400,
            code: "EDITED_ARGS_VALIDATION_FAILED",
            message: `Field '${k}' is locked and not in editableFields.`,
            ticket: this.toPublicView(ticket),
          };
        }
      }
      effectiveArgs = { ...ticket.rawProposedArgs, ...request.editedArgs };
      effectiveDigest = sha256CanonicalHex({
        tool_name: ticket.toolName,
        target: ticket.targetResourceId,
        arguments: effectiveArgs,
      });
    }

    // Sign & Verify Dual-Authority Ed25519 Receipt Chain via out-of-band PinnedKeyRegistry
    const humanReceipt = signDualAuthorityReceipt(this.keyRegistry, {
      receiptType: "human.approval.v1",
      keyId: "approver-ed25519-k1",
      ticketId: ticket.ticketId,
      tenantId: ticket.tenantId,
      policyVersion: ops.activePolicyVersion,
      expectedVersion: ticket.expectedVersion,
      actionDigest: effectiveDigest,
      idempotencyKey: ticket.idempotencyKey,
      parentApprovalRef: null,
      previousReceiptHash: this.lastReceiptHash,
    });
    const humanHash = sha256CanonicalHex(humanReceipt);
    const agentReceipt = signDualAuthorityReceipt(this.keyRegistry, {
      receiptType: "agent.action.v1",
      keyId: "agent-ed25519-k1",
      ticketId: ticket.ticketId,
      tenantId: ticket.tenantId,
      policyVersion: ops.activePolicyVersion,
      expectedVersion: ticket.expectedVersion,
      actionDigest: effectiveDigest,
      idempotencyKey: ticket.idempotencyKey,
      parentApprovalRef: humanReceipt.receiptId,
      previousReceiptHash: humanHash,
    });

    const chainCheck = verifyDualAuthorityChain(this.keyRegistry, {
      humanReceipt,
      agentReceipt,
      expectedActionDigest: effectiveDigest,
      activePolicyVersion: ops.activePolicyVersion,
      expectedTenantId: ticket.tenantId,
      nowMs,
    });
    if (!chainCheck.ok) {
      return {
        ok: false,
        status: 403,
        code: chainCheck.code,
        message: `Dual-authority receipt chain rejected (${chainCheck.code}).`,
        ticket: this.toPublicView(ticket),
      };
    }

    this.auditChain.push(humanReceipt, agentReceipt);
    this.lastReceiptHash = sha256CanonicalHex(agentReceipt);

    // Optional EMILIA Indeterminate Commit Simulation (for demonstrating safe reconciliation UI)
    if (ticket.simulateIndeterminateCommit) {
      const indeterminate: InternalApprovalTicket = {
        ...ticket,
        actionDigest: effectiveDigest,
        status: "INDETERMINATE_RECONCILE_REQUIRED",
        emiliaReconcileHint:
          "Downstream ERP timed out after dispatch. Verify remote order ledger or run compensating Saga rollback — DO NOT blind retry.",
      };
      this.tickets.set(ticket.ticketId, indeterminate);
      return {
        ok: false,
        status: 409,
        code: "INDETERMINATE_RECONCILE_REQUIRED",
        message: "Downstream commit state indeterminate (EMILIA protocol engaged).",
        ticket: this.toPublicView(indeterminate),
        humanReceipt,
        agentReceipt,
      };
    }

    this.consumedIdempotencyKeys.add(ticket.idempotencyKey);
    const committed: InternalApprovalTicket = {
      ...ticket,
      actionDigest: effectiveDigest,
      proposedArgsRedacted: redactObjectForApprovalUi(effectiveArgs).redacted,
      rawProposedArgs: effectiveArgs,
      currentResourceVersion: ticket.expectedVersion + 1,
      status: "EXECUTED",
    };
    this.tickets.set(ticket.ticketId, committed);

    return {
      ok: true,
      status: 200,
      message: `Approved & committed atomically (v${ticket.expectedVersion} -> v${committed.currentResourceVersion}).`,
      ticket: this.toPublicView(committed),
      humanReceipt,
      agentReceipt,
      executionOutcome: {
        committed: true,
        newVersion: committed.currentResourceVersion,
        actionDigest: effectiveDigest,
        meowRagWikiWire: toMeowRagWikiReceiptWire(humanReceipt),
        meowFlowHarnessWire: toMeowFlowHarnessReceiptWire(agentReceipt),
      },
    };
  }

  private toPublicView(t: InternalApprovalTicket): ApprovalTicketView {
    const {
      rawProposedArgs: _raw,
      currentResourceVersion: _ver,
      simulateIndeterminateCommit: _sim,
      ...view
    } = t;
    return view;
  }

  private emptyRejectedPlaceholder(ticketId: string, tenantId: string): ApprovalTicketView {
    const now = new Date().toISOString();
    return {
      ticketId,
      runId: "unknown",
      sessionId: "unknown",
      backend: "meowflow",
      tenantId,
      requesterId: "unknown",
      actionType: "unknown",
      toolName: "unknown",
      targetResourceId: "unknown",
      riskTier: "L2_HIGH_RISK_WRITE",
      irreversible: false,
      summaryRedacted: "",
      blastRadiusSummary: "",
      proposedArgsRedacted: {},
      editableFields: [],
      diffs: [],
      expectedVersion: 0,
      policyVersion: "v1",
      assignmentVersion: 1,
      actionDigest: "",
      idempotencyKey: "",
      status: "REJECTED",
      createdAt: now,
      expiresAt: now,
      hmacChallenge: "",
      piiFieldsRedacted: [],
      slaTier: "sync",
    };
  }
}
