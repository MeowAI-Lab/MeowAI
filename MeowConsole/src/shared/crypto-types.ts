/**
 * Cryptographic HITL Approval, Dual-Authority Signed Receipt & EMILIA Indeterminate State Schemas.
 *
 * Bridges BOTH:
 * 1) MeowRAG / MeowWiki schema (`schema_version`, `ticket_id`, `payload_sha256`, `expected_version`)
 * 2) MeowFlow / MeowHarness IETF `draft-farley-acta-signed-receipts` schema (`receipt_type`, `action_digest`, `parent_approval_ref`)
 */

import { z } from "zod";

export const RiskTierSchema = z.enum([
  "L0_READ",
  "L1_REVERSIBLE_WRITE",
  "L2_HIGH_RISK_WRITE",
  "L3_CRITICAL_RESTRICTED",
]);
export type RiskTier = z.infer<typeof RiskTierSchema>;

export const ApprovalDecisionSchema = z.enum([
  "approve",
  "edit_and_approve",
  "reject",
  "respond",
  "clarify",
]);
export type ApprovalDecision = z.infer<typeof ApprovalDecisionSchema>;

export const ApprovalStatusSchema = z.enum([
  "PENDING",
  "EXECUTED",
  "REJECTED",
  "RESPONDED_BY_HUMAN",
  "EXPIRED_CANCELLED",
  "INDETERMINATE_RECONCILE_REQUIRED",
]);
export type ApprovalStatus = z.infer<typeof ApprovalStatusSchema>;

export const DiffHunkSchema = z.object({
  fieldOrPath: z.string(),
  before: z.string(),
  after: z.string(),
  irreversible: z.boolean().default(false),
});
export type DiffHunk = z.infer<typeof DiffHunkSchema>;

/** Browser-safe approval ticket view (NEVER contains unmasked PII or signing secrets!) */
export const ApprovalTicketViewSchema = z.object({
  ticketId: z.string(),
  runId: z.string(),
  sessionId: z.string(),
  backend: z.string(),
  tenantId: z.string(),
  requesterId: z.string(),
  actionType: z.string(),
  toolName: z.string(),
  targetResourceId: z.string(),
  riskTier: RiskTierSchema,
  irreversible: z.boolean().default(false),
  reversibleRollbackHint: z.string().optional(),
  summaryRedacted: z.string(),
  blastRadiusSummary: z.string(),
  /** Redacted structured args for display & optional schema-validated editing */
  proposedArgsRedacted: z.record(z.string(), z.unknown()),
  editableFields: z.array(z.string()).default([]),
  diffs: z.array(DiffHunkSchema).default([]),
  expectedVersion: z.number().int().nonnegative(),
  policyVersion: z.string(),
  assignmentVersion: z.number().int().positive().default(1),
  actionDigest: z.string(),
  planHash: z.string().optional(),
  idempotencyKey: z.string(),
  status: ApprovalStatusSchema,
  createdAt: z.string(),
  expiresAt: z.string(),
  /** Stateless tamper-proof HMAC-SHA256 challenge issued by BFF over JCS(ticket snapshot) */
  hmacChallenge: z.string(),
  piiFieldsRedacted: z.array(z.string()).default([]),
  emiliaReconcileHint: z.string().optional(),
  slaTier: z.enum(["sync", "async_4h", "async_12h", "async_24h"]).default("sync"),
});
export type ApprovalTicketView = z.infer<typeof ApprovalTicketViewSchema>;

export const ApprovalSubmitRequestSchema = z.object({
  ticketId: z.string(),
  decision: ApprovalDecisionSchema,
  hmacChallenge: z.string().min(16),
  editedArgs: z.record(z.string(), z.unknown()).optional(),
  responseText: z.string().max(4000).optional(),
  reason: z.string().max(1000).default(""),
  expectedPlanHash: z.string().optional(),
  /** Optional explicit reconciliation confirmation for EMILIA indeterminate states */
  reconcileAction: z.enum(["verify_remote_status", "compensate_rollback"]).optional(),
});
export type ApprovalSubmitRequest = z.infer<typeof ApprovalSubmitRequestSchema>;

/** Dual-Authority Signed Execution Receipt (JCS RFC 8785 + PureEdDSA Ed25519 RFC 8032) */
export const DualAuthorityReceiptSchema = z.object({
  receiptType: z.enum(["human.approval.v1", "agent.action.v1"]),
  receiptId: z.string(),
  keyId: z.string(),
  ticketId: z.string(),
  tenantId: z.string(),
  policyVersion: z.string(),
  expectedVersion: z.number().int().nonnegative(),
  actionDigest: z.string(),
  idempotencyKey: z.string(),
  parentApprovalRef: z.string().nullable().default(null),
  previousReceiptHash: z.string(),
  issuedAtUtc: z.string(),
  expiresAtUtc: z.string(),
  /** Unpadded base64url PureEdDSA Ed25519 signature computed over JCS(body without signature) */
  signatureB64Url: z.string(),
});
export type DualAuthorityReceipt = z.infer<typeof DualAuthorityReceiptSchema>;

export const ApprovalRejectionCodeSchema = z.enum([
  "KILL_SWITCH_ACTIVE",
  "TOOL_DEGRADED",
  "HMAC_CHALLENGE_TAMPERED",
  "SIGNATURE_INVALID",
  "UNPINNED_KEY_ID",
  "CONFUSED_DEPUTY_DIGEST_MISMATCH",
  "STALE_POLICY_VERSION",
  "TICKET_EXPIRED_FAIL_CLOSED",
  "OPTIMISTIC_LOCK_CONFLICT",
  "DENIED_SELF_APPROVAL",
  "DENIED_APPROVER_ROLE",
  "IDEMPOTENCY_ALREADY_CONSUMED",
  "PLAN_HASH_DRIFT",
  "EDITED_ARGS_VALIDATION_FAILED",
  "EDIT_AND_APPROVE_UNSUPPORTED",
  "RESPOND_UNSUPPORTED",
  "HUMAN_RESPONSE_REQUIRED",
  "INDETERMINATE_RECONCILE_REQUIRED",
  "RECONCILIATION_UNCONFIRMED",
]);
export type ApprovalRejectionCode = z.infer<typeof ApprovalRejectionCodeSchema>;
