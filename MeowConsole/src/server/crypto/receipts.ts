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
  randomBytes,
  randomUUID,
  sign as cryptoSign,
  timingSafeEqual,
  verify as cryptoVerify,
  type KeyObject,
} from "node:crypto";
import type {
  ApprovalDecision,
  ApprovalRejectionCode,
  ApprovalSubmitRequest,
  ApprovalTicketView,
  DualAuthorityReceipt,
} from "@/shared/crypto-types";
import type { KillSwitchLevel } from "@/shared/protocol";
import { requireRuntimeSecret } from "@/server/auth/session";
import {
  canonicalizeJcs,
  fromBase64UrlUnpadded,
  sha256CanonicalHex,
  toBase64UrlUnpadded,
} from "./jcs";
import { redactObjectForApprovalUi, redactPiiFailClosed } from "./pii-gateway";

export type KeyRole = "human_approver" | "agent_executor";

function isExpiredFailClosed(expiresAtIso: string, nowMs: number): boolean {
  const expMs = Date.parse(expiresAtIso);
  return !Number.isFinite(expMs) || nowMs > expMs;
}

const NON_EXECUTING_SELF_ALLOWED_DECISIONS: ReadonlySet<ApprovalDecision> = new Set([
  "reject",
  "clarify",
]);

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
    if (!Number.isFinite(entry.expiresAtMs) || nowMs > entry.expiresAtMs) return null;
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

export const DEFAULT_MEOWVOICE_HITL_HMAC_SECRET = "meowconsole-dev-hmac-secret-change-in-prod";
export const DEFAULT_MEOWHUB_HITL_HMAC_SECRET = "meowconsole-dev-hmac-secret-change-in-prod";
export const DEFAULT_MEOWHUB_HMAC_SIGNING_SECRET = "meowconsole-dev-hmac-secret-change-in-prod";
export const DEFAULT_MEOWHUB_APPROVAL_DOMAIN_TAG = "meowhub-tool-approval-v2";

export function getMeowVoiceHitlHmacSecret(): string {
  return requireRuntimeSecret(process.env.MEOWVOICE_HITL_HMAC_SECRET, {
    name: "MEOWVOICE_HITL_HMAC_SECRET",
    devDefault: DEFAULT_MEOWVOICE_HITL_HMAC_SECRET,
    minLength: 32,
  });
}

export function getMeowHubHitlHmacSecret(): string {
  return requireRuntimeSecret(process.env.MEOWHUB_HITL_HMAC_SECRET, {
    name: "MEOWHUB_HITL_HMAC_SECRET",
    devDefault: DEFAULT_MEOWHUB_HITL_HMAC_SECRET,
    minLength: 32,
  });
}

export function getMeowHubHmacSigningSecret(): string {
  return requireRuntimeSecret(process.env.MEOWHUB_HMAC_SIGNING_SECRET, {
    name: "MEOWHUB_HMAC_SIGNING_SECRET",
    devDefault: DEFAULT_MEOWHUB_HMAC_SIGNING_SECRET,
    minLength: 32,
  });
}

/**
 * Compute MeowVoice / MeowHub canonical action digest: `sha256CanonicalHex({ tool_name, args })`.
 * Distinct from Console's internal `{ tool_name, target, arguments }` digest.
 */
export function computeVoiceActionDigest(
  toolName: string,
  args?: Record<string, unknown>,
): string {
  return sha256CanonicalHex({ tool_name: toolName, args: args ?? {} });
}

export interface ApprovalHmacArrayParams {
  readonly hmacSecret: string;
  readonly approvalId: string;
  readonly toolCallId: string;
  readonly toolName: string;
  readonly inputDigest: string;
  readonly planHash: string;
  readonly domainTag?: string;
}

/**
 * Injective JSON-array HMAC-SHA256 hex signature matching `MeowHub` / `@meowai/core`
 * `signApprovalHmacArray` (`canonicalizeJcs([domainTag, approvalId, toolCallId, toolName, inputDigest, planHash])`).
 */
export function signApprovalHmacArray(params: ApprovalHmacArrayParams): string {
  const payload = canonicalizeJcs([
    params.domainTag ?? DEFAULT_MEOWHUB_APPROVAL_DOMAIN_TAG,
    params.approvalId,
    params.toolCallId,
    params.toolName,
    params.inputDigest,
    params.planHash,
  ]);
  return createHmac("sha256", Buffer.from(params.hmacSecret, "utf8"))
    .update(payload, "utf8")
    .digest("hex");
}

/**
 * Mint a JCS HMAC-SHA256 UI challenge wire-compatible with `MeowVoice` `CryptoApprovalBridge.verifyAndResolve`.
 */
export function mintMeowVoiceApprovalChallenge(params: {
  readonly ticketId: string;
  readonly tenantId: string;
  readonly toolName: string;
  readonly args?: Record<string, unknown>;
  readonly actionDigest?: string;
  readonly expectedVersion?: number;
  readonly policyVersion?: string;
  readonly expiresAt?: string;
  readonly nonce?: string;
  readonly hmacSecret?: string;
}): string {
  const secret = params.hmacSecret ?? getMeowVoiceHitlHmacSecret();
  const actionDigest =
    params.actionDigest ?? computeVoiceActionDigest(params.toolName, params.args);
  const expiresAt = params.expiresAt ?? new Date(Date.now() + 900 * 1000).toISOString();
  const nonce = params.nonce ?? randomBytes(8).toString("hex");
  return issueHmacUiChallenge(
    {
      ticketId: params.ticketId,
      tenantId: params.tenantId,
      actionDigest,
      expectedVersion: params.expectedVersion ?? 1,
      policyVersion: params.policyVersion ?? "v1",
      expiresAt,
      nonce,
    },
    secret,
  );
}

/**
 * Mint an injective JSON-array HMAC-SHA256 hex signature wire-compatible with
 * `MeowHub` `ServerAuthoritativeHitlEngine.claimAndSettleApproval`.
 */
export function mintMeowHubApprovalSignature(params: {
  readonly ticketId: string;
  readonly sessionId: string;
  readonly toolCallId?: string;
  readonly toolName: string;
  readonly args?: Record<string, unknown>;
  readonly inputDigest?: string;
  readonly actionDigest?: string;
  readonly planHash?: string;
  readonly assignmentVersion?: number;
  readonly hmacSecret?: string;
}): string {
  const secret = params.hmacSecret ?? getMeowHubHitlHmacSecret();
  const args = params.args ?? {};
  const toolCallId = params.toolCallId ?? params.ticketId;
  const inputDigest = params.inputDigest ?? sha256CanonicalHex(args);
  const actionDigest =
    params.actionDigest ?? computeVoiceActionDigest(params.toolName, args);
  const planHash =
    params.planHash ??
    sha256CanonicalHex({
      session_id: params.sessionId,
      tool_call_id: toolCallId,
      action_digest: actionDigest,
      assignment_version: params.assignmentVersion ?? 1,
    });
  return signApprovalHmacArray({
    hmacSecret: secret,
    approvalId: params.ticketId,
    toolCallId,
    toolName: params.toolName,
    inputDigest,
    planHash,
  });
}

export function issueHmacUiChallenge(payload: HmacChallengePayload, hmacSecret: string): string {
  const encoded = toBase64UrlUnpadded(canonicalizeJcs(payload));
  const mac = createHmac("sha256", Buffer.from(hmacSecret, "utf8"))
    .update(encoded, "utf8")
    .digest("hex");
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
    if (typeof parsed.expiresAt !== "string" || isExpiredFailClosed(parsed.expiresAt, nowMs)) {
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
    if (typeof rcpt.expiresAtUtc !== "string" || isExpiredFailClosed(rcpt.expiresAtUtc, nowMs)) {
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

/**
 * Map canonical receipt to MeowRAG/MeowWiki approval wire payload.
 * When `registry` is supplied, signs the canonical JCS snake_case payload with the pinned Ed25519 key
 * and encodes `signature_b64` in standard base64 matching `MeowWiki` / `MeowRAG` `verifyReceipt`.
 */
export function toMeowRagWikiReceiptWire(
  rcpt: DualAuthorityReceipt,
  registry?: PinnedKeyRegistry,
): Record<string, unknown> {
  const unsigned = {
    schema_version: rcpt.receiptType,
    key_id: rcpt.keyId,
    ticket_id: rcpt.ticketId,
    tenant_id: rcpt.tenantId,
    idempotency_key: rcpt.idempotencyKey,
    expected_version: rcpt.expectedVersion,
    payload_sha256: rcpt.actionDigest,
    issued_at: rcpt.issuedAtUtc,
    expires_at: rcpt.expiresAtUtc,
  };
  let signatureB64: string;
  if (registry) {
    const role: KeyRole =
      rcpt.receiptType === "human.approval.v1" ? "human_approver" : "agent_executor";
    const signingEntry = registry.getSigningEntry(rcpt.keyId, role);
    const sigBuf = cryptoSign(
      null,
      Buffer.from(canonicalizeJcs(unsigned), "utf8"),
      signingEntry.privateKey!,
    );
    signatureB64 = sigBuf.toString("base64");
  } else {
    signatureB64 = fromBase64UrlUnpadded(rcpt.signatureB64Url).toString("base64");
  }
  return {
    ...unsigned,
    signature_b64: signatureB64,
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
  readonly localOnly?: boolean;
  readonly remoteHmacChallenge?: string;
  readonly remoteHmacSignature?: string;
  readonly remoteToolCallId?: string;
  readonly remoteInputDigest?: string;
  readonly remoteActionDigest?: string;
  readonly remoteTenantId?: string;
  readonly remotePolicyVersion?: string;
  readonly lastAttemptedDecision?: Exclude<ApprovalDecision, "clarify">;
  readonly provisionalHumanReceipt?: DualAuthorityReceipt;
  readonly provisionalAgentReceipt?: DualAuthorityReceipt;
  readonly provisionalEffectiveArgs?: Record<string, unknown>;
  readonly provisionalEffectiveDigest?: string;
}

/** Server-only context used by BFF approval dispatchers (never serialized to browser clients). */
export interface UpstreamApprovalDispatchContext {
  readonly ticketId: string;
  readonly tenantId: string;
  readonly toolName: string;
  readonly rawProposedArgs: Record<string, unknown>;
  readonly expectedVersion: number;
  readonly policyVersion: string;
  readonly assignmentVersion: number;
  readonly expiresAt: string;
  readonly planHash?: string;
  readonly localOnly?: boolean;
  readonly remoteHmacChallenge?: string;
  readonly remoteHmacSignature?: string;
  readonly remoteToolCallId?: string;
  readonly remoteInputDigest?: string;
  readonly remoteActionDigest?: string;
  readonly remoteTenantId?: string;
  readonly remotePolicyVersion?: string;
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
  readonly provisional?: boolean;
  readonly effectiveArgs?: Record<string, unknown>;
  readonly effectiveDigest?: string;
}

/**
 * In-process + Auditable HITL Approval Ledger enforcing all 7 atomic resume invariants + SoD + EMILIA.
 */
export class ApprovalControlPlane {
  private readonly tickets = new Map<string, InternalApprovalTicket>();
  private readonly consumedIdempotencyKeys = new Set<string>();
  private readonly inFlightTickets = new Set<string>();
  private readonly auditChain: DualAuthorityReceipt[] = [];
  private readonly lastReceiptHashByTenant = new Map<string, string>();
  private readonly hmacSecretProvider: string | (() => string);

  constructor(
    public readonly keyRegistry: PinnedKeyRegistry,
    hmacSecret: string | (() => string),
  ) {
    this.hmacSecretProvider = hmacSecret;
  }

  private resolveHmacSecret(): string {
    return typeof this.hmacSecretProvider === "function"
      ? this.hmacSecretProvider()
      : this.hmacSecretProvider;
  }

  private getTenantLastReceiptHash(tenantId: string): string {
    return this.lastReceiptHashByTenant.get(tenantId) ?? "0".repeat(64);
  }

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
    readonly localOnly?: boolean;
    readonly remoteHmacChallenge?: string;
    readonly remoteHmacSignature?: string;
    readonly remoteToolCallId?: string;
    readonly remoteInputDigest?: string;
    readonly remoteActionDigest?: string;
    readonly remoteTenantId?: string;
    readonly remotePolicyVersion?: string;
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
      this.resolveHmacSecret(),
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
      localOnly: input.localOnly,
      remoteHmacChallenge: input.remoteHmacChallenge,
      remoteHmacSignature: input.remoteHmacSignature,
      remoteToolCallId: input.remoteToolCallId,
      remoteInputDigest: input.remoteInputDigest,
      remoteActionDigest: input.remoteActionDigest,
      remoteTenantId: input.remoteTenantId,
      remotePolicyVersion: input.remotePolicyVersion,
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
   * Commit a previously validated provisional approval/reject/respond AFTER upstream dispatch succeeds.
   * Ensures terminal `EXECUTED` receipts are NEVER committed to `auditChain` prior to upstream confirmation!
   */
  commitProvisionalResolution(
    ticketId: string,
    params: {
      readonly decision: Exclude<ApprovalDecision, "clarify">;
      readonly humanReceipt?: DualAuthorityReceipt;
      readonly agentReceipt?: DualAuthorityReceipt;
      readonly effectiveArgs?: Record<string, unknown>;
      readonly effectiveDigest?: string;
    },
  ): ApprovalTicketView | null {
    this.inFlightTickets.delete(ticketId);
    const ticket = this.tickets.get(ticketId);
    if (!ticket) return null;

    if (params.decision === "reject") {
      const rejected: InternalApprovalTicket = {
        ...ticket,
        status: "REJECTED",
        assignmentVersion: ticket.assignmentVersion + 1,
        lastAttemptedDecision: "reject",
        provisionalHumanReceipt: undefined,
        provisionalAgentReceipt: undefined,
        provisionalEffectiveArgs: undefined,
        provisionalEffectiveDigest: undefined,
      };
      this.tickets.set(ticketId, rejected);
      this.consumedIdempotencyKeys.add(ticket.idempotencyKey);
      return this.toPublicView(rejected);
    }

    if (params.decision === "respond") {
      const responded: InternalApprovalTicket = {
        ...ticket,
        status: "RESPONDED_BY_HUMAN",
        assignmentVersion: ticket.assignmentVersion + 1,
        lastAttemptedDecision: "respond",
        provisionalHumanReceipt: undefined,
        provisionalAgentReceipt: undefined,
        provisionalEffectiveArgs: undefined,
        provisionalEffectiveDigest: undefined,
      };
      this.tickets.set(ticketId, responded);
      this.consumedIdempotencyKeys.add(ticket.idempotencyKey);
      return this.toPublicView(responded);
    }

    // approve / edit_and_approve
    if (params.humanReceipt && params.agentReceipt) {
      this.auditChain.push(params.humanReceipt, params.agentReceipt);
      this.lastReceiptHashByTenant.set(ticket.tenantId, sha256CanonicalHex(params.agentReceipt));
    }
    this.consumedIdempotencyKeys.add(ticket.idempotencyKey);
    const nextArgs = params.effectiveArgs ?? ticket.rawProposedArgs;
    const nextDigest = params.effectiveDigest ?? ticket.actionDigest;
    const committed: InternalApprovalTicket = {
      ...ticket,
      actionDigest: nextDigest,
      proposedArgsRedacted: redactObjectForApprovalUi(nextArgs).redacted,
      rawProposedArgs: nextArgs,
      currentResourceVersion: ticket.expectedVersion + 1,
      status: "EXECUTED",
      lastAttemptedDecision: params.decision,
      provisionalHumanReceipt: undefined,
      provisionalAgentReceipt: undefined,
      provisionalEffectiveArgs: undefined,
      provisionalEffectiveDigest: undefined,
    };
    this.tickets.set(ticketId, committed);
    return this.toPublicView(committed);
  }

  /**
   * Transition a ticket into EMILIA `INDETERMINATE_RECONCILE_REQUIRED` state when
   * downstream backend approval dispatch fails or times out (W1-10).
   * Preserves `attemptedDecision` and provisional receipts without committing them to `auditChain`!
   */
  markIndeterminate(
    ticketId: string,
    hint: string,
    context?: {
      readonly attemptedDecision?: Exclude<ApprovalDecision, "clarify">;
      readonly provisionalHumanReceipt?: DualAuthorityReceipt;
      readonly provisionalAgentReceipt?: DualAuthorityReceipt;
      readonly effectiveArgs?: Record<string, unknown>;
      readonly effectiveDigest?: string;
    },
  ): ApprovalTicketView | null {
    this.inFlightTickets.delete(ticketId);
    const t = this.tickets.get(ticketId);
    if (!t) return null;
    const updated: InternalApprovalTicket = {
      ...t,
      status: "INDETERMINATE_RECONCILE_REQUIRED",
      emiliaReconcileHint: hint,
      lastAttemptedDecision: context?.attemptedDecision ?? t.lastAttemptedDecision,
      provisionalHumanReceipt: context?.provisionalHumanReceipt ?? t.provisionalHumanReceipt,
      provisionalAgentReceipt: context?.provisionalAgentReceipt ?? t.provisionalAgentReceipt,
      provisionalEffectiveArgs: context?.effectiveArgs ?? t.provisionalEffectiveArgs,
      provisionalEffectiveDigest: context?.effectiveDigest ?? t.provisionalEffectiveDigest,
    };
    this.tickets.set(ticketId, updated);
    return this.toPublicView(updated);
  }

  releaseProvisionalInFlight(ticketId: string): void {
    this.inFlightTickets.delete(ticketId);
  }

  listTickets(tenantId: string): ApprovalTicketView[] {
    const nowMs = Date.now();
    const out: ApprovalTicketView[] = [];
    for (const [id, t] of this.tickets.entries()) {
      if (t.tenantId !== tenantId) continue;
      // Fail-Closed TTL Sweep: expired or malformed pending tickets auto-cancel, NEVER auto-approve!
      if (t.status === "PENDING" && isExpiredFailClosed(t.expiresAt, nowMs)) {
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

  getDispatchContext(ticketId: string, tenantId: string): UpstreamApprovalDispatchContext | null {
    const t = this.tickets.get(ticketId);
    if (!t || t.tenantId !== tenantId) return null;
    return {
      ticketId: t.ticketId,
      tenantId: t.tenantId,
      toolName: t.toolName,
      rawProposedArgs: t.rawProposedArgs,
      expectedVersion: t.expectedVersion,
      policyVersion: t.policyVersion,
      assignmentVersion: t.assignmentVersion,
      expiresAt: t.expiresAt,
      planHash: t.planHash,
      localOnly: t.localOnly,
      remoteHmacChallenge: t.remoteHmacChallenge,
      remoteHmacSignature: t.remoteHmacSignature,
      remoteToolCallId: t.remoteToolCallId,
      remoteInputDigest: t.remoteInputDigest,
      remoteActionDigest: t.remoteActionDigest,
      remoteTenantId: t.remoteTenantId,
      remotePolicyVersion: t.remotePolicyVersion,
    };
  }

  getAuditReceipts(tenantId?: string): DualAuthorityReceipt[] {
    if (tenantId === undefined) {
      return [...this.auditChain];
    }
    return this.auditChain.filter((r) => r.tenantId === tenantId);
  }

  /**
   * 7-Point Atomic `resumeApproval()` Re-Verification Gate (Ch14 §14.4 / Ch21 §21.4).
   */
  resumeApproval(params: {
    readonly request: ApprovalSubmitRequest;
    readonly approver: { readonly tenantId: string; readonly userId: string; readonly roles: readonly string[] };
    readonly ops: OpsControlSnapshot;
    readonly nowMs?: number;
    readonly commitMode?: "atomic" | "provisional";
    readonly remoteReconciliation?: {
      readonly confirmedStatus: "executed" | "rejected" | "responded" | "pending" | "unknown";
      readonly detail?: string;
    };
  }): ResumeApprovalResult {
    const nowMs = params.nowMs ?? Date.now();
    const commitMode = params.commitMode ?? "atomic";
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

    // Check 3: Segregation of Duties (SoD) — allow-list ONLY non-executing decisions for self!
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
      !NON_EXECUTING_SELF_ALLOWED_DECISIONS.has(request.decision) &&
      approver.userId === ticket.requesterId
    ) {
      return {
        ok: false,
        status: 403,
        code: "DENIED_SELF_APPROVAL",
        message:
          "Segregation of Duties violation: requester cannot approve, edit, or respond to their own high-risk action.",
        ticket: this.toPublicView(ticket),
      };
    }

    // Check 4: EMILIA Indeterminate State Reconciliation Guard (NEVER blindly retry or fabricate receipts!)
    if (ticket.status === "INDETERMINATE_RECONCILE_REQUIRED") {
      if (request.reconcileAction === "verify_remote_status") {
        const remoteStatus = params.remoteReconciliation?.confirmedStatus;
        const remoteDetail = params.remoteReconciliation?.detail;

        // Fail closed whenever remote verification cannot confirm execution/rejection/response!
        if (remoteStatus === "unknown" || remoteStatus === "pending") {
          return {
            ok: false,
            status: 409,
            code: "RECONCILIATION_UNCONFIRMED",
            message:
              remoteDetail ||
              "Remote backend could not confirm approval execution or rejection; refusing to fabricate EXECUTED receipts.",
            ticket: this.toPublicView(ticket),
          };
        }

        // Explicit remote rejection OR failed reject reconciliation settles cleanly as REJECTED (NEVER EXECUTED!)
        if (remoteStatus === "rejected" || (remoteStatus === undefined && ticket.lastAttemptedDecision === "reject")) {
          const reconciledReject: InternalApprovalTicket = {
            ...ticket,
            status: "REJECTED",
            assignmentVersion: ticket.assignmentVersion + 1,
            emiliaReconcileHint:
              remoteDetail ||
              "Reconciled against remote ledger: rejected decision confirmed (never executed).",
            provisionalHumanReceipt: undefined,
            provisionalAgentReceipt: undefined,
            provisionalEffectiveArgs: undefined,
            provisionalEffectiveDigest: undefined,
          };
          this.tickets.set(ticket.ticketId, reconciledReject);
          this.consumedIdempotencyKeys.add(ticket.idempotencyKey);
          return {
            ok: true,
            status: 200,
            message: "EMILIA indeterminate rejection reconciled cleanly as REJECTED.",
            ticket: this.toPublicView(reconciledReject),
            executionOutcome: { reconciled: true, status: "confirmed_rejected", toolExecuted: false },
          };
        }

        if (
          remoteStatus === "responded" ||
          (remoteStatus === undefined && ticket.lastAttemptedDecision === "respond" && ticket.simulateIndeterminateCommit)
        ) {
          const reconciledRespond: InternalApprovalTicket = {
            ...ticket,
            status: "RESPONDED_BY_HUMAN",
            assignmentVersion: ticket.assignmentVersion + 1,
            emiliaReconcileHint:
              remoteDetail ||
              "Reconciled against remote ledger: direct human response confirmed (tool skipped).",
            provisionalHumanReceipt: undefined,
            provisionalAgentReceipt: undefined,
            provisionalEffectiveArgs: undefined,
            provisionalEffectiveDigest: undefined,
          };
          this.tickets.set(ticket.ticketId, reconciledRespond);
          this.consumedIdempotencyKeys.add(ticket.idempotencyKey);
          return {
            ok: true,
            status: 200,
            message: "EMILIA indeterminate human response reconciled cleanly as RESPONDED_BY_HUMAN.",
            ticket: this.toPublicView(reconciledRespond),
            executionOutcome: { reconciled: true, status: "confirmed_responded", toolExecuted: false },
          };
        }

        // ONLY commit EXECUTED Ed25519 receipts when remote backend explicitly confirmed execution
        // (or in explicit local simulateIndeterminateCommit unit-test mode) AND the attempted decision was approve/edit_and_approve!
        const executionConfirmed =
          (remoteStatus === "executed" || (remoteStatus === undefined && ticket.simulateIndeterminateCommit === true)) &&
          ticket.lastAttemptedDecision !== "reject" &&
          ticket.lastAttemptedDecision !== "respond";
        if (!executionConfirmed) {
          return {
            ok: false,
            status: 409,
            code: "RECONCILIATION_UNCONFIRMED",
            message:
              remoteDetail ||
              "Remote execution not confirmed; refusing to fabricate EXECUTED Ed25519 receipts (EMILIA fail-closed).",
            ticket: this.toPublicView(ticket),
          };
        }

        if (ticket.provisionalHumanReceipt && ticket.provisionalAgentReceipt) {
          this.auditChain.push(ticket.provisionalHumanReceipt, ticket.provisionalAgentReceipt);
          this.lastReceiptHashByTenant.set(
            ticket.tenantId,
            sha256CanonicalHex(ticket.provisionalAgentReceipt),
          );
        }
        this.consumedIdempotencyKeys.add(ticket.idempotencyKey);
        const nextArgs = ticket.provisionalEffectiveArgs ?? ticket.rawProposedArgs;
        const nextDigest = ticket.provisionalEffectiveDigest ?? ticket.actionDigest;
        const reconciled: InternalApprovalTicket = {
          ...ticket,
          actionDigest: nextDigest,
          proposedArgsRedacted: redactObjectForApprovalUi(nextArgs).redacted,
          rawProposedArgs: nextArgs,
          currentResourceVersion: ticket.expectedVersion + 1,
          status: "EXECUTED",
          emiliaReconcileHint:
            remoteDetail || "Reconciled against remote ledger: commit confirmed exactly-once.",
          provisionalHumanReceipt: undefined,
          provisionalAgentReceipt: undefined,
          provisionalEffectiveArgs: undefined,
          provisionalEffectiveDigest: undefined,
        };
        this.tickets.set(ticket.ticketId, reconciled);
        return {
          ok: true,
          status: 200,
          message: "EMILIA indeterminate state reconciled: remote ledger confirmed commit.",
          ticket: this.toPublicView(reconciled),
          humanReceipt: ticket.provisionalHumanReceipt,
          agentReceipt: ticket.provisionalAgentReceipt,
          executionOutcome: { reconciled: true, status: "confirmed_committed" },
        };
      }
      if (request.reconcileAction === "compensate_rollback") {
        const rolledBack: InternalApprovalTicket = {
          ...ticket,
          status: "REJECTED",
          assignmentVersion: ticket.assignmentVersion + 1,
          emiliaReconcileHint:
            "Compensating LIFO Saga rollback recorded without fabricating EXECUTED receipts.",
          provisionalHumanReceipt: undefined,
          provisionalAgentReceipt: undefined,
          provisionalEffectiveArgs: undefined,
          provisionalEffectiveDigest: undefined,
        };
        this.tickets.set(ticket.ticketId, rolledBack);
        this.consumedIdempotencyKeys.add(ticket.idempotencyKey);
        return {
          ok: true,
          status: 200,
          message: "EMILIA compensating rollback completed cleanly.",
          ticket: this.toPublicView(rolledBack),
          executionOutcome: { compensated: true, rollback: true, toolExecuted: false },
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
    if (isExpiredFailClosed(ticket.expiresAt, nowMs)) {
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
    if (
      ticket.status !== "PENDING" ||
      this.consumedIdempotencyKeys.has(ticket.idempotencyKey) ||
      this.inFlightTickets.has(ticket.ticketId)
    ) {
      return {
        ok: false,
        status: 409,
        code: "IDEMPOTENCY_ALREADY_CONSUMED",
        message: `Ticket '${ticket.ticketId}' already resolved or dispatch in flight (status=${ticket.status}).`,
        ticket: this.toPublicView(ticket),
      };
    }

    // Check 6: Stateless HMAC-SHA256 UI Challenge Verification (blocks DevTools tampering!)
    const hmacCheck = verifyHmacUiChallenge(
      request.hmacChallenge,
      this.resolveHmacSecret(),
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

    // Exhaustive decision router — guarantees non-executing decisions NEVER fall through to execution!
    switch (request.decision) {
      case "clarify": {
        const question =
          (request.responseText ?? request.reason ?? "").trim() ||
          "Reviewer requested additional clarification before deciding.";
        return {
          ok: true,
          status: 200,
          message: `Clarification requested by ${approver.userId}; ticket remains PENDING without execution.`,
          ticket: this.toPublicView(ticket),
          executionOutcome: {
            clarificationRequested: true,
            toolExecuted: false,
            question,
          },
        };
      }

      case "reject": {
        if (commitMode === "provisional") {
          this.inFlightTickets.add(ticket.ticketId);
          return {
            ok: true,
            status: 200,
            provisional: true,
            message: `Rejection validated by ${approver.userId}; awaiting upstream dispatch confirmation.`,
            ticket: this.toPublicView(ticket),
            executionOutcome: { rejected: true, reason: request.reason || "Operator rejected" },
          };
        }
        const rejected: InternalApprovalTicket = {
          ...ticket,
          status: "REJECTED",
          assignmentVersion: ticket.assignmentVersion + 1,
          lastAttemptedDecision: "reject",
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

      case "respond": {
        const humanReply = (request.responseText ?? request.reason ?? "").trim();
        if (!humanReply) {
          return {
            ok: false,
            status: 400,
            code: "HUMAN_RESPONSE_REQUIRED",
            message:
              "respond decision requires non-empty responseText so human answer can bypass tool execution.",
            ticket: this.toPublicView(ticket),
          };
        }
        if (commitMode === "provisional") {
          this.inFlightTickets.add(ticket.ticketId);
          return {
            ok: true,
            status: 200,
            provisional: true,
            message: `Direct human response validated by ${approver.userId}; awaiting upstream dispatch confirmation.`,
            ticket: this.toPublicView(ticket),
            executionOutcome: {
              responded: true,
              toolExecuted: false,
              responseText: humanReply,
            },
          };
        }
        const responded: InternalApprovalTicket = {
          ...ticket,
          status: "RESPONDED_BY_HUMAN",
          assignmentVersion: ticket.assignmentVersion + 1,
          lastAttemptedDecision: "respond",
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

      case "approve":
      case "edit_and_approve": {
        // Plan Hash TOCTOU Guard: REQUIRED whenever ticket.planHash is set (never fail-open on omission!)
        if (
          ticket.planHash &&
          (!request.expectedPlanHash || request.expectedPlanHash !== ticket.planHash)
        ) {
          return {
            ok: false,
            status: 409,
            code: "PLAN_HASH_DRIFT",
            message: !request.expectedPlanHash
              ? "Ticket requires expectedPlanHash to verify plan snapshot (TOCTOU blocked)."
              : "Approved plan_hash no longer matches latest plan snapshot (TOCTOU blocked).",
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
          previousReceiptHash: this.getTenantLastReceiptHash(ticket.tenantId),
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

        // Optional EMILIA Indeterminate Commit Simulation (hold receipts provisionally until reconciled!)
        if (ticket.simulateIndeterminateCommit) {
          const indeterminate: InternalApprovalTicket = {
            ...ticket,
            actionDigest: effectiveDigest,
            status: "INDETERMINATE_RECONCILE_REQUIRED",
            emiliaReconcileHint:
              "Downstream target timed out after dispatch. Verify remote ledger or run compensating Saga rollback — DO NOT blind retry.",
            lastAttemptedDecision: request.decision,
            provisionalHumanReceipt: humanReceipt,
            provisionalAgentReceipt: agentReceipt,
            provisionalEffectiveArgs: effectiveArgs,
            provisionalEffectiveDigest: effectiveDigest,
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

        if (commitMode === "provisional") {
          this.inFlightTickets.add(ticket.ticketId);
          return {
            ok: true,
            status: 200,
            provisional: true,
            message: `Approval verified & signed provisionally; awaiting upstream dispatch confirmation.`,
            ticket: this.toPublicView(ticket),
            humanReceipt,
            agentReceipt,
            effectiveArgs,
            effectiveDigest,
            executionOutcome: {
              committed: false,
              provisional: true,
              actionDigest: effectiveDigest,
              meowRagWikiWire: toMeowRagWikiReceiptWire(humanReceipt, this.keyRegistry),
              meowFlowHarnessWire: toMeowFlowHarnessReceiptWire(agentReceipt),
            },
          };
        }

        this.auditChain.push(humanReceipt, agentReceipt);
        this.lastReceiptHashByTenant.set(ticket.tenantId, sha256CanonicalHex(agentReceipt));
        this.consumedIdempotencyKeys.add(ticket.idempotencyKey);
        const committed: InternalApprovalTicket = {
          ...ticket,
          actionDigest: effectiveDigest,
          proposedArgsRedacted: redactObjectForApprovalUi(effectiveArgs).redacted,
          rawProposedArgs: effectiveArgs,
          currentResourceVersion: ticket.expectedVersion + 1,
          status: "EXECUTED",
          lastAttemptedDecision: request.decision,
        };
        this.tickets.set(ticket.ticketId, committed);

        return {
          ok: true,
          status: 200,
          message: `Approved & committed atomically (v${ticket.expectedVersion} -> v${committed.currentResourceVersion}).`,
          ticket: this.toPublicView(committed),
          humanReceipt,
          agentReceipt,
          effectiveArgs,
          effectiveDigest,
          executionOutcome: {
            committed: true,
            newVersion: committed.currentResourceVersion,
            actionDigest: effectiveDigest,
            meowRagWikiWire: toMeowRagWikiReceiptWire(humanReceipt, this.keyRegistry),
            meowFlowHarnessWire: toMeowFlowHarnessReceiptWire(agentReceipt),
          },
        };
      }

      default: {
        const _exhaustive: never = request.decision;
        return {
          ok: false,
          status: 400,
          code: "HMAC_CHALLENGE_TAMPERED",
          message: `Unsupported approval decision: ${String(_exhaustive)}`,
          ticket: this.toPublicView(ticket),
        };
      }
    }
  }

  private toPublicView(t: InternalApprovalTicket): ApprovalTicketView {
    const {
      rawProposedArgs: _raw,
      currentResourceVersion: _ver,
      simulateIndeterminateCommit: _sim,
      localOnly: _localOnly,
      remoteHmacChallenge: _remoteChal,
      remoteHmacSignature: _remoteSig,
      remoteToolCallId: _remoteTcId,
      remoteInputDigest: _remoteInDigest,
      remoteActionDigest: _remoteActDigest,
      remoteTenantId: _remoteTenant,
      remotePolicyVersion: _remotePolicyVer,
      lastAttemptedDecision: _lastDec,
      provisionalHumanReceipt: _provH,
      provisionalAgentReceipt: _provA,
      provisionalEffectiveArgs: _provArgs,
      provisionalEffectiveDigest: _provDigest,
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
