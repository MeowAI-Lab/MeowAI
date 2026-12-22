/**
 * Singleton Stateless-Ready BFF ConsoleRuntime (Pure Zero-Example Template, Tenant-Isolated).
 *
 * Starts with clean empty state (0 pre-seeded sessions, tickets, conflicts, memories, or wiki pages).
 * Every runtime store (runs, event metadata, sessions, approvals, receipts, conflicts, memories,
 * spill blobs, MCP Apps, wiki snapshots, spend caps & quotas) is strictly isolated by `tenantId`.
 */

import { createHash, randomUUID } from "node:crypto";
import type { ConflictRecord, MemoryItem } from "@/shared/citation-types";
import type {
  BackendKind,
  KillSwitchLevel,
  SessionSummary,
  UIMessage,
  WikiWorkbenchSnapshot,
} from "@/shared/protocol";
import { validateSpendCapUpdate } from "@/shared/cost-math";
import { getHmacSecret, type SessionPrincipal } from "@/server/auth/session";
import {
  ApprovalControlPlane,
  PinnedKeyRegistry,
  type OpsControlSnapshot,
} from "@/server/crypto/receipts";
import { DurableEventLog, type RunOwnershipMetadata } from "@/server/streaming/event-log";
import { TelemetryRecorder } from "@/server/telemetry/otel";

interface ActiveRunEntry {
  readonly runId: string;
  readonly sessionId: string;
  readonly tenantId: string;
  readonly ownerId: string;
  readonly backend: BackendKind;
  readonly controller: AbortController;
  revision: number;
  readonly steerQueue: string[];
  remoteRunId?: string;
  lastRemoteEventId?: string;
}

interface StoredSession extends SessionSummary {
  messages: UIMessage[];
}

export interface RegisteredMcpApp {
  readonly resourceUri: string;
  readonly title: string;
  readonly html: string;
  readonly sha256Fingerprint: string;
  readonly allowedTools: string[];
  readonly tenantId: string;
  readonly ownerId: string;
}

interface TenantScopedConflict {
  readonly tenantId: string;
  readonly ownerId: string;
  readonly record: ConflictRecord;
}

interface TenantScopedMemory {
  readonly tenantId: string;
  readonly ownerId: string;
  readonly item: MemoryItem;
}

interface TenantScopedSpillBlob {
  readonly tenantId: string;
  readonly ownerId: string;
  readonly content: string;
}

const DEFAULT_SPEND_CAP_MICRO_USD = 5_000_000n; // $5.00 default cap per tenant

const EMPTY_WIKI_WORKBENCH: WikiWorkbenchSnapshot = {
  lintHealthScore: 100,
  obsidianSyncStatus: "idle (connect live MeowWiki :8020 to populate pages)",
  pages: [],
  views: {
    mindmap: "",
    timeline: [],
    cards: [],
    claims: [],
    indexTree: [],
  },
  graph: {
    nodes: [],
    edges: [],
  },
};

function tenantKey(tenantId: string, id: string): string {
  return `${tenantId}\u0000${id}`;
}

export class ConsoleRuntime {
  public readonly eventLog: DurableEventLog;
  public readonly approvals: ApprovalControlPlane;
  public readonly telemetry: TelemetryRecorder;

  private readonly sessions = new Map<string, StoredSession>();
  private readonly activeRuns = new Map<string, ActiveRunEntry>();
  private readonly conflicts = new Map<string, TenantScopedConflict>();
  private readonly memories = new Map<string, TenantScopedMemory>();
  private readonly spillBlobs = new Map<string, TenantScopedSpillBlob>();
  private readonly mcpApps = new Map<string, RegisteredMcpApp>();
  private readonly wikiWorkbenches = new Map<string, WikiWorkbenchSnapshot>();

  // 3-Level Ops Emergency Switches
  private killSwitchLevel: KillSwitchLevel = "normal";
  private killSwitchReason = "";
  private readonly sheddedTools = new Set<string>();
  private activePolicyVersion = "policy-2026.12-v1";

  // Tenant-Scoped Live Spend Caps & Hard Quotas (BigInt micro-USD)
  private readonly spendCapByTenant = new Map<string, bigint>();
  private readonly quotaHardExceededByTenant = new Map<string, boolean>();

  constructor(sqlitePath = ":memory:") {
    this.eventLog = new DurableEventLog(sqlitePath);
    this.approvals = new ApprovalControlPlane(
      PinnedKeyRegistry.createDefaultDevRegistry(),
      () => getHmacSecret(),
    );
    this.telemetry = new TelemetryRecorder();
  }

  // --- Ops 3-Level Emergency Switches & Tenant-Scoped Quota ---
  getOpsSnapshot(tenantId = "tenant_default"): OpsControlSnapshot & {
    readonly killSwitchReason: string;
    readonly spendCapMicroUsd: string;
    readonly quotaHardExceeded: boolean;
  } {
    const cap = this.spendCapByTenant.get(tenantId) ?? DEFAULT_SPEND_CAP_MICRO_USD;
    const quotaExceeded = this.quotaHardExceededByTenant.get(tenantId) ?? false;
    return {
      killSwitchLevel: this.killSwitchLevel,
      killSwitchReason: this.killSwitchReason,
      sheddedTools: new Set(this.sheddedTools),
      activePolicyVersion: this.activePolicyVersion,
      spendCapMicroUsd: cap.toString(),
      quotaHardExceeded: quotaExceeded,
    };
  }

  setKillSwitch(level: KillSwitchLevel, reason: string): void {
    this.killSwitchLevel = level;
    this.killSwitchReason = reason;
  }

  toggleToolShedding(toolName: string, shed: boolean): void {
    if (shed) {
      this.sheddedTools.add(toolName);
      if (this.killSwitchLevel === "normal") {
        this.killSwitchLevel = "tool_shedding";
      }
    } else {
      this.sheddedTools.delete(toolName);
      if (this.sheddedTools.size === 0 && this.killSwitchLevel === "tool_shedding") {
        this.killSwitchLevel = "normal";
      }
    }
  }

  setQuotaHardExceeded(exceeded: boolean, tenantId?: string): void {
    if (tenantId) {
      this.quotaHardExceededByTenant.set(tenantId, exceeded);
      return;
    }
    if (!exceeded) {
      this.quotaHardExceededByTenant.clear();
    } else {
      this.quotaHardExceededByTenant.set("tenant_default", true);
    }
  }

  updateSpendCap(tenantId: string, newCapMicroUsd: bigint) {
    const spent = this.telemetry.getTotalServerCostMicroUsd(tenantId);
    const check = validateSpendCapUpdate(spent, newCapMicroUsd);
    if (check.ok) {
      this.spendCapByTenant.set(tenantId, check.newCapMicroUsd);
    }
    return check;
  }

  // --- Active Runs (Hard Abort + Mid-Flight Steer + Monotonic Revision + Tenant/Owner Isolation) ---
  registerActiveRun(params: {
    readonly runId: string;
    readonly sessionId: string;
    readonly tenantId: string;
    readonly ownerId?: string;
    readonly backend: BackendKind;
  }): ActiveRunEntry {
    const ownerId = params.ownerId ?? "system";
    const entry: ActiveRunEntry = {
      ...params,
      ownerId,
      controller: new AbortController(),
      revision: 1,
      steerQueue: [],
    };
    this.activeRuns.set(params.runId, entry);
    this.eventLog.registerRunMetadata({
      runId: params.runId,
      tenantId: params.tenantId,
      ownerId,
      sessionId: params.sessionId,
      backend: params.backend,
    });
    return entry;
  }

  setActiveRunRemoteId(runId: string, remoteRunId: string): void {
    const r = this.activeRuns.get(runId);
    if (r) {
      r.remoteRunId = remoteRunId;
      this.eventLog.registerRunMetadata({
        runId: r.runId,
        tenantId: r.tenantId,
        ownerId: r.ownerId,
        sessionId: r.sessionId,
        backend: r.backend,
        remoteRunId,
      });
    }
  }

  setActiveRunLastRemoteEventId(runId: string, lastEventId: string): void {
    const r = this.activeRuns.get(runId);
    if (r && lastEventId.trim()) {
      r.lastRemoteEventId = lastEventId.trim();
    }
  }

  finishActiveRun(runId: string): void {
    this.activeRuns.delete(runId);
  }

  getActiveRun(runId: string, tenantId: string): ActiveRunEntry | null {
    const r = this.activeRuns.get(runId);
    if (!r || r.tenantId !== tenantId) return null;
    return r;
  }

  getRunMetadata(runId: string, tenantId: string): RunOwnershipMetadata | null {
    const active = this.activeRuns.get(runId);
    if (active) {
      if (active.tenantId !== tenantId) return null;
      return {
        runId: active.runId,
        tenantId: active.tenantId,
        ownerId: active.ownerId,
        sessionId: active.sessionId,
        backend: active.backend,
        remoteRunId: active.remoteRunId,
      };
    }
    const meta = this.eventLog.getRunMetadata(runId);
    if (!meta || meta.tenantId !== tenantId) return null;
    return meta;
  }

  canAccessRun(principal: SessionPrincipal, runId: string): boolean {
    const meta = this.getRunMetadata(runId, principal.tenantId);
    if (!meta) return false;
    if (meta.tenantId !== principal.tenantId) return false;
    if (meta.ownerId === "system") return true;
    return (
      meta.ownerId === principal.userId ||
      principal.roles.includes("admin") ||
      principal.roles.includes("approver")
    );
  }

  abortRun(runId: string, tenantId: string): boolean {
    const r = this.activeRuns.get(runId);
    if (!r || r.tenantId !== tenantId) return false;
    r.revision += 1;
    if (!this.eventLog.isTerminal(runId)) {
      this.eventLog.append({
        runId: r.runId,
        sessionId: r.sessionId,
        backend: r.backend,
        type: "run_aborted",
        payload: {
          finishReason: "user-stop",
          reason: "user_abort",
          revision: r.revision,
        },
        revision: r.revision,
        tenantId: r.tenantId,
        ownerId: r.ownerId,
      });
    }
    r.controller.abort();
    this.activeRuns.delete(runId);
    return true;
  }

  steerRun(runId: string, tenantId: string, instruction: string): { ok: boolean; revision: number; queued: number } {
    const r = this.activeRuns.get(runId);
    if (!r || r.tenantId !== tenantId) return { ok: false, revision: 0, queued: 0 };
    r.revision += 1;
    r.steerQueue.push(instruction);
    this.eventLog.append({
      runId: r.runId,
      sessionId: r.sessionId,
      backend: r.backend,
      type: "steer_accepted",
      payload: { instruction, revision: r.revision },
      revision: r.revision,
      tenantId: r.tenantId,
      ownerId: r.ownerId,
    });
    return { ok: true, revision: r.revision, queued: r.steerQueue.length };
  }

  // --- Session Browser 5 Primitives + Lossless Fork (Tenant + Owner/Admin isolated) ---
  private canAccessSession(principal: SessionPrincipal, s: StoredSession): boolean {
    if (s.tenantId !== principal.tenantId) return false;
    return s.ownerId === principal.userId || principal.roles.includes("admin");
  }

  listSessions(principal: SessionPrincipal, query = ""): SessionSummary[] {
    const q = query.trim().toLowerCase();
    return Array.from(this.sessions.values())
      .filter((s) => this.canAccessSession(principal, s) && !s.deleted)
      .filter((s) => !q || s.title.toLowerCase().includes(q) || s.tags.some((t) => t.toLowerCase().includes(q)))
      .sort((a, b) => Date.parse(b.updatedAt) - Date.parse(a.updatedAt))
      .map(({ messages: _m, ...summary }) => summary);
  }

  getOrCreateSession(
    principal: SessionPrincipal,
    sessionId?: string,
    backend: BackendKind = "meowrag",
    title = "新会话",
  ): StoredSession {
    if (sessionId) {
      const existing = this.sessions.get(sessionId);
      if (existing) {
        if (this.canAccessSession(principal, existing) && !existing.deleted) {
          return existing;
        }
        // Prevent session ID clobbering/hijacking across owners or tenants: mint a fresh ID!
        sessionId = undefined;
      }
    }
    const now = new Date().toISOString();
    const id = sessionId ?? `sess_${randomUUID().replace(/-/g, "").slice(0, 10)}`;
    const created: StoredSession = {
      sessionId: id,
      tenantId: principal.tenantId,
      ownerId: principal.userId,
      title: title.slice(0, 60),
      backend,
      tags: [],
      parentSessionId: null,
      forkedFromMessageId: null,
      messageCount: 0,
      createdAt: now,
      updatedAt: now,
      deleted: false,
      messages: [],
    };
    this.sessions.set(id, created);
    return created;
  }

  getSessionMessages(principal: SessionPrincipal, sessionId: string): UIMessage[] | null {
    const s = this.sessions.get(sessionId);
    if (!s || !this.canAccessSession(principal, s) || s.deleted) return null;
    return s.messages;
  }

  appendSessionMessage(principal: SessionPrincipal, sessionId: string, msg: UIMessage): void {
    const s = this.getOrCreateSession(principal, sessionId, msg.backend ?? "meowrag");
    s.messages.push(msg);
    s.messageCount = s.messages.length;
    s.updatedAt = new Date().toISOString();
  }

  /**
   * Append a resumed assistant message into an existing tenant session without hijacking
   * ownership (used when an independent approver resumes another user's paused HITL run).
   */
  appendRunAssistantMessage(tenantId: string, sessionId: string, msg: UIMessage): boolean {
    const s = this.sessions.get(sessionId);
    if (!s || s.tenantId !== tenantId || s.deleted) return false;
    s.messages.push(msg);
    s.messageCount = s.messages.length;
    s.updatedAt = new Date().toISOString();
    return true;
  }

  renameOrTagSession(
    principal: SessionPrincipal,
    sessionId: string,
    patch: { readonly title?: string; readonly tags?: string[] },
  ): SessionSummary | null {
    const s = this.sessions.get(sessionId);
    if (!s || !this.canAccessSession(principal, s) || s.deleted) return null;
    if (patch.title !== undefined) s.title = patch.title.slice(0, 80);
    if (patch.tags !== undefined) s.tags = patch.tags.slice(0, 10);
    s.updatedAt = new Date().toISOString();
    const { messages: _m, ...summary } = s;
    return summary;
  }

  softDeleteSession(principal: SessionPrincipal, sessionId: string): boolean {
    const s = this.sessions.get(sessionId);
    if (!s || !this.canAccessSession(principal, s)) return false;
    s.deleted = true;
    return true;
  }

  /** Lossless `fork_session`: deep-copies up to anchor UUID & remaps fresh message UUIDs (zero parent mutation!). */
  forkSession(
    principal: SessionPrincipal,
    sourceSessionId: string,
    upToMessageId?: string,
  ): SessionSummary | null {
    const src = this.sessions.get(sourceSessionId);
    if (!src || !this.canAccessSession(principal, src) || src.deleted) return null;

    let cut = src.messages.length;
    if (upToMessageId) {
      const idx = src.messages.findIndex((m) => m.id === upToMessageId);
      if (idx !== -1) cut = idx + 1;
    }

    const now = new Date().toISOString();
    const forkedId = `sess_${randomUUID().replace(/-/g, "").slice(0, 10)}`;
    const remappedMessages: UIMessage[] = src.messages.slice(0, cut).map((m) => ({
      ...structuredClone(m),
      id: `msg_${randomUUID().replace(/-/g, "").slice(0, 10)}`,
    }));

    const forked: StoredSession = {
      sessionId: forkedId,
      tenantId: principal.tenantId,
      ownerId: principal.userId,
      title: `${src.title} (分支)`,
      backend: src.backend,
      tags: [...src.tags, "fork"],
      parentSessionId: src.sessionId,
      forkedFromMessageId: upToMessageId ?? src.messages[cut - 1]?.id ?? null,
      messageCount: remappedMessages.length,
      createdAt: now,
      updatedAt: now,
      deleted: false,
      messages: remappedMessages,
    };
    this.sessions.set(forkedId, forked);
    const { messages: _m, ...summary } = forked;
    return summary;
  }

  private canAccessOwnedItem(
    entryTenantId: string,
    entryOwnerId: string,
    tenantId: string,
    principal?: Pick<SessionPrincipal, "userId" | "roles">,
  ): boolean {
    if (entryTenantId !== tenantId) return false;
    if (!principal) return true;
    if (principal.roles.includes("admin")) return true;
    if (entryOwnerId === "system") return true;
    return entryOwnerId === principal.userId;
  }

  // --- Conflicts (Durable Human Adjudication, Tenant + Owner Isolated) ---
  registerConflict(tenantId: string, record: ConflictRecord, ownerId = "system"): void {
    this.conflicts.set(tenantKey(tenantId, record.conflictId), { tenantId, ownerId, record });
  }

  listConflicts(
    tenantId: string,
    principal?: Pick<SessionPrincipal, "userId" | "roles">,
  ): ConflictRecord[] {
    const out: ConflictRecord[] = [];
    for (const entry of this.conflicts.values()) {
      if (this.canAccessOwnedItem(entry.tenantId, entry.ownerId, tenantId, principal)) {
        out.push(entry.record);
      }
    }
    return out;
  }

  resolveConflict(
    tenantId: string,
    conflictId: string,
    resolution: "resolved_a" | "resolved_b" | "marked_obsolete",
    resolvedBy: string,
    note: string,
    principal?: Pick<SessionPrincipal, "userId" | "roles">,
  ): ConflictRecord | null {
    const key = tenantKey(tenantId, conflictId);
    const existing = this.conflicts.get(key);
    if (!existing || !this.canAccessOwnedItem(existing.tenantId, existing.ownerId, tenantId, principal)) {
      return null;
    }
    const updated: ConflictRecord = {
      ...existing.record,
      status: resolution,
      resolvedBy,
      resolutionNote: note,
    };
    this.conflicts.set(key, { ...existing, record: updated });
    return updated;
  }

  // --- User Memory Privacy Panel (RTBF Physical Erase, Tenant + Owner Isolated) ---
  upsertMemory(tenantId: string, item: MemoryItem, ownerId = "system"): void {
    this.memories.set(tenantKey(tenantId, item.memoryId), { tenantId, ownerId, item });
  }

  listMemories(
    tenantId: string,
    principal?: Pick<SessionPrincipal, "userId" | "roles">,
  ): MemoryItem[] {
    const out: MemoryItem[] = [];
    for (const entry of this.memories.values()) {
      if (this.canAccessOwnedItem(entry.tenantId, entry.ownerId, tenantId, principal)) {
        out.push(entry.item);
      }
    }
    return out;
  }

  updateMemory(
    tenantId: string,
    memoryId: string,
    content: string,
    principal?: Pick<SessionPrincipal, "userId" | "roles">,
  ): MemoryItem | null {
    const key = tenantKey(tenantId, memoryId);
    const existing = this.memories.get(key);
    if (!existing || !this.canAccessOwnedItem(existing.tenantId, existing.ownerId, tenantId, principal)) {
      return null;
    }
    const next: MemoryItem = {
      ...existing.item,
      content,
      updatedAt: new Date().toISOString(),
    };
    this.memories.set(key, { ...existing, item: next });
    return next;
  }

  forgetMemory(
    tenantId: string,
    memoryId: string,
    principal?: Pick<SessionPrincipal, "userId" | "roles">,
  ): { deleted: boolean; receiptId: string } {
    const key = tenantKey(tenantId, memoryId);
    const existing = this.memories.get(key);
    if (!existing || !this.canAccessOwnedItem(existing.tenantId, existing.ownerId, tenantId, principal)) {
      return { deleted: false, receiptId: `rtbf_${randomUUID().slice(0, 10)}` };
    }
    const deleted = this.memories.delete(key);
    return { deleted, receiptId: `rtbf_${randomUUID().slice(0, 10)}` };
  }

  forgetAllMemories(
    tenantId: string,
    principal?: Pick<SessionPrincipal, "userId" | "roles">,
  ): { deletedCount: number; receiptId: string } {
    let deletedCount = 0;
    for (const [key, entry] of this.memories.entries()) {
      if (this.canAccessOwnedItem(entry.tenantId, entry.ownerId, tenantId, principal)) {
        this.memories.delete(key);
        deletedCount += 1;
      }
    }
    return { deletedCount, receiptId: `rtbf_all_${randomUUID().slice(0, 10)}` };
  }

  // --- Spill-URI Blob Store (for >30KB tool outputs, Tenant + Owner Isolated) ---
  putSpillBlob(tenantId: string, uri: string, content: string, ownerId = "system"): void {
    this.spillBlobs.set(tenantKey(tenantId, uri), { tenantId, ownerId, content });
  }

  getSpillBlob(
    tenantId: string,
    uri: string,
    principal?: Pick<SessionPrincipal, "userId" | "roles">,
  ): string {
    const entry = this.spillBlobs.get(tenantKey(tenantId, uri));
    if (!entry || !this.canAccessOwnedItem(entry.tenantId, entry.ownerId, tenantId, principal)) {
      return JSON.stringify({ spillUri: uri, status: "not_found", previewLines: [] }, null, 2);
    }
    return entry.content;
  }

  // --- MCP Apps (SEP-1865) Dynamic Registration Store (Tenant-Isolated) ---
  registerMcpApp(
    tenantId: string,
    app: Omit<RegisteredMcpApp, "sha256Fingerprint" | "tenantId" | "ownerId">,
    ownerId = "system",
  ): RegisteredMcpApp {
    const entry: RegisteredMcpApp = {
      ...app,
      tenantId,
      ownerId,
      sha256Fingerprint: createHash("sha256").update(app.html, "utf8").digest("hex"),
    };
    this.mcpApps.set(tenantKey(tenantId, entry.resourceUri), entry);
    return entry;
  }

  getMcpApp(tenantId: string, resourceUri: string): RegisteredMcpApp | null {
    const entry = this.mcpApps.get(tenantKey(tenantId, resourceUri));
    if (!entry || entry.tenantId !== tenantId) return null;
    return entry;
  }

  isMcpAppToolAllowed(tenantId: string, resourceUri: string, toolName: string): boolean {
    const app = this.getMcpApp(tenantId, resourceUri);
    return app !== null && app.allowedTools.includes(toolName);
  }

  // --- Wiki Workbench Snapshot (Tenant-Isolated) ---
  setWikiWorkbench(tenantId: string, snapshot: WikiWorkbenchSnapshot): void {
    this.wikiWorkbenches.set(tenantId, snapshot);
  }

  getWikiWorkbench(tenantId: string): WikiWorkbenchSnapshot {
    return this.wikiWorkbenches.get(tenantId) ?? EMPTY_WIKI_WORKBENCH;
  }
}

// Persist singleton across Next.js dev hot reloads
const globalForRuntime = globalThis as unknown as { __meowConsoleRuntime?: ConsoleRuntime };

export function getConsoleRuntime(): ConsoleRuntime {
  if (!globalForRuntime.__meowConsoleRuntime) {
    const sqlitePath = (process.env.MEOWCONSOLE_SQLITE_PATH ?? "").trim() || ":memory:";
    globalForRuntime.__meowConsoleRuntime = new ConsoleRuntime(sqlitePath);
  }
  return globalForRuntime.__meowConsoleRuntime;
}
