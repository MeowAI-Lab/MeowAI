/**
 * Singleton Stateless-Ready BFF ConsoleRuntime (Pure Zero-Example Template).
 *
 * Starts with clean empty state (0 pre-seeded sessions, tickets, conflicts, memories, or wiki pages).
 * All runtime state is populated exclusively by live user sessions and connected sibling backends.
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
import { DurableEventLog } from "@/server/streaming/event-log";
import { TelemetryRecorder } from "@/server/telemetry/otel";

interface ActiveRunEntry {
  readonly runId: string;
  readonly sessionId: string;
  readonly tenantId: string;
  readonly backend: BackendKind;
  readonly controller: AbortController;
  revision: number;
  readonly steerQueue: string[];
  remoteRunId?: string;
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
}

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

export class ConsoleRuntime {
  public readonly eventLog: DurableEventLog;
  public readonly approvals: ApprovalControlPlane;
  public readonly telemetry: TelemetryRecorder;

  private readonly sessions = new Map<string, StoredSession>();
  private readonly activeRuns = new Map<string, ActiveRunEntry>();
  private readonly conflicts = new Map<string, ConflictRecord>();
  private readonly memories = new Map<string, MemoryItem>();
  private readonly spillBlobs = new Map<string, string>();
  private readonly mcpApps = new Map<string, RegisteredMcpApp>();
  private wikiWorkbench: WikiWorkbenchSnapshot = EMPTY_WIKI_WORKBENCH;

  // 3-Level Ops Emergency Switches
  private killSwitchLevel: KillSwitchLevel = "normal";
  private killSwitchReason = "";
  private readonly sheddedTools = new Set<string>();
  private activePolicyVersion = "policy-2026.12-v1";

  // Managed Live Spend Cap & Tenant Quota (BigInt micro-USD)
  private spendCapMicroUsd = 5_000_000n; // $5.00 default cap
  private quotaHardExceeded = false;

  constructor(sqlitePath = ":memory:") {
    this.eventLog = new DurableEventLog(sqlitePath);
    this.approvals = new ApprovalControlPlane(
      PinnedKeyRegistry.createDefaultDevRegistry(),
      getHmacSecret(),
    );
    this.telemetry = new TelemetryRecorder();
  }

  // --- Ops 3-Level Emergency Switches & Quota ---
  getOpsSnapshot(): OpsControlSnapshot & {
    readonly killSwitchReason: string;
    readonly spendCapMicroUsd: string;
    readonly quotaHardExceeded: boolean;
  } {
    return {
      killSwitchLevel: this.killSwitchLevel,
      killSwitchReason: this.killSwitchReason,
      sheddedTools: new Set(this.sheddedTools),
      activePolicyVersion: this.activePolicyVersion,
      spendCapMicroUsd: this.spendCapMicroUsd.toString(),
      quotaHardExceeded: this.quotaHardExceeded,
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

  setQuotaHardExceeded(exceeded: boolean): void {
    this.quotaHardExceeded = exceeded;
  }

  updateSpendCap(tenantId: string, newCapMicroUsd: bigint) {
    const spent = this.telemetry.getTotalServerCostMicroUsd(tenantId);
    const check = validateSpendCapUpdate(spent, newCapMicroUsd);
    if (check.ok) {
      this.spendCapMicroUsd = check.newCapMicroUsd;
    }
    return check;
  }

  // --- Active Runs (Hard Abort + Mid-Flight Steer + Monotonic Revision) ---
  registerActiveRun(params: {
    readonly runId: string;
    readonly sessionId: string;
    readonly tenantId: string;
    readonly backend: BackendKind;
  }): ActiveRunEntry {
    const entry: ActiveRunEntry = {
      ...params,
      controller: new AbortController(),
      revision: 1,
      steerQueue: [],
    };
    this.activeRuns.set(params.runId, entry);
    return entry;
  }

  getActiveRun(runId: string, tenantId: string): ActiveRunEntry | null {
    const r = this.activeRuns.get(runId);
    if (!r || r.tenantId !== tenantId) return null;
    return r;
  }

  abortRun(runId: string, tenantId: string): boolean {
    const r = this.activeRuns.get(runId);
    if (!r || r.tenantId !== tenantId) return false;
    r.revision += 1;
    r.controller.abort();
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

  // --- Conflicts (Durable Human Adjudication) ---
  registerConflict(record: ConflictRecord): void {
    this.conflicts.set(record.conflictId, record);
  }

  listConflicts(): ConflictRecord[] {
    return Array.from(this.conflicts.values());
  }

  resolveConflict(
    conflictId: string,
    resolution: "resolved_a" | "resolved_b" | "marked_obsolete",
    resolvedBy: string,
    note: string,
  ): ConflictRecord | null {
    const existing = this.conflicts.get(conflictId);
    if (!existing) return null;
    const updated: ConflictRecord = {
      ...existing,
      status: resolution,
      resolvedBy,
      resolutionNote: note,
    };
    this.conflicts.set(conflictId, updated);
    return updated;
  }

  // --- User Memory Privacy Panel (RTBF Physical Erase) ---
  upsertMemory(item: MemoryItem): void {
    this.memories.set(item.memoryId, item);
  }

  listMemories(): MemoryItem[] {
    return Array.from(this.memories.values());
  }

  updateMemory(memoryId: string, content: string): MemoryItem | null {
    const existing = this.memories.get(memoryId);
    if (!existing) return null;
    const next: MemoryItem = {
      ...existing,
      content,
      updatedAt: new Date().toISOString(),
    };
    this.memories.set(memoryId, next);
    return next;
  }

  forgetMemory(memoryId: string): { deleted: boolean; receiptId: string } {
    const deleted = this.memories.delete(memoryId);
    return { deleted, receiptId: `rtbf_${randomUUID().slice(0, 10)}` };
  }

  forgetAllMemories(): { deletedCount: number; receiptId: string } {
    const count = this.memories.size;
    this.memories.clear();
    return { deletedCount: count, receiptId: `rtbf_all_${randomUUID().slice(0, 10)}` };
  }

  // --- Spill-URI Blob Store (for >30KB tool outputs) ---
  putSpillBlob(uri: string, content: string): void {
    this.spillBlobs.set(uri, content);
  }

  getSpillBlob(uri: string): string {
    return (
      this.spillBlobs.get(uri) ??
      JSON.stringify({ spillUri: uri, status: "not_found", previewLines: [] }, null, 2)
    );
  }

  // --- MCP Apps (SEP-1865) Dynamic Registration Store ---
  registerMcpApp(app: Omit<RegisteredMcpApp, "sha256Fingerprint">): RegisteredMcpApp {
    const entry: RegisteredMcpApp = {
      ...app,
      sha256Fingerprint: createHash("sha256").update(app.html, "utf8").digest("hex"),
    };
    this.mcpApps.set(entry.resourceUri, entry);
    return entry;
  }

  getMcpApp(resourceUri: string): RegisteredMcpApp | null {
    return this.mcpApps.get(resourceUri) ?? null;
  }

  isMcpAppToolAllowed(resourceUri: string, toolName: string): boolean {
    const app = this.mcpApps.get(resourceUri);
    return app !== undefined && app.allowedTools.includes(toolName);
  }

  // --- Wiki Workbench Snapshot ---
  setWikiWorkbench(snapshot: WikiWorkbenchSnapshot): void {
    this.wikiWorkbench = snapshot;
  }

  getWikiWorkbench(): WikiWorkbenchSnapshot {
    return this.wikiWorkbench;
  }
}

// Persist singleton across Next.js dev hot reloads
const globalForRuntime = globalThis as unknown as { __meowConsoleRuntime?: ConsoleRuntime };

export function getConsoleRuntime(): ConsoleRuntime {
  if (!globalForRuntime.__meowConsoleRuntime) {
    globalForRuntime.__meowConsoleRuntime = new ConsoleRuntime(":memory:");
  }
  return globalForRuntime.__meowConsoleRuntime;
}
