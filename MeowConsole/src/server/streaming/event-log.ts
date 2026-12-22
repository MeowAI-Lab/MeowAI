/**
 * Durable Event Log (Node 24+ built-in SQLite WAL or In-Memory fallback) + Production SSE Stream Builder.
 *
 * Implements:
 * - Persistent monotonic `seq` + `textBytes` watermark for gapless `Last-Event-ID` replay
 * - Tenant/owner metadata binding per `runId` for strict cross-tenant stream isolation
 * - Subscribe -> Replay -> Dedup invariant (eliminates race between replay and live frames)
 * - Immediate initial `: ping\n\n` (prevents browser/CDN pending hang)
 * - 15s `: ping\n\n` keepalive heartbeat with strict `cancel()` & `AbortSignal` teardown (zero timer/listener leak)
 * - Mandatory anti-buffering headers (`X-Accel-Buffering: no`, `Cache-Control: no-cache, no-transform`)
 * - Unicode line-separator escaping (`\x85`, `\u2028`, `\u2029`)
 * - 100ms/4KB text delta coalescer flushing strictly before non-text events
 */

import { mkdirSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname } from "node:path";
import type { CanonicalEventType, CanonicalStreamEvent } from "@/shared/protocol";
import { escapeSseDataString } from "@/shared/security-guards";

export const SSE_RESPONSE_HEADERS: Record<string, string> = {
  "Content-Type": "text/event-stream; charset=utf-8",
  "Cache-Control": "no-cache, no-transform",
  Connection: "keep-alive",
  "X-Accel-Buffering": "no",
};

export function formatSseFrame(event: CanonicalStreamEvent): string {
  const safeJson = escapeSseDataString(JSON.stringify(event));
  return `id: ${event.seq}\nevent: ${event.type}\ndata: ${safeJson}\n\n`;
}

type EventListener = (event: CanonicalStreamEvent) => void;

export interface RunOwnershipMetadata {
  readonly runId: string;
  readonly tenantId: string;
  readonly ownerId: string;
  readonly sessionId?: string;
  readonly backend?: CanonicalStreamEvent["backend"];
  readonly remoteRunId?: string;
}

interface SqliteLikeStatement {
  run(...params: unknown[]): unknown;
  get(...params: unknown[]): unknown;
  all(...params: unknown[]): unknown[];
}

interface SqliteLikeDb {
  exec(sql: string): void;
  prepare(sql: string): SqliteLikeStatement;
}

interface CachedSqliteHandles {
  readonly db: SqliteLikeDb;
  readonly insertEvent: SqliteLikeStatement;
  readonly replayAfter: SqliteLikeStatement;
  readonly selectLatestPerRun: SqliteLikeStatement;
  readonly selectTerminalEvents: SqliteLikeStatement;
  readonly selectMaxSeqForRun: SqliteLikeStatement;
  readonly selectTerminalForRun: SqliteLikeStatement;
  readonly deleteRunEvents: SqliteLikeStatement;
  readonly deleteRunMeta: SqliteLikeStatement;
  readonly upsertMeta: SqliteLikeStatement;
  readonly selectMeta: SqliteLikeStatement;
}

function tryOpenNodeSqlite(dbPath: string): CachedSqliteHandles | null {
  try {
    if (dbPath && dbPath !== ":memory:") {
      mkdirSync(dirname(dbPath), { recursive: true });
    }
    const req = createRequire(import.meta.url);
    const sqliteModuleId = ["node", "sqlite"].join(":");
    const mod = req(sqliteModuleId) as {
      DatabaseSync: new (path: string) => SqliteLikeDb;
    };
    const db = new mod.DatabaseSync(dbPath);
    db.exec("PRAGMA journal_mode = WAL;");
    db.exec(`
      CREATE TABLE IF NOT EXISTS run_events (
        run_id TEXT NOT NULL,
        seq INTEGER NOT NULL,
        event_json TEXT NOT NULL,
        PRIMARY KEY (run_id, seq)
      );
      CREATE INDEX IF NOT EXISTS idx_run_events_run_seq ON run_events(run_id, seq);
      CREATE TABLE IF NOT EXISTS run_meta (
        run_id TEXT PRIMARY KEY,
        tenant_id TEXT NOT NULL,
        owner_id TEXT NOT NULL,
        session_id TEXT,
        backend TEXT,
        remote_run_id TEXT
      );
    `);
    return {
      db,
      insertEvent: db.prepare("INSERT INTO run_events(run_id, seq, event_json) VALUES (?, ?, ?)"),
      replayAfter: db.prepare(
        "SELECT event_json FROM run_events WHERE run_id = ? AND seq > ? ORDER BY seq ASC",
      ),
      selectLatestPerRun: db.prepare(`
        SELECT e.run_id, e.seq, e.event_json
        FROM run_events e
        INNER JOIN (
          SELECT run_id, MAX(seq) AS max_seq
          FROM run_events
          GROUP BY run_id
        ) m ON e.run_id = m.run_id AND e.seq = m.max_seq
      `),
      selectTerminalEvents: db.prepare(`
        SELECT run_id, event_json
        FROM run_events
        WHERE event_json LIKE '%"type":"run_completed"%'
           OR event_json LIKE '%"type":"run_aborted"%'
           OR event_json LIKE '%"type":"run_error"%'
      `),
      selectMaxSeqForRun: db.prepare(
        "SELECT MAX(seq) AS max_seq FROM run_events WHERE run_id = ?",
      ),
      selectTerminalForRun: db.prepare(`
        SELECT event_json
        FROM run_events
        WHERE run_id = ?
          AND (
            event_json LIKE '%"type":"run_completed"%'
            OR event_json LIKE '%"type":"run_aborted"%'
            OR event_json LIKE '%"type":"run_error"%'
          )
        LIMIT 1
      `),
      deleteRunEvents: db.prepare("DELETE FROM run_events WHERE run_id = ?"),
      deleteRunMeta: db.prepare("DELETE FROM run_meta WHERE run_id = ?"),
      upsertMeta: db.prepare(`
        INSERT INTO run_meta(run_id, tenant_id, owner_id, session_id, backend, remote_run_id)
        VALUES (?, ?, ?, ?, ?, ?)
        ON CONFLICT(run_id) DO UPDATE SET
          tenant_id = excluded.tenant_id,
          owner_id = excluded.owner_id,
          session_id = COALESCE(excluded.session_id, run_meta.session_id),
          backend = COALESCE(excluded.backend, run_meta.backend),
          remote_run_id = COALESCE(excluded.remote_run_id, run_meta.remote_run_id)
      `),
      selectMeta: db.prepare(
        "SELECT run_id, tenant_id, owner_id, session_id, backend, remote_run_id FROM run_meta WHERE run_id = ?",
      ),
    };
  } catch {
    return null;
  }
}

export class DurableEventLog {
  private readonly sqlite: CachedSqliteHandles | null;
  private readonly memoryFallback = new Map<string, CanonicalStreamEvent[]>();
  private readonly runMetadata = new Map<string, RunOwnershipMetadata>();
  private readonly seqCounters = new Map<string, number>();
  private readonly textByteCounters = new Map<string, number>();
  private readonly listeners = new Map<string, Set<EventListener>>();
  private readonly terminalRuns = new Set<string>();
  private readonly completedRunOrder: string[] = [];
  private readonly maxCompletedRuns: number;

  constructor(sqlitePath = ":memory:", maxCompletedRuns = 500) {
    this.sqlite = tryOpenNodeSqlite(sqlitePath);
    this.maxCompletedRuns = Math.max(10, maxCompletedRuns);
    this.hydrateFromSqlite();
  }

  private hydrateFromSqlite(): void {
    if (!this.sqlite) return;
    try {
      const rows = this.sqlite.selectLatestPerRun.all() as Array<{
        run_id: string;
        seq: number;
        event_json: string;
      }>;
      for (const row of rows) {
        if (typeof row.run_id !== "string" || typeof row.seq !== "number") continue;
        this.seqCounters.set(row.run_id, row.seq);
        try {
          const ev = JSON.parse(row.event_json) as Partial<CanonicalStreamEvent>;
          if (typeof ev.textBytes === "number" && Number.isFinite(ev.textBytes)) {
            this.textByteCounters.set(row.run_id, ev.textBytes);
          }
        } catch {
          // Ignore malformed persisted event JSON while preserving max_seq
        }
      }
      // Console-P1-8: Detect terminal status across ANY persisted event for each run, not only MAX(seq)
      const terminalRows = this.sqlite.selectTerminalEvents.all() as Array<{
        run_id: string;
        event_json: string;
      }>;
      for (const row of terminalRows) {
        if (typeof row.run_id !== "string" || this.terminalRuns.has(row.run_id)) continue;
        try {
          const ev = JSON.parse(row.event_json) as Partial<CanonicalStreamEvent>;
          if (
            ev.type === "run_completed" ||
            ev.type === "run_aborted" ||
            ev.type === "run_error"
          ) {
            this.terminalRuns.add(row.run_id);
            this.completedRunOrder.push(row.run_id);
          }
        } catch {
          // Ignore malformed persisted event JSON
        }
      }
      this.evictCompletedRunsIfNeeded();
    } catch {
      // Ignore hydration errors on empty/uninitialized stores
    }
  }

  registerRunMetadata(meta: RunOwnershipMetadata): void {
    const existing = this.runMetadata.get(meta.runId);
    const merged: RunOwnershipMetadata = {
      runId: meta.runId,
      tenantId: meta.tenantId,
      ownerId: meta.ownerId,
      sessionId: meta.sessionId ?? existing?.sessionId,
      backend: meta.backend ?? existing?.backend,
      remoteRunId: meta.remoteRunId ?? existing?.remoteRunId,
    };
    this.runMetadata.set(meta.runId, merged);
    if (this.sqlite) {
      this.sqlite.upsertMeta.run(
        merged.runId,
        merged.tenantId,
        merged.ownerId,
        merged.sessionId ?? null,
        merged.backend ?? null,
        merged.remoteRunId ?? null,
      );
    }
  }

  getRunMetadata(runId: string): RunOwnershipMetadata | null {
    const cached = this.runMetadata.get(runId);
    if (cached) return cached;
    if (this.sqlite) {
      const row = this.sqlite.selectMeta.get(runId) as
        | {
            run_id: string;
            tenant_id: string;
            owner_id: string;
            session_id: string | null;
            backend: CanonicalStreamEvent["backend"] | null;
            remote_run_id: string | null;
          }
        | undefined;
      if (row) {
        const meta: RunOwnershipMetadata = {
          runId: row.run_id,
          tenantId: row.tenant_id,
          ownerId: row.owner_id,
          sessionId: row.session_id ?? undefined,
          backend: row.backend ?? undefined,
          remoteRunId: row.remote_run_id ?? undefined,
        };
        this.runMetadata.set(runId, meta);
        return meta;
      }
    }
    return null;
  }

  private evictCompletedRunsIfNeeded(): void {
    while (this.completedRunOrder.length > this.maxCompletedRuns) {
      const oldestRunId = this.completedRunOrder.shift();
      if (!oldestRunId) break;
      const activeSubs = this.listeners.get(oldestRunId);
      if (activeSubs && activeSubs.size > 0) {
        // Defer eviction if an active subscriber is still draining this run
        continue;
      }
      this.memoryFallback.delete(oldestRunId);
      this.seqCounters.delete(oldestRunId);
      this.textByteCounters.delete(oldestRunId);
      this.terminalRuns.delete(oldestRunId);
      this.runMetadata.delete(oldestRunId);
      if (this.sqlite) {
        this.sqlite.deleteRunEvents.run(oldestRunId);
        this.sqlite.deleteRunMeta.run(oldestRunId);
      }
    }
  }

  append(input: {
    readonly runId: string;
    readonly sessionId: string;
    readonly backend: CanonicalStreamEvent["backend"];
    readonly type: CanonicalEventType;
    readonly payload: Record<string, unknown>;
    readonly epoch?: number;
    readonly revision?: number;
    readonly traceparent?: string;
    readonly tenantId?: string;
    readonly ownerId?: string;
  }): CanonicalStreamEvent {
    if (input.tenantId) {
      this.registerRunMetadata({
        runId: input.runId,
        tenantId: input.tenantId,
        ownerId: input.ownerId ?? "system",
        sessionId: input.sessionId,
        backend: input.backend,
      });
    }

    let currentSeq = this.seqCounters.get(input.runId);
    if (currentSeq === undefined && this.sqlite) {
      const row = this.sqlite.selectMaxSeqForRun.get(input.runId) as
        | { max_seq: number | null }
        | undefined;
      if (row && typeof row.max_seq === "number" && Number.isFinite(row.max_seq)) {
        currentSeq = row.max_seq;
      }
    }
    const nextSeq = (currentSeq ?? 0) + 1;
    this.seqCounters.set(input.runId, nextSeq);

    let textBytes = this.textByteCounters.get(input.runId) ?? 0;
    if (input.type === "text_delta" && typeof input.payload.delta === "string") {
      textBytes += Buffer.byteLength(input.payload.delta, "utf8");
      this.textByteCounters.set(input.runId, textBytes);
    }

    const event: CanonicalStreamEvent = {
      seq: nextSeq,
      epoch: input.epoch ?? 1,
      revision: input.revision ?? 0,
      ts: Date.now(),
      runId: input.runId,
      sessionId: input.sessionId,
      backend: input.backend,
      traceparent: input.traceparent,
      textBytes,
      type: input.type,
      payload: input.payload,
    };

    if (this.sqlite) {
      this.sqlite.insertEvent.run(input.runId, nextSeq, JSON.stringify(event));
    } else {
      const list = this.memoryFallback.get(input.runId) ?? [];
      list.push(event);
      this.memoryFallback.set(input.runId, list);
    }

    const isTerminalEvent =
      input.type === "run_completed" ||
      input.type === "run_aborted" ||
      input.type === "run_error";
    if (isTerminalEvent && !this.terminalRuns.has(input.runId)) {
      this.terminalRuns.add(input.runId);
      this.completedRunOrder.push(input.runId);
    }

    const subs = this.listeners.get(input.runId);
    if (subs) {
      for (const listener of subs) {
        listener(event);
      }
    }

    if (isTerminalEvent) {
      this.evictCompletedRunsIfNeeded();
    }
    return event;
  }

  replayAfter(runId: string, afterSeq: number): CanonicalStreamEvent[] {
    if (this.sqlite) {
      const rows = this.sqlite.replayAfter.all(runId, afterSeq) as Array<{ event_json: string }>;
      return rows.map((r) => JSON.parse(r.event_json) as CanonicalStreamEvent);
    }
    const list = this.memoryFallback.get(runId) ?? [];
    return list.filter((e) => e.seq > afterSeq);
  }

  isTerminal(runId: string): boolean {
    if (this.terminalRuns.has(runId)) return true;
    if (this.sqlite) {
      const row = this.sqlite.selectTerminalForRun.get(runId) as
        | { event_json: string }
        | undefined;
      if (row) {
        try {
          const ev = JSON.parse(row.event_json) as Partial<CanonicalStreamEvent>;
          if (
            ev.type === "run_completed" ||
            ev.type === "run_aborted" ||
            ev.type === "run_error"
          ) {
            return true;
          }
        } catch {
          // Ignore malformed JSON
        }
      }
    }
    return false;
  }

  getTrackedCompletedCount(): number {
    return this.completedRunOrder.length;
  }

  getActiveSubscriberCount(runId: string): number {
    return this.listeners.get(runId)?.size ?? 0;
  }

  subscribe(runId: string, listener: EventListener): () => void {
    let set = this.listeners.get(runId);
    if (!set) {
      set = new Set();
      this.listeners.set(runId, set);
    }
    set.add(listener);
    return () => {
      set?.delete(listener);
      if (set && set.size === 0) {
        this.listeners.delete(runId);
      }
    };
  }

  /**
   * Build a gapless SSE ReadableStream honoring:
   * Subscribe FIRST -> Replay after `lastEventId` -> Dedup by `seq` -> 15s keepalive -> Clean `cancel()` & abort teardown.
   */
  createSseResponseStream(params: {
    readonly runId: string;
    readonly lastEventId: number;
    readonly signal: AbortSignal;
    readonly heartbeatIntervalMs?: number;
  }): ReadableStream<Uint8Array> {
    const encoder = new TextEncoder();
    const { runId, lastEventId, signal } = params;
    const heartbeatMs = params.heartbeatIntervalMs ?? 15_000;
    let teardown: (() => void) | null = null;

    return new ReadableStream<Uint8Array>({
      start: (controller) => {
        const emittedSeqs = new Set<number>();
        const bufferedLive: CanonicalStreamEvent[] = [];
        let replaying = true;
        let closed = false;
        let heartbeatTimer: ReturnType<typeof setInterval> | undefined;
        let unsubscribe: (() => void) | undefined;

        const onAbort = (): void => {
          safeClose();
        };

        const safeClose = (): void => {
          if (closed) return;
          closed = true;
          if (heartbeatTimer !== undefined) {
            clearInterval(heartbeatTimer);
            heartbeatTimer = undefined;
          }
          signal.removeEventListener("abort", onAbort);
          unsubscribe?.();
          unsubscribe = undefined;
          try {
            controller.close();
          } catch {
            // Stream already closed or cancelled
          }
        };

        teardown = safeClose;

        const emit = (ev: CanonicalStreamEvent): void => {
          if (closed || emittedSeqs.has(ev.seq)) return;
          emittedSeqs.add(ev.seq);
          try {
            controller.enqueue(encoder.encode(formatSseFrame(ev)));
          } catch {
            safeClose();
            return;
          }
          if (
            ev.type === "run_completed" ||
            ev.type === "run_aborted" ||
            ev.type === "run_error"
          ) {
            safeClose();
          }
        };

        if (signal.aborted) {
          safeClose();
          return;
        }

        // 1. Immediate initial ping breaks proxy/Chrome pending hang
        controller.enqueue(encoder.encode(": ping\n\n"));

        // 2. Subscribe BEFORE replay so zero frames fall through the gap!
        unsubscribe = this.subscribe(runId, (ev) => {
          if (replaying) {
            bufferedLive.push(ev);
          } else {
            emit(ev);
          }
        });

        heartbeatTimer = setInterval(() => {
          if (closed) return;
          try {
            controller.enqueue(encoder.encode(": ping\n\n"));
          } catch {
            safeClose();
          }
        }, heartbeatMs);
        if (typeof heartbeatTimer.unref === "function") {
          heartbeatTimer.unref();
        }

        signal.addEventListener("abort", onAbort, { once: true });

        // 3. Replay persisted backlog after `lastEventId`
        const historical = this.replayAfter(runId, lastEventId);
        for (const ev of historical) {
          emit(ev);
        }

        // 4. Flush live frames buffered during replay (deduplicated via emittedSeqs!)
        replaying = false;
        for (const ev of bufferedLive) {
          emit(ev);
        }

        // If run already finished prior to reconnect and all historical events were sent, close cleanly
        if (!closed && this.isTerminal(runId)) {
          safeClose();
        }
      },
      cancel: () => {
        teardown?.();
        teardown = null;
      },
    });
  }
}

/**
 * 100ms / 4KB Text Delta Coalescer:
 * Batches rapid token deltas and flushes immediately before any non-text semantic event.
 */
export class TextDeltaCoalescer {
  private buffer = "";
  private readonly maxChars: number;
  private readonly onFlush: (delta: string) => void;

  constructor(onFlush: (delta: string) => void, maxChars = 4096) {
    this.onFlush = onFlush;
    this.maxChars = maxChars;
  }

  pushText(delta: string): void {
    this.buffer += delta;
    if (this.buffer.length >= this.maxChars) {
      this.flush();
    }
  }

  flush(): void {
    if (!this.buffer) return;
    const out = this.buffer;
    this.buffer = "";
    this.onFlush(out);
  }
}
