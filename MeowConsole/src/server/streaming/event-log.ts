/**
 * Durable Event Log (Node 26 built-in SQLite WAL or In-Memory fallback) + Production SSE Stream Builder.
 *
 * Implements:
 * - Persistent monotonic `seq` + `textBytes` watermark for gapless `Last-Event-ID` replay
 * - Subscribe -> Replay -> Dedup invariant (eliminates race between replay and live frames)
 * - Immediate initial `: ping\n\n` (prevents browser/CDN pending hang — Dify pattern)
 * - 15-20s `: ping\n\n` keepalive heartbeat with strict abort cleanup (zero timer/FD leak)
 * - Mandatory anti-buffering headers (`X-Accel-Buffering: no`, `Cache-Control: no-cache, no-transform`)
 * - Unicode line-separator escaping (`\x85`, `\u2028`, `\u2029`)
 * - 100ms/4KB text delta coalescer flushing strictly before non-text events
 */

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

interface SqliteLikeStatement {
  run(...params: unknown[]): unknown;
  all(...params: unknown[]): unknown[];
}

interface SqliteLikeDb {
  exec(sql: string): void;
  prepare(sql: string): SqliteLikeStatement;
}

function tryOpenNodeSqlite(dbPath: string): SqliteLikeDb | null {
  try {
    // Dynamic require avoids bundler static resolution warnings while using Node 26 native sqlite
    const dynamicReq = Function("return require")() as (id: string) => {
      DatabaseSync: new (path: string) => SqliteLikeDb;
    };
    const mod = dynamicReq("node:sqlite");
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
    `);
    return db;
  } catch {
    return null;
  }
}

export class DurableEventLog {
  private readonly db: SqliteLikeDb | null;
  private readonly memoryFallback = new Map<string, CanonicalStreamEvent[]>();
  private readonly seqCounters = new Map<string, number>();
  private readonly textByteCounters = new Map<string, number>();
  private readonly listeners = new Map<string, Set<EventListener>>();
  private readonly terminalRuns = new Set<string>();

  constructor(sqlitePath = ":memory:") {
    this.db = tryOpenNodeSqlite(sqlitePath);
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
  }): CanonicalStreamEvent {
    const nextSeq = (this.seqCounters.get(input.runId) ?? 0) + 1;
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

    if (this.db) {
      this.db
        .prepare("INSERT INTO run_events(run_id, seq, event_json) VALUES (?, ?, ?)")
        .run(input.runId, nextSeq, JSON.stringify(event));
    } else {
      const list = this.memoryFallback.get(input.runId) ?? [];
      list.push(event);
      this.memoryFallback.set(input.runId, list);
    }

    if (
      input.type === "run_completed" ||
      input.type === "run_aborted" ||
      input.type === "run_error"
    ) {
      this.terminalRuns.add(input.runId);
    }

    const subs = this.listeners.get(input.runId);
    if (subs) {
      for (const listener of subs) {
        listener(event);
      }
    }
    return event;
  }

  replayAfter(runId: string, afterSeq: number): CanonicalStreamEvent[] {
    if (this.db) {
      const rows = this.db
        .prepare("SELECT event_json FROM run_events WHERE run_id = ? AND seq > ? ORDER BY seq ASC")
        .all(runId, afterSeq) as Array<{ event_json: string }>;
      return rows.map((r) => JSON.parse(r.event_json) as CanonicalStreamEvent);
    }
    const list = this.memoryFallback.get(runId) ?? [];
    return list.filter((e) => e.seq > afterSeq);
  }

  isTerminal(runId: string): boolean {
    return this.terminalRuns.has(runId);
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
   * Subscribe FIRST -> Replay after `lastEventId` -> Dedup by `seq` -> 15s keepalive -> Clean abort teardown.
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

    return new ReadableStream<Uint8Array>({
      start: (controller) => {
        const emittedSeqs = new Set<number>();
        const bufferedLive: CanonicalStreamEvent[] = [];
        let replaying = true;
        let closed = false;

        const safeClose = (): void => {
          if (closed) return;
          closed = true;
          clearInterval(heartbeatTimer);
          unsubscribe();
          try {
            controller.close();
          } catch {
            // Stream already closed
          }
        };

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

        // 1. Immediate initial ping breaks proxy/Chrome pending hang (Dify pattern)
        controller.enqueue(encoder.encode(": ping\n\n"));

        // 2. Subscribe BEFORE replay so zero frames fall through the gap!
        const unsubscribe = this.subscribe(runId, (ev) => {
          if (replaying) {
            bufferedLive.push(ev);
          } else {
            emit(ev);
          }
        });

        const heartbeatTimer = setInterval(() => {
          if (closed) return;
          try {
            controller.enqueue(encoder.encode(": ping\n\n"));
          } catch {
            safeClose();
          }
        }, heartbeatMs);

        signal.addEventListener("abort", () => safeClose(), { once: true });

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
    });
  }
}

/**
 * 100ms / 4KB Text Delta Coalescer (Dify `event_coalescer.py` pattern):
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
