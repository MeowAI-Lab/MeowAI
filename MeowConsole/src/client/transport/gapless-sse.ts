/**
 * Production Gapless SSE Client (`Last-Event-ID` Reconnect, Backoff Reset, 4-Layer Timeouts)
 * + Optional WebSocket Transport with Automatic Downgrade to SSE (Docling / OpenHands / Pax patterns).
 */

import { CanonicalStreamEventSchema, type CanonicalStreamEvent } from "@/shared/protocol";

export interface GaplessSseOptions {
  readonly url: string;
  readonly signal: AbortSignal;
  readonly initialLastEventId?: number;
  readonly maxReconnectAttempts?: number;
  readonly chunkIdleTimeoutMs?: number;
  readonly onEvent: (event: CanonicalStreamEvent) => void;
  readonly onStatusChange?: (status: "connecting" | "live" | "reconnecting" | "closed" | "error") => void;
}

/**
 * Consumes an SSE stream via `fetch()` (supports custom headers + `Last-Event-ID` + `AbortSignal`).
 * - Retries ONLY network drops / 5xx with truncated exponential backoff + jitter.
 * - Resets retry counter whenever cursor (`lastEventId`) advances (Dify Client pattern).
 * - Immediately aborts on 4xx (never spins on auth/quota rejection).
 * - Detects silent half-open stalls via `chunkIdleTimeoutMs` (Ch20 §20.3).
 */
function sleepWithSignal(ms: number, signal: AbortSignal): Promise<void> {
  if (signal.aborted) return Promise.resolve();
  return new Promise<void>((resolve) => {
    const onAbort = (): void => {
      clearTimeout(timer);
      resolve();
    };
    const timer = setTimeout(() => {
      signal.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    signal.addEventListener("abort", onAbort, { once: true });
  });
}

export async function consumeGaplessSseStream(opts: GaplessSseOptions): Promise<{
  readonly lastEventId: number;
  readonly reconnects: number;
}> {
  let lastEventId = opts.initialLastEventId ?? 0;
  let reconnects = 0;
  let consecutiveFailures = 0;
  const maxRetries = opts.maxReconnectAttempts ?? 4;
  const idleTimeoutMs = opts.chunkIdleTimeoutMs ?? 25_000;

  while (!opts.signal.aborted) {
    opts.onStatusChange?.(reconnects === 0 ? "connecting" : "reconnecting");
    const targetUrl =
      lastEventId > 0
        ? `${opts.url}${opts.url.includes("?") ? "&" : "?"}after=${lastEventId}`
        : opts.url;

    try {
      const res = await fetch(targetUrl, {
        method: "GET",
        headers: {
          Accept: "text/event-stream",
          ...(lastEventId > 0 ? { "Last-Event-ID": String(lastEventId) } : {}),
        },
        signal: opts.signal,
      });

      if (res.status >= 400 && res.status < 500) {
        opts.onStatusChange?.("error");
        throw new Error(`SSE_NON_RETRYABLE_HTTP_${res.status}`);
      }
      if (!res.ok || !res.body) {
        throw new Error(`SSE_TRANSIENT_HTTP_${res.status}`);
      }

      opts.onStatusChange?.("live");
      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let buffer = "";
      let dataLines: string[] = [];
      let terminalReceived = false;

      try {
        while (!opts.signal.aborted) {
          let idleTimer: ReturnType<typeof setTimeout> | undefined;
          const chunkResult = await Promise.race([
            reader.read(),
            new Promise<never>((_resolve, reject) => {
              idleTimer = setTimeout(() => {
                void reader.cancel("SSE_CHUNK_IDLE_TIMEOUT").catch(() => {});
                reject(new Error("SSE_CHUNK_IDLE_TIMEOUT"));
              }, idleTimeoutMs);
            }),
          ]).finally(() => {
            if (idleTimer !== undefined) clearTimeout(idleTimer);
          });

          if (chunkResult.done) break;
          buffer += decoder.decode(chunkResult.value, { stream: true });
          const lines = buffer.split("\n");
          buffer = lines.pop() ?? "";

          for (const rawLine of lines) {
            const line = rawLine.replace(/\r$/, "");
            if (line === "") {
              if (dataLines.length > 0) {
                const joined = dataLines.join("\n");
                dataLines = [];
                try {
                  const parsedJson = JSON.parse(joined) as unknown;
                  const parsed = CanonicalStreamEventSchema.safeParse(parsedJson);
                  if (parsed.success) {
                    if (parsed.data.seq > lastEventId) {
                      lastEventId = parsed.data.seq;
                      // Cursor advanced -> reset retry budget! (Dify pattern)
                      consecutiveFailures = 0;
                    }
                    opts.onEvent(parsed.data);
                    if (
                      parsed.data.type === "run_completed" ||
                      parsed.data.type === "run_aborted" ||
                      parsed.data.type === "run_error"
                    ) {
                      terminalReceived = true;
                    }
                  }
                } catch {
                  // Ignore malformed partial comment/ping lines cleanly
                }
              }
              continue;
            }
            if (line.startsWith(":")) {
              // Keepalive heartbeat `: ping` -> resets idle timer cleanly
              continue;
            }
            if (line.startsWith("data:")) {
              dataLines.push(line.slice(5).trimStart());
            }
          }
        }
      } finally {
        if (!terminalReceived) {
          void reader.cancel().catch(() => {});
        }
        try {
          reader.releaseLock();
        } catch {
          // Reader already released
        }
      }

      if (terminalReceived || opts.signal.aborted) {
        opts.onStatusChange?.("closed");
        return { lastEventId, reconnects };
      }

      // Unexpected EOF before terminal event -> reconnect cleanly from `lastEventId`!
      throw new Error("SSE_PREMATURE_EOF");
    } catch (err) {
      if (opts.signal.aborted) {
        opts.onStatusChange?.("closed");
        return { lastEventId, reconnects };
      }
      if (err instanceof Error && err.message.startsWith("SSE_NON_RETRYABLE_HTTP_")) {
        throw err;
      }
      consecutiveFailures += 1;
      if (consecutiveFailures > maxRetries) {
        opts.onStatusChange?.("error");
        throw err;
      }
      reconnects += 1;
      const baseMs = Math.min(500 * 2 ** (consecutiveFailures - 1), 8000);
      const jitterMs = Math.floor(Math.random() * 250);
      await sleepWithSignal(baseMs + jitterMs, opts.signal);
    }
  }

  opts.onStatusChange?.("closed");
  return { lastEventId, reconnects };
}

/**
 * Bidirectional WebSocket Client with Offline `HeldMessage` Queue & Automatic Downgrade to SSE
 * (Combines OpenHands HeldMessage + Pydantic AI Pax Snapshot/RESYNC + Docling WS->SSE downgrade).
 */
export class ResilientBidirectionalTransport {
  private ws: WebSocket | null = null;
  private heldMessages: Array<Record<string, unknown>> = [];
  public mode: "websocket" | "sse_fallback" = "websocket";

  constructor(
    private readonly wsUrl: string,
    private readonly onFallbackToSse: () => void,
    private readonly onMessage: (payload: Record<string, unknown>) => void,
  ) {}

  connect(): void {
    if (typeof WebSocket === "undefined") {
      this.downgradeToSse();
      return;
    }
    try {
      this.ws = new WebSocket(this.wsUrl);
      const connectGuard = setTimeout(() => {
        if (this.ws && this.ws.readyState !== WebSocket.OPEN) {
          this.ws.close();
          this.downgradeToSse();
        }
      }, 2500);

      this.ws.addEventListener("open", () => {
        clearTimeout(connectGuard);
        const pending = this.heldMessages.splice(0, this.heldMessages.length);
        for (const msg of pending) {
          this.ws?.send(JSON.stringify(msg));
        }
      });

      this.ws.addEventListener("message", (ev) => {
        try {
          const parsed = JSON.parse(String(ev.data)) as Record<string, unknown>;
          this.onMessage(parsed);
        } catch {
          // Ignore malformed WS frame
        }
      });

      this.ws.addEventListener("error", () => {
        clearTimeout(connectGuard);
        this.downgradeToSse();
      });
    } catch {
      this.downgradeToSse();
    }
  }

  sendOrHold(payload: Record<string, unknown>): "sent" | "held" | "fallback" {
    if (this.mode === "sse_fallback") return "fallback";
    if (this.ws && this.ws.readyState === WebSocket.OPEN) {
      this.ws.send(JSON.stringify(payload));
      return "sent";
    }
    // OpenHands offline HeldMessage buffer
    this.heldMessages.push(payload);
    return "held";
  }

  getHeldQueueLength(): number {
    return this.heldMessages.length;
  }

  private downgradeToSse(): void {
    if (this.mode === "sse_fallback") return;
    this.mode = "sse_fallback";
    this.ws = null;
    this.onFallbackToSse();
  }

  close(): void {
    this.ws?.close();
    this.ws = null;
  }
}
