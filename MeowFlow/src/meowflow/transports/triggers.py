"""Event-driven triggers: Webhook HMAC dedup, DurableStreamQueue (+DLQ) & Always-On Cron dual guard."""

from __future__ import annotations

import hashlib
import hmac
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from meowcore.tombstone_store import SqliteTombstoneRecordStore

from meowflow.domain.errors import PolicyDeniedError
from meowflow.domain.models import PermissionTier
from meowflow.domain.ports import ClockPort, SystemClock


class WebhookHmacVerifier:
    """Constant-time HMAC-SHA256 webhook verifier with ±max_age replay window & SQLite/Redis dedup."""

    def __init__(
        self,
        *,
        secret: str,
        max_age_seconds: int = 300,
        clock: ClockPort | None = None,
        require_timestamp: bool = False,
        sqlite_path: str | Path | None = None,
        redis_client: Any | None = None,
        dedup_ttl_seconds: int = 86_400,
    ) -> None:
        self._secret = secret.encode("utf-8")
        self._max_age_seconds = max(1, int(max_age_seconds))
        self._clock: ClockPort = clock or SystemClock()
        self._require_timestamp = require_timestamp
        self._dedup_ttl_seconds = max(60, int(dedup_ttl_seconds))
        self._seen_keys: set[tuple[str, str]] = set()
        self._sqlite_store: SqliteTombstoneRecordStore | None = (
            SqliteTombstoneRecordStore(sqlite_path=sqlite_path) if sqlite_path is not None else None
        )
        self._redis_client: Any | None = redis_client

    def close(self) -> None:
        if self._sqlite_store is not None:
            self._sqlite_store.close()

    def sign(self, raw_body: bytes, *, timestamp: int | None = None) -> str:
        payload = raw_body if timestamp is None else f"{int(timestamp)}.".encode("ascii") + raw_body
        return hmac.new(self._secret, payload, hashlib.sha256).hexdigest()

    def _claim_dedup_key(self, turn_id: str, call_id: str) -> bool:
        """Atomically record `(turn_id, call_id)`; returns True if fresh, False if duplicate."""
        composite = f"{turn_id}:{call_id}"
        if self._redis_client is not None:
            redis_key = f"meowflow:webhook:dedup:{composite}"
            acquired = self._redis_client.set(redis_key, "1", nx=True, ex=self._dedup_ttl_seconds)
            return bool(acquired)
        if self._sqlite_store is not None:
            return self._sqlite_store.mark_dedup_once(
                namespace="webhook_dedup",
                marker_id=composite,
            )
        dedup_key = (turn_id, call_id)
        if dedup_key in self._seen_keys:
            return False
        if len(self._seen_keys) >= 10_000:
            self._seen_keys.clear()
        self._seen_keys.add(dedup_key)
        return True

    def verify_and_dedup(
        self,
        *,
        raw_body: bytes,
        signature_hex: str,
        turn_id: str,
        call_id: str,
        timestamp: int | None = None,
    ) -> bool:
        if timestamp is None:
            if self._require_timestamp:
                raise PolicyDeniedError(
                    "Webhook request missing required anti-replay timestamp.",
                    rule_id="WEBHOOK_TIMESTAMP_MISSING",
                )
        else:
            if isinstance(timestamp, bool) or not isinstance(timestamp, int):
                raise PolicyDeniedError(
                    "Webhook timestamp must be an integer Unix epoch (booleans/floats forbidden).",
                    rule_id="WEBHOOK_TIMESTAMP_INVALID",
                )
            now_unix = int(self._clock.now_utc().timestamp())
            if abs(now_unix - timestamp) > self._max_age_seconds:
                raise PolicyDeniedError(
                    f"Webhook timestamp outside ±{self._max_age_seconds}s anti-replay window.",
                    rule_id="WEBHOOK_TIMESTAMP_EXPIRED",
                )

        expected = self.sign(raw_body, timestamp=timestamp)
        if not hmac.compare_digest(expected, signature_hex.strip().lower()):
            raise PolicyDeniedError(
                "Webhook HMAC-SHA256 signature verification failed.",
                rule_id="WEBHOOK_HMAC_INVALID",
            )
        return self._claim_dedup_key(turn_id, call_id)


@dataclass(slots=True)
class StreamMessage:
    event_id: str
    payload: dict[str, Any]
    attempts: int = 0


class DurableStreamQueue:
    """Kafka / Redis Streams consumer-group queue (XADD/XREADGROUP/XACK/XAUTOCLAIM + DLQ; zero-Docker fallback)."""

    def __init__(
        self,
        *,
        max_delivery_attempts: int = 3,
        stream_key: str = "meowflow:events",
        dlq_stream_key: str = "meowflow:events:dlq",
        consumer_group: str = "meowflow-workers",
        consumer_name: str = "worker-1",
        redis_client: Any | None = None,
    ) -> None:
        self.max_delivery_attempts = max_delivery_attempts
        self.stream_key = stream_key
        self.dlq_stream_key = dlq_stream_key
        self.consumer_group = consumer_group
        self.consumer_name = consumer_name
        self._redis = redis_client
        self._seen_event_ids: set[str] = set()
        self._pending: deque[StreamMessage] = deque()
        self._in_flight: dict[str, StreamMessage] = {}
        self.acked_ids: list[str] = []
        self.dlq: list[StreamMessage] = []

    def publish(self, *, event_id: str, payload: dict[str, Any]) -> bool:
        if event_id in self._seen_event_ids:
            return False
        self._seen_event_ids.add(event_id)
        self._pending.append(StreamMessage(event_id=event_id, payload=dict(payload)))
        return True

    def read_next(self) -> StreamMessage | None:
        if not self._pending:
            return None
        msg = self._pending.popleft()
        msg.attempts += 1
        self._in_flight[msg.event_id] = msg
        return msg

    def ack(self, event_id: str) -> None:
        if event_id in self._in_flight:
            del self._in_flight[event_id]
            self.acked_ids.append(event_id)

    def nack(self, event_id: str) -> bool:
        """Re-enqueue up to max_delivery_attempts; route poison pills to DLQ."""
        msg = self._in_flight.pop(event_id, None)
        if msg is None:
            return False
        if msg.attempts >= self.max_delivery_attempts:
            self.dlq.append(msg)
            return True  # moved to DLQ
        self._pending.append(msg)
        return False

    # --- Optional live Redis Streams async bridge (`uv sync --extra durable`) ---
    async def ensure_redis_group(self) -> None:
        if self._redis is None:
            return
        try:
            await self._redis.xgroup_create(self.stream_key, self.consumer_group, id="0", mkstream=True)
        except Exception as exc:  # noqa: BLE001
            if "BUSYGROUP" not in str(exc):
                raise

    async def apublish(self, *, event_id: str, payload: dict[str, Any]) -> str | None:
        import json as _json

        if self._redis is None:
            return event_id if self.publish(event_id=event_id, payload=payload) else None
        if event_id in self._seen_event_ids:
            return None
        self._seen_event_ids.add(event_id)
        entry_id = await self._redis.xadd(
            self.stream_key,
            {"event_id": event_id, "payload": _json.dumps(payload, ensure_ascii=False)},
        )
        return str(entry_id)

    async def aread_group(self, *, count: int = 10, block_ms: int = 100) -> list[StreamMessage]:
        import json as _json

        if self._redis is None:
            out: list[StreamMessage] = []
            for _ in range(count):
                nxt = self.read_next()
                if nxt is None:
                    break
                out.append(nxt)
            return out
        raw = await self._redis.xreadgroup(
            self.consumer_group,
            self.consumer_name,
            {self.stream_key: ">"},
            count=count,
            block=block_ms,
        )
        msgs: list[StreamMessage] = []
        for _stream, entries in raw or []:
            for entry_id, fields in entries:
                eid = str(fields.get("event_id") or entry_id)
                body = fields.get("payload") or "{}"
                parsed = _json.loads(body) if isinstance(body, str) else dict(body)
                msg = StreamMessage(event_id=eid, payload=dict(parsed), attempts=1)
                self._in_flight[eid] = msg
                msgs.append(msg)
        return msgs

    async def aack(self, *, event_id: str, redis_entry_id: str | None = None) -> None:
        self.ack(event_id)
        if self._redis is not None:
            await self._redis.xack(self.stream_key, self.consumer_group, redis_entry_id or event_id)

    async def aclaim_stale(self, *, min_idle_ms: int = 30_000, count: int = 10) -> list[StreamMessage]:
        """Reclaim stalled PEL entries via Redis Streams XAUTOCLAIM (or return in-flight offline)."""
        import json as _json

        if self._redis is None:
            return list(self._in_flight.values())[:count]
        claimed = await self._redis.xautoclaim(
            self.stream_key,
            self.consumer_group,
            self.consumer_name,
            min_idle_time=min_idle_ms,
            start_id="0-0",
            count=count,
        )
        entries = claimed[1] if isinstance(claimed, (list, tuple)) and len(claimed) >= 2 else []
        out: list[StreamMessage] = []
        for entry_id, fields in entries:
            eid = str(fields.get("event_id") or entry_id)
            body = fields.get("payload") or "{}"
            parsed = _json.loads(body) if isinstance(body, str) else dict(body)
            out.append(StreamMessage(event_id=eid, payload=dict(parsed), attempts=2))
        return out

    async def anack_to_dlq(self, *, event_id: str, reason: str = "max_attempts_exceeded") -> bool:
        import json as _json

        msg = self._in_flight.get(event_id)
        moved = self.nack(event_id)
        if moved and self._redis is not None and msg is not None:
            await self._redis.xadd(
                self.dlq_stream_key,
                {
                    "event_id": msg.event_id,
                    "reason": reason,
                    "payload": _json.dumps(msg.payload, ensure_ascii=False),
                },
            )
            await self._redis.xack(self.stream_key, self.consumer_group, event_id)
        return moved


@dataclass(slots=True)
class AlwaysOnCronGuard:
    """Always-On dual delivery guard: default dry_run=True & L2 mutations forbidden unattended."""

    server_credentials_configured: bool = False
    clock: ClockPort = field(default_factory=SystemClock)
    last_fired_at: dict[str, float] = field(default_factory=dict)

    def evaluate_job(
        self,
        *,
        job_id: str,
        tier: PermissionTier,
        dry_run: bool = True,
    ) -> dict[str, Any]:
        if tier in (PermissionTier.L2_HIGH_RISK_WRITE, PermissionTier.L3_FORBIDDEN):
            raise PolicyDeniedError(
                f"Unattended cron job '{job_id}' cannot execute {tier.value} mutations.",
                rule_id="CRON_L2_FORBIDDEN",
            )
        if dry_run:
            self.last_fired_at[job_id] = self.clock.monotonic_seconds()
            return {"job_id": job_id, "executed_real_send": False, "dry_run": True}
        # Validate server credentials BEFORE mutating last_fired_at!
        if not self.server_credentials_configured:
            raise PolicyDeniedError(
                f"Cron job '{job_id}' requested dry_run=False without verified server credentials.",
                rule_id="CRON_MISSING_SERVER_CREDS",
            )
        self.last_fired_at[job_id] = self.clock.monotonic_seconds()
        return {"job_id": job_id, "executed_real_send": True, "dry_run": False}
