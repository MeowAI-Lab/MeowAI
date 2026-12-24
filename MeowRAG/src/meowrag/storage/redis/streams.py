"""Redis 8 Streams backing SSE Last-Event-ID replay & XREADGROUP/XAUTOCLAIM ingestion."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

from meowrag.domain.models import RunEvent


class RedisEventStore:
    """Durable Redis Streams EventStore for SSE Last-Event-ID resumption (Ch 18)."""

    def __init__(
        self,
        redis_client: Any,
        *,
        key_prefix: str = "meowrag:events:",
        ttl_seconds: int = 86400,
        max_stream_len: int = 10_000,
        max_replay_count: int = 2_000,
    ) -> None:
        self._redis = redis_client
        self._prefix = key_prefix
        self._ttl = ttl_seconds
        self._max_stream_len = max(100, int(max_stream_len))
        self._max_replay_count = max(100, int(max_replay_count))

    @classmethod
    def from_url(
        cls,
        redis_url: str,
        *,
        key_prefix: str = "meowrag:events:",
        ttl_seconds: int = 86400,
    ) -> RedisEventStore:
        """Create a RedisEventStore connected to a Redis 8 server via `redis.asyncio`."""
        import importlib

        try:
            aioredis: Any = importlib.import_module("redis.asyncio")
        except ImportError as exc:
            raise RuntimeError(
                "redis>=5.2.0 is required for RedisEventStore.from_url(). "
                "Install via `uv sync --extra storage`."
            ) from exc
        client = aioredis.from_url(redis_url, decode_responses=False)
        return cls(client, key_prefix=key_prefix, ttl_seconds=ttl_seconds)

    async def close(self) -> None:
        if hasattr(self._redis, "aclose"):
            await self._redis.aclose()
        elif hasattr(self._redis, "close"):
            res = self._redis.close()
            if hasattr(res, "__await__"):
                await res

    def _stream_key(self, run_id: str) -> str:
        return f"{self._prefix}{run_id}"

    def _seq_key(self, run_id: str) -> str:
        return f"{self._prefix}{run_id}:seq"

    async def append(self, run_id: str, event_type: str, payload: dict[str, Any]) -> RunEvent:
        now = datetime.now(UTC)
        stream_key = self._stream_key(run_id)
        seq_key = self._seq_key(run_id)
        payload_json = json.dumps(payload, ensure_ascii=False)
        ts_iso = now.isoformat()

        # Prefer atomic Lua script (1 round-trip, zero sequence gaps or non-expiring keys)
        if hasattr(self._redis, "eval"):
            lua = (
                "local seq = redis.call('INCR', KEYS[1]) "
                "redis.call('XADD', KEYS[2], 'MAXLEN', '~', tonumber(ARGV[1]), '*', "
                "'seq', tostring(seq), 'event_type', ARGV[2], 'payload', ARGV[3], 'timestamp', ARGV[4]) "
                "redis.call('EXPIRE', KEYS[1], tonumber(ARGV[5])) "
                "redis.call('EXPIRE', KEYS[2], tonumber(ARGV[5])) "
                "return seq"
            )
            seq = int(
                await self._redis.eval(
                    lua,
                    2,
                    seq_key,
                    stream_key,
                    str(self._max_stream_len),
                    event_type,
                    payload_json,
                    ts_iso,
                    str(self._ttl),
                )
            )
        else:
            seq = int(await self._redis.incr(seq_key))
            await self._redis.xadd(
                stream_key,
                {
                    "seq": str(seq),
                    "event_type": event_type,
                    "payload": payload_json,
                    "timestamp": ts_iso,
                },
                maxlen=self._max_stream_len,
                approximate=True,
            )
            await self._redis.expire(stream_key, self._ttl)
            await self._redis.expire(seq_key, self._ttl)
        return RunEvent(seq=seq, run_id=run_id, event_type=event_type, payload=payload, timestamp=now)

    async def replay_since(self, run_id: str, last_seq: int = 0) -> list[RunEvent]:
        try:
            raw_entries = await self._redis.xrange(
                self._stream_key(run_id),
                min="-",
                max="+",
                count=self._max_replay_count,
            )
        except TypeError:
            raw_entries = await self._redis.xrange(self._stream_key(run_id), min="-", max="+")
        out: list[RunEvent] = []
        for _entry_id, fields in raw_entries[: self._max_replay_count]:
            seq = int(fields[b"seq"] if b"seq" in fields else fields["seq"])
            if seq <= last_seq:
                continue
            ev_type = (fields[b"event_type"].decode() if b"event_type" in fields else fields["event_type"])
            raw_payload = (fields[b"payload"].decode() if b"payload" in fields else fields["payload"])
            ts_str = (fields[b"timestamp"].decode() if b"timestamp" in fields else fields["timestamp"])
            out.append(
                RunEvent(
                    seq=seq,
                    run_id=run_id,
                    event_type=ev_type,
                    payload=json.loads(raw_payload),
                    timestamp=datetime.fromisoformat(ts_str),
                )
            )
        return out


class RedisStreamIngestionQueue:
    """Durable Redis 8 Streams ingestion MQ using XREADGROUP, XAUTOCLAIM, and a dedicated DLQ stream.

    Accepts any async Redis client implementing `xadd`, `xgroup_create`, `xreadgroup`,
    `xautoclaim`, `xack`, and `xrange` (duck-typed for zero-Docker offline testing).
    """

    def __init__(
        self,
        redis_client: Any,
        *,
        stream_key: str = "meowrag:ingest:jobs",
        dlq_stream_key: str = "meowrag:ingest:dlq",
        group_name: str = "meowrag_workers",
        consumer_name: str = "worker_1",
        max_stream_len: int = 50_000,
    ) -> None:
        self._redis = redis_client
        self._stream_key = stream_key
        self._dlq_key = dlq_stream_key
        self._group = group_name
        self._consumer = consumer_name
        self._max_len = max(100, int(max_stream_len))

    @staticmethod
    def _decode(val: Any) -> str:
        if isinstance(val, bytes):
            return val.decode("utf-8", errors="replace")
        return str(val)

    async def ensure_group(self) -> None:
        try:
            await self._redis.xgroup_create(self._stream_key, self._group, id="0", mkstream=True)
        except Exception as exc:
            if "BUSYGROUP" not in str(exc):
                raise

    async def enqueue(self, payload: dict[str, Any]) -> str:
        fields = {"payload": json.dumps(payload, ensure_ascii=False)}
        entry_id = await self._redis.xadd(
            self._stream_key,
            fields,
            maxlen=self._max_len,
            approximate=True,
        )
        return self._decode(entry_id)

    async def lease_batch(self, *, count: int = 1, block_ms: int = 0) -> list[tuple[str, dict[str, Any]]]:
        raw = await self._redis.xreadgroup(
            self._group,
            self._consumer,
            {self._stream_key: ">"},
            count=max(1, int(count)),
            block=max(0, int(block_ms)),
        )
        out: list[tuple[str, dict[str, Any]]] = []
        for _stream, entries in raw or []:
            for entry_id, fields in entries:
                raw_json = fields.get(b"payload") if b"payload" in fields else fields.get("payload")
                if raw_json is not None:
                    out.append((self._decode(entry_id), json.loads(self._decode(raw_json))))
        return out

    async def claim_stale(
        self,
        *,
        min_idle_ms: int = 60_000,
        count: int = 10,
    ) -> list[tuple[str, dict[str, Any]]]:
        """Reclaim crashed/timed-out consumer messages via Redis XAUTOCLAIM."""
        res = await self._redis.xautoclaim(
            self._stream_key,
            self._group,
            self._consumer,
            min_idle_time=max(1, int(min_idle_ms)),
            start_id="0-0",
            count=max(1, int(count)),
        )
        # redis-py returns (next_start_id, [(entry_id, fields), ...], deleted_ids)
        entries = res[1] if isinstance(res, (list, tuple)) and len(res) >= 2 else []
        out: list[tuple[str, dict[str, Any]]] = []
        for entry_id, fields in entries:
            raw_json = fields.get(b"payload") if b"payload" in fields else fields.get("payload")
            if raw_json is not None:
                out.append((self._decode(entry_id), json.loads(self._decode(raw_json))))
        return out

    async def ack(self, entry_id: str) -> int:
        return int(await self._redis.xack(self._stream_key, self._group, entry_id))

    async def move_to_dlq(self, entry_id: str, payload: dict[str, Any], *, error: str) -> str:
        dlq_fields = {
            "source_entry_id": entry_id,
            "error": error[:1000],
            "failed_at": datetime.now(UTC).isoformat(),
            "payload": json.dumps(payload, ensure_ascii=False),
        }
        dlq_id = await self._redis.xadd(
            self._dlq_key,
            dlq_fields,
            maxlen=self._max_len,
            approximate=True,
        )
        await self.ack(entry_id)
        return self._decode(dlq_id)

    async def list_dlq(self, *, count: int = 50) -> list[dict[str, Any]]:
        raw = await self._redis.xrange(self._dlq_key, min="-", max="+", count=max(1, int(count)))
        out: list[dict[str, Any]] = []
        for entry_id, fields in raw or []:
            raw_json = fields.get(b"payload") if b"payload" in fields else fields.get("payload")
            err = fields.get(b"error") if b"error" in fields else fields.get("error", "")
            failed_at = fields.get(b"failed_at") if b"failed_at" in fields else fields.get("failed_at", "")
            out.append(
                {
                    "dlq_entry_id": self._decode(entry_id),
                    "error": self._decode(err),
                    "failed_at": self._decode(failed_at),
                    "payload": json.loads(self._decode(raw_json)) if raw_json is not None else {},
                }
            )
        return out
