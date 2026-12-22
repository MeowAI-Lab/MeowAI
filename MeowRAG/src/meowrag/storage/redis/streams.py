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
        try:
            import redis.asyncio as aioredis  # type: ignore[import-not-found]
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
