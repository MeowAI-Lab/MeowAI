"""Redis 8 Streams backing SSE Last-Event-ID replay & XREADGROUP/XAUTOCLAIM ingestion."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

from meowrag.domain.models import RunEvent


class RedisEventStore:
    """Durable Redis Streams EventStore for SSE Last-Event-ID resumption (Ch 18)."""

    def __init__(self, redis_client: Any, *, key_prefix: str = "meowrag:events:", ttl_seconds: int = 86400) -> None:
        self._redis = redis_client
        self._prefix = key_prefix
        self._ttl = ttl_seconds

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
        seq = int(await self._redis.incr(self._seq_key(run_id)))
        now = datetime.now(UTC)
        event = RunEvent(seq=seq, run_id=run_id, event_type=event_type, payload=payload, timestamp=now)
        stream_key = self._stream_key(run_id)
        await self._redis.xadd(
            stream_key,
            {
                "seq": str(seq),
                "event_type": event_type,
                "payload": json.dumps(payload, ensure_ascii=False),
                "timestamp": now.isoformat(),
            },
        )
        await self._redis.expire(stream_key, self._ttl)
        await self._redis.expire(self._seq_key(run_id), self._ttl)
        return event

    async def replay_since(self, run_id: str, last_seq: int = 0) -> list[RunEvent]:
        raw_entries = await self._redis.xrange(self._stream_key(run_id), min="-", max="+")
        out: list[RunEvent] = []
        for _entry_id, fields in raw_entries:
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
