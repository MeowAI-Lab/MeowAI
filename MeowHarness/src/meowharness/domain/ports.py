"""Deterministic environment ports (Clock, IdGen, Rng) and JCS-aligned canonical hashing."""

from __future__ import annotations

import hashlib
import random
import time
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol, runtime_checkable

from meowcore.crypto import canonicalize_jcs


@runtime_checkable
class ClockPort(Protocol):
    def now_utc(self) -> datetime: ...
    def monotonic_seconds(self) -> float: ...


@runtime_checkable
class IdGenPort(Protocol):
    def next_id(self, prefix: str = "") -> str: ...


@runtime_checkable
class RngPort(Protocol):
    def random(self) -> float: ...
    def randint(self, a: int, b: int) -> int: ...


class SystemClock:
    def now_utc(self) -> datetime:
        return datetime.now(UTC)

    def monotonic_seconds(self) -> float:
        return time.monotonic()


class FrozenClock:
    def __init__(self, initial_utc: datetime | None = None, initial_monotonic: float = 0.0) -> None:
        base = initial_utc or datetime(2026, 12, 18, 0, 0, 0, tzinfo=UTC)
        self._now = base if base.tzinfo is not None else base.replace(tzinfo=UTC)
        self._monotonic = initial_monotonic

    def now_utc(self) -> datetime:
        return self._now

    def monotonic_seconds(self) -> float:
        return self._monotonic

    def advance(self, seconds: float) -> datetime:
        self._now += timedelta(seconds=seconds)
        self._monotonic += seconds
        return self._now


class Uuid4IdGen:
    def next_id(self, prefix: str = "") -> str:
        raw = uuid.uuid4().hex
        return f"{prefix}_{raw}" if prefix else raw


class SeededIdGen:
    def __init__(self, namespace: str = "mh") -> None:
        self._ns = namespace
        self._n = 0

    def next_id(self, prefix: str = "") -> str:
        self._n += 1
        tok = f"{self._ns}{self._n:06d}"
        return f"{prefix}_{tok}" if prefix else tok


class SystemRng:
    def __init__(self) -> None:
        self._rng = random.SystemRandom()

    def random(self) -> float:
        return self._rng.random()

    def randint(self, a: int, b: int) -> int:
        return self._rng.randint(a, b)


class SeededRng:
    def __init__(self, seed: int = 42) -> None:
        self._rng = random.Random(seed)

    def random(self) -> float:
        return self._rng.random()

    def randint(self, a: int, b: int) -> int:
        return self._rng.randint(a, b)


@dataclass(slots=True)
class DeterministicEnv:
    clock: ClockPort = field(default_factory=SystemClock)
    id_gen: IdGenPort = field(default_factory=Uuid4IdGen)
    rng: RngPort = field(default_factory=SystemRng)

    @classmethod
    def deterministic(
        cls,
        *,
        initial_utc: datetime | None = None,
        namespace: str = "mh",
        seed: int = 42,
    ) -> DeterministicEnv:
        return cls(
            clock=FrozenClock(initial_utc=initial_utc),
            id_gen=SeededIdGen(namespace=namespace),
            rng=SeededRng(seed=seed),
        )


def canonical_json_bytes(payload: Any) -> bytes:
    """RFC 8785 / JCS-aligned deterministic UTF-8 JSON encoding via `meowcore.crypto`."""
    return canonicalize_jcs(payload).encode("utf-8")


def sha256_hex(payload: str | bytes | Any) -> str:
    if isinstance(payload, bytes):
        data = payload
    elif isinstance(payload, str):
        data = payload.encode("utf-8")
    else:
        data = canonical_json_bytes(payload)
    return hashlib.sha256(data).hexdigest()
