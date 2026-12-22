"""Deterministic replay-safe environment ports (Clock, IdGen, Rng) and canonical hashing."""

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
    """Injectable clock to preserve deterministic workflow replay."""

    def now_utc(self) -> datetime: ...

    def monotonic_seconds(self) -> float: ...


@runtime_checkable
class IdGenPort(Protocol):
    """Injectable ID generator to avoid non-deterministic uuid4() inside replayable graphs."""

    def next_id(self, prefix: str = "") -> str: ...


@runtime_checkable
class RngPort(Protocol):
    """Injectable RNG to keep jitter/sampling reproducible in deterministic replay & CI."""

    def random(self) -> float: ...

    def randint(self, a: int, b: int) -> int: ...


class SystemClock:
    """Production UTC system clock."""

    def now_utc(self) -> datetime:
        return datetime.now(UTC)

    def monotonic_seconds(self) -> float:
        return time.monotonic()


class FrozenClock:
    """Deterministic controllable clock for replay verification and offline CI."""

    def __init__(
        self,
        initial_utc: datetime | None = None,
        initial_monotonic: float = 0.0,
    ) -> None:
        base = initial_utc or datetime(2026, 12, 17, 12, 0, 0, tzinfo=UTC)
        if base.tzinfo is None:
            base = base.replace(tzinfo=UTC)
        self._now = base
        self._monotonic = initial_monotonic

    def now_utc(self) -> datetime:
        return self._now

    def monotonic_seconds(self) -> float:
        return self._monotonic

    def advance(self, seconds: float) -> datetime:
        self._now = self._now + timedelta(seconds=seconds)
        self._monotonic += seconds
        return self._now


class Uuid4IdGen:
    """Production UUID4 generator."""

    def next_id(self, prefix: str = "") -> str:
        raw = uuid.uuid4().hex
        return f"{prefix}_{raw}" if prefix else raw


class SeededIdGen:
    """Deterministic sequential ID generator for reproducible tests and replay."""

    def __init__(self, namespace: str = "det") -> None:
        self._namespace = namespace
        self._counter = 0

    def next_id(self, prefix: str = "") -> str:
        self._counter += 1
        token = f"{self._namespace}{self._counter:06d}"
        return f"{prefix}_{token}" if prefix else token


class SystemRng:
    """Production OS-seeded random generator."""

    def __init__(self) -> None:
        self._rng = random.SystemRandom()

    def random(self) -> float:
        return self._rng.random()

    def randint(self, a: int, b: int) -> int:
        return self._rng.randint(a, b)


class SeededRng:
    """Deterministic seeded RNG for replay-safe backoff jitter and evals."""

    def __init__(self, seed: int = 42) -> None:
        self._rng = random.Random(seed)

    def random(self) -> float:
        return self._rng.random()

    def randint(self, a: int, b: int) -> int:
        return self._rng.randint(a, b)


@dataclass(slots=True)
class DeterministicEnv:
    """Bundle of injectable deterministic primitives for outer graph and inner harness."""

    clock: ClockPort = field(default_factory=SystemClock)
    id_gen: IdGenPort = field(default_factory=Uuid4IdGen)
    rng: RngPort = field(default_factory=SystemRng)

    @classmethod
    def production(cls) -> DeterministicEnv:
        return cls()

    @classmethod
    def deterministic(
        cls,
        *,
        initial_utc: datetime | None = None,
        namespace: str = "det",
        seed: int = 42,
    ) -> DeterministicEnv:
        return cls(
            clock=FrozenClock(initial_utc=initial_utc),
            id_gen=SeededIdGen(namespace=namespace),
            rng=SeededRng(seed=seed),
        )


def canonical_json_bytes(payload: Any) -> bytes:
    """Produce RFC 8785 / JCS-aligned deterministic UTF-8 JSON bytes via `meowcore.crypto`."""
    return canonicalize_jcs(payload).encode("utf-8")


def sha256_hex(payload: str | bytes | Any) -> str:
    """Compute cross-process stable SHA-256 hex digest (never Python salted hash())."""
    if isinstance(payload, bytes):
        data = payload
    elif isinstance(payload, str):
        data = payload.encode("utf-8")
    else:
        data = canonical_json_bytes(payload)
    return hashlib.sha256(data).hexdigest()
