"""Zero-framework deterministic ports: clock, RNG, ID generator, JCS-style canonical JSON & constant-time HMAC."""

from __future__ import annotations

import hashlib
import hmac
import random
import time
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Protocol

from meowcore.crypto import canonicalize_jcs


class ClockPort(Protocol):
    def now_utc(self) -> datetime: ...
    def monotonic_seconds(self) -> float: ...


class RngPort(Protocol):
    def random(self) -> float: ...
    def shuffle(self, items: list[Any]) -> None: ...


class IdGeneratorPort(Protocol):
    def next_id(self, prefix: str = "mg") -> str: ...


class SystemClock:
    def now_utc(self) -> datetime:
        return datetime.now(tz=UTC)

    def monotonic_seconds(self) -> float:
        return time.monotonic()


class FrozenClock:
    def __init__(self, initial: datetime | None = None, mono: float = 0.0) -> None:
        self._now = initial or datetime(2026, 12, 18, 0, 0, 0, tzinfo=UTC)
        self._mono = mono

    def advance(self, seconds: float) -> None:
        self._mono += seconds
        self._now = datetime.fromtimestamp(self._now.timestamp() + seconds, tz=UTC)

    def now_utc(self) -> datetime:
        return self._now

    def monotonic_seconds(self) -> float:
        return self._mono


class SystemRng:
    def random(self) -> float:
        return random.random()

    def shuffle(self, items: list[Any]) -> None:
        random.shuffle(items)


class SeededRng:
    def __init__(self, seed: int = 42) -> None:
        self._rng = random.Random(seed)

    def random(self) -> float:
        return self._rng.random()

    def shuffle(self, items: list[Any]) -> None:
        self._rng.shuffle(items)


class UuidGenerator:
    def next_id(self, prefix: str = "mg") -> str:
        return f"{prefix}_{uuid.uuid4().hex[:12]}"


class SequentialIdGenerator:
    def __init__(self, namespace: str = "mg") -> None:
        self._ns = namespace
        self._seq = 0

    def next_id(self, prefix: str = "mg") -> str:
        self._seq += 1
        return f"{prefix}_{self._ns}{self._seq:06d}"


@dataclass(slots=True)
class DeterministicEnv:
    clock: ClockPort
    rng: RngPort
    id_gen: IdGeneratorPort

    @classmethod
    def live(cls) -> DeterministicEnv:
        return cls(clock=SystemClock(), rng=SystemRng(), id_gen=UuidGenerator())

    @classmethod
    def production(cls) -> DeterministicEnv:
        return cls.live()

    @classmethod
    def deterministic(cls, *, namespace: str = "mg", seed: int = 42) -> DeterministicEnv:
        return cls(
            clock=FrozenClock(),
            rng=SeededRng(seed),
            id_gen=SequentialIdGenerator(namespace=namespace),
        )


def canonical_json_bytes(obj: Any) -> bytes:
    """RFC 8785 deterministic UTF-16 canonical JSON delegated to `meowcore.crypto.canonicalize_jcs`."""
    return canonicalize_jcs(obj).encode("utf-8")


def sha256_hex(payload: Any) -> str:
    """Cross-process stable SHA-256 hex digest (NEVER use Python's salted built-in hash())."""
    if isinstance(payload, bytes):
        data = payload
    elif isinstance(payload, str):
        data = payload.encode("utf-8")
    else:
        data = canonical_json_bytes(payload)
    return hashlib.sha256(data).hexdigest()


def hmac_sha256_hex(secret: bytes, payload: bytes) -> str:
    return hmac.new(secret, payload, hashlib.sha256).hexdigest()


def safe_hmac_compare(expected_hex: str, actual_hex: str) -> bool:
    """Constant-time digest comparison preventing timing side channels."""
    return hmac.compare_digest(expected_hex.encode("utf-8"), actual_hex.encode("utf-8"))
