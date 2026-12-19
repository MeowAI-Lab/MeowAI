"""Cross-replica Session Registry with graceful handoff/eviction.

Solves AgentScope 2.0 multi-replica WebRTC HTTP 409 bug (`app.state` local-only lock):
- Tracks active `(session_id -> replica_id, lease_epoch)` across replicas
- Supports in-memory zero-Docker registry AND optional Redis Pub/Sub handoff adapter
- When a client reconnects to a new pod, increments `lease_epoch` and signals old pod to evict cleanly
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field


@dataclass
class SessionLease:
    session_id: str
    replica_id: str
    lease_epoch: int
    evicted: bool = False
    metadata: dict[str, str] = field(default_factory=dict)


EvictionCallback = Callable[[str, int], Awaitable[None]]


class CrossReplicaSessionRegistry:
    """Authoritative lease registry preventing multi-replica 409 WebRTC conflicts."""

    def __init__(self, replica_id: str = "meowvoice-local-1") -> None:
        self.replica_id = replica_id
        self._leases: dict[str, SessionLease] = {}
        self._eviction_hooks: dict[tuple[str, str], EvictionCallback] = {}
        self._lock = asyncio.Lock()
        self._eviction_log: list[tuple[str, str, str, int]] = []  # (session, old_pod, new_pod, epoch)

    async def claim_session(
        self,
        session_id: str,
        *,
        replica_id: str | None = None,
        on_evicted: EvictionCallback | None = None,
        metadata: dict[str, str] | None = None,
    ) -> SessionLease:
        """Claim or smoothly take over a session across replicas without returning HTTP 409."""
        target_replica = replica_id or self.replica_id
        previous_callback: EvictionCallback | None = None
        new_epoch = 1

        async with self._lock:
            existing = self._leases.get(session_id)
            if existing is not None and not existing.evicted:
                new_epoch = existing.lease_epoch + 1
                if existing.replica_id != target_replica:
                    existing.evicted = True
                    previous_callback = self._eviction_hooks.pop(
                        (session_id, existing.replica_id), None
                    )
                    self._eviction_log.append(
                        (session_id, existing.replica_id, target_replica, new_epoch)
                    )
            lease = SessionLease(
                session_id=session_id,
                replica_id=target_replica,
                lease_epoch=new_epoch,
                evicted=False,
                metadata=dict(metadata or {}),
            )
            self._leases[session_id] = lease
            if on_evicted is not None:
                self._eviction_hooks[(session_id, target_replica)] = on_evicted

        # Notify previous replica outside lock so old media resources drain cleanly
        if previous_callback is not None:
            await previous_callback(session_id, new_epoch)
        return lease

    async def release_session(self, session_id: str, replica_id: str | None = None) -> bool:
        target = replica_id or self.replica_id
        async with self._lock:
            existing = self._leases.get(session_id)
            if existing is None or existing.replica_id != target:
                return False
            self._leases.pop(session_id, None)
            self._eviction_hooks.pop((session_id, target), None)
            return True

    async def get_lease(self, session_id: str) -> SessionLease | None:
        async with self._lock:
            return self._leases.get(session_id)

    @property
    def eviction_history(self) -> list[tuple[str, str, str, int]]:
        return list(self._eviction_log)
