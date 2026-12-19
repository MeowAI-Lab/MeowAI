"""Crash-safe concurrency locking & serial commit coordination (QMD BEGIN EXCLUSIVE + OpenClaw + LLMWiki)."""

from __future__ import annotations

import asyncio
import sqlite3
from collections.abc import Awaitable, Callable, Sequence
from pathlib import Path
from typing import Any

from meowwiki.domain.errors import MeowWikiError


class SidecarLockBusyError(MeowWikiError):
    code = "WIKI_LOCK_BUSY"

    def __init__(self, lock_db: Path) -> None:
        super().__init__(f"Sidecar exclusive lock busy: {lock_db}")


class SidecarExclusiveLock:
    """QMD-inspired SQLite `BEGIN EXCLUSIVE` crash-safe lock.

    OS/kernel releases the lock automatically if the owning process crashes;
    CRITICAL INVARIANT: NEVER `unlink()` the lock DB file (prevents POSIX inode race!).
    """

    def __init__(self, lock_db_path: Path, *, busy_timeout_ms: int = 50) -> None:
        self.lock_db_path = lock_db_path.resolve()
        self.lock_db_path.parent.mkdir(parents=True, exist_ok=True)
        self._busy_timeout_ms = max(0, busy_timeout_ms)
        self._conn: sqlite3.Connection | None = None

    def acquire(self) -> None:
        conn = sqlite3.connect(
            str(self.lock_db_path),
            timeout=self._busy_timeout_ms / 1000.0,
            isolation_level=None,
        )
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("BEGIN EXCLUSIVE")
        except sqlite3.OperationalError as exc:
            conn.close()
            raise SidecarLockBusyError(self.lock_db_path) from exc
        self._conn = conn

    def release(self) -> None:
        if self._conn is not None:
            try:
                self._conn.execute("COMMIT")
            except sqlite3.Error:
                self._conn.rollback()
            finally:
                self._conn.close()
                self._conn = None

    def __enter__(self) -> SidecarExclusiveLock:
        self.acquire()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.release()


class CanonicalVaultMutationCoordinator:
    """OpenClaw-inspired canonical-path keyed async mutation queue preventing concurrent Vault races."""

    def __init__(self) -> None:
        self._locks: dict[str, asyncio.Lock] = {}

    def _lock_for(self, vault_root: Path) -> asyncio.Lock:
        canonical = str(vault_root.resolve())
        lock = self._locks.get(canonical)
        if lock is None:
            lock = asyncio.Lock()
            self._locks[canonical] = lock
        return lock

    async def run_serialized(
        self,
        vault_root: Path,
        fn: Callable[[], Awaitable[Any]],
    ) -> Any:
        async with self._lock_for(vault_root):
            return await fn()


class IngestCommitCoordinator:
    """LLMWiki pattern: concurrent I/O & LLM prepare + strict task-start-order serial commit to index.md/log.md."""

    def __init__(self, *, max_prepare_concurrency: int = 6) -> None:
        self._max = max(1, max_prepare_concurrency)
        self.commit_history: list[str] = []

    async def run_batch_ingest(
        self,
        *,
        source_ids: Sequence[str],
        prepare_fn: Callable[[str], Awaitable[dict[str, Any]]],
        commit_fn: Callable[[str, dict[str, Any]], Awaitable[dict[str, Any]]],
    ) -> list[dict[str, Any]]:
        sem = asyncio.Semaphore(self._max)

        async def _prep(sid: str) -> tuple[str, dict[str, Any]]:
            async with sem:
                return sid, await prepare_fn(sid)

        # Phase 1: Concurrent prepare (preserving original task-start order in gather output!)
        prepared = await asyncio.gather(*[_prep(sid) for sid in source_ids])

        # Phase 2: Strict task-start-order serial commit (zero index.md / log.md merge conflicts!)
        committed: list[dict[str, Any]] = []
        for sid, draft in prepared:
            res = await commit_fn(sid, draft)
            self.commit_history.append(sid)
            committed.append(res)
        return committed
