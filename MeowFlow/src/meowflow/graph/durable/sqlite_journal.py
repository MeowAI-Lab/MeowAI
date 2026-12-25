"""Zero-Docker SQLite WAL Checkpointer + Cross-Process SHA-256 WorkflowJournal."""

from __future__ import annotations

import asyncio
import fcntl
import json
import os
import sqlite3
import threading
from datetime import datetime
from pathlib import Path
from typing import Any

from meowcore.journal import WorkflowJournal as _CoreWorkflowJournal
from meowcore.security import resolve_contained_path

from meowflow.domain.errors import WorkflowBlockedError
from meowflow.domain.ports import ClockPort, SystemClock, canonical_json_bytes
from meowflow.graph.durable.base import CheckpointRecord, PendingWriteRecord

_SQLITE_SCHEMA = """
CREATE TABLE IF NOT EXISTS checkpoints (
    thread_id TEXT NOT NULL,
    checkpoint_id TEXT NOT NULL,
    parent_checkpoint_id TEXT,
    step INTEGER NOT NULL,
    state_json TEXT NOT NULL,
    next_nodes_json TEXT NOT NULL,
    topology_hash TEXT NOT NULL,
    pending_interrupt_json TEXT,
    generation INTEGER NOT NULL,
    created_at_utc TEXT NOT NULL,
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    UNIQUE(thread_id, checkpoint_id)
);

CREATE TABLE IF NOT EXISTS checkpoint_writes (
    thread_id TEXT NOT NULL,
    checkpoint_id TEXT NOT NULL,
    task_id TEXT NOT NULL,
    node_name TEXT NOT NULL,
    writes_json TEXT NOT NULL,
    created_at_utc TEXT NOT NULL,
    PRIMARY KEY(thread_id, checkpoint_id, task_id)
);

CREATE TABLE IF NOT EXISTS delta_logs (
    thread_id TEXT NOT NULL,
    channel_name TEXT NOT NULL,
    step INTEGER NOT NULL,
    delta_json TEXT NOT NULL,
    seq INTEGER PRIMARY KEY AUTOINCREMENT
);

CREATE TABLE IF NOT EXISTS thread_blocks (
    thread_id TEXT PRIMARY KEY,
    reason TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS patched_markers (
    thread_id TEXT NOT NULL,
    change_id TEXT NOT NULL,
    PRIMARY KEY(thread_id, change_id)
);
"""


class SQLiteCheckpointer:
    """Persistent zero-Docker SQLite WAL checkpointer implementing DurableExecutionBackend."""

    def __init__(
        self,
        db_path: str | Path = ":memory:",
        *,
        clock: ClockPort | None = None,
    ) -> None:
        self._db_path = str(db_path)
        self._clock = clock or SystemClock()
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self._db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA busy_timeout=5000;")
            if self._db_path != ":memory:":
                self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.executescript(_SQLITE_SCHEMA)
            self._conn.commit()

    @property
    def backend_name(self) -> str:
        return "sqlite_checkpointer"

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _row_to_record(self, row: sqlite3.Row) -> CheckpointRecord:
        pending_raw = row["pending_interrupt_json"]
        return CheckpointRecord(
            thread_id=str(row["thread_id"]),
            checkpoint_id=str(row["checkpoint_id"]),
            parent_checkpoint_id=(
                str(row["parent_checkpoint_id"]) if row["parent_checkpoint_id"] is not None else None
            ),
            step=int(row["step"]),
            state=json.loads(str(row["state_json"])),
            next_nodes=tuple(json.loads(str(row["next_nodes_json"]))),
            topology_hash=str(row["topology_hash"]),
            pending_interrupt=json.loads(str(pending_raw)) if pending_raw is not None else None,
            generation=int(row["generation"]),
            created_at_utc=datetime.fromisoformat(str(row["created_at_utc"])),
        )

    def _save_record_sync(self, record: CheckpointRecord) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO checkpoints (
                    thread_id, checkpoint_id, parent_checkpoint_id, step,
                    state_json, next_nodes_json, topology_hash,
                    pending_interrupt_json, generation, created_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.thread_id,
                    record.checkpoint_id,
                    record.parent_checkpoint_id,
                    record.step,
                    canonical_json_bytes(record.state).decode("utf-8"),
                    canonical_json_bytes(list(record.next_nodes)).decode("utf-8"),
                    record.topology_hash,
                    (
                        canonical_json_bytes(record.pending_interrupt).decode("utf-8")
                        if record.pending_interrupt is not None
                        else None
                    ),
                    record.generation,
                    record.created_at_utc.isoformat(),
                ),
            )
            self._conn.commit()

    async def save_checkpoint(
        self,
        *,
        thread_id: str,
        checkpoint_id: str,
        step: int,
        state: dict[str, Any],
        parent_checkpoint_id: str | None = None,
    ) -> None:
        record = CheckpointRecord(
            thread_id=thread_id,
            checkpoint_id=checkpoint_id,
            parent_checkpoint_id=parent_checkpoint_id,
            step=step,
            state=state,
            created_at_utc=self._clock.now_utc(),
        )
        await self.save_checkpoint_record(record)

    async def load_latest_checkpoint(self, *, thread_id: str) -> dict[str, Any] | None:
        record = await self.load_latest_record(thread_id=thread_id)
        return dict(record.state) if record is not None else None

    async def save_checkpoint_record(self, record: CheckpointRecord) -> None:
        await asyncio.to_thread(self._save_record_sync, record)

    def _load_latest_sync(self, thread_id: str) -> CheckpointRecord | None:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT * FROM checkpoints
                WHERE thread_id = ?
                ORDER BY seq DESC
                LIMIT 1
                """,
                (thread_id,),
            ).fetchone()
            return self._row_to_record(row) if row is not None else None

    async def load_latest_record(self, *, thread_id: str) -> CheckpointRecord | None:
        return await asyncio.to_thread(self._load_latest_sync, thread_id)

    def _load_by_id_sync(self, thread_id: str, checkpoint_id: str) -> CheckpointRecord | None:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT * FROM checkpoints
                WHERE thread_id = ? AND checkpoint_id = ?
                LIMIT 1
                """,
                (thread_id, checkpoint_id),
            ).fetchone()
            return self._row_to_record(row) if row is not None else None

    async def load_checkpoint_record(
        self,
        *,
        thread_id: str,
        checkpoint_id: str,
    ) -> CheckpointRecord | None:
        return await asyncio.to_thread(self._load_by_id_sync, thread_id, checkpoint_id)

    def _list_history_sync(self, thread_id: str) -> list[CheckpointRecord]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM checkpoints
                WHERE thread_id = ?
                ORDER BY seq ASC
                """,
                (thread_id,),
            ).fetchall()
            return [self._row_to_record(row) for row in rows]

    async def list_history(self, *, thread_id: str) -> list[CheckpointRecord]:
        return await asyncio.to_thread(self._list_history_sync, thread_id)

    def _put_writes_sync(self, record: PendingWriteRecord) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO checkpoint_writes (
                    thread_id, checkpoint_id, task_id, node_name, writes_json, created_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    record.thread_id,
                    record.checkpoint_id,
                    record.task_id,
                    record.node_name,
                    canonical_json_bytes(record.writes).decode("utf-8"),
                    record.created_at_utc.isoformat(),
                ),
            )
            self._conn.commit()

    async def put_writes(self, record: PendingWriteRecord) -> None:
        await asyncio.to_thread(self._put_writes_sync, record)

    def _load_writes_sync(self, thread_id: str, checkpoint_id: str) -> list[PendingWriteRecord]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM checkpoint_writes
                WHERE thread_id = ? AND checkpoint_id = ?
                ORDER BY task_id ASC
                """,
                (thread_id, checkpoint_id),
            ).fetchall()
            return [
                PendingWriteRecord(
                    thread_id=str(r["thread_id"]),
                    checkpoint_id=str(r["checkpoint_id"]),
                    task_id=str(r["task_id"]),
                    node_name=str(r["node_name"]),
                    writes=json.loads(str(r["writes_json"])),
                    created_at_utc=datetime.fromisoformat(str(r["created_at_utc"])),
                )
                for r in rows
            ]

    async def load_writes(
        self,
        *,
        thread_id: str,
        checkpoint_id: str,
    ) -> list[PendingWriteRecord]:
        return await asyncio.to_thread(self._load_writes_sync, thread_id, checkpoint_id)

    def _append_delta_sync(
        self,
        thread_id: str,
        channel_name: str,
        step: int,
        delta_items: list[Any],
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO delta_logs (thread_id, channel_name, step, delta_json)
                VALUES (?, ?, ?, ?)
                """,
                (
                    thread_id,
                    channel_name,
                    step,
                    canonical_json_bytes(delta_items).decode("utf-8"),
                ),
            )
            self._conn.commit()

    async def append_delta(
        self,
        *,
        thread_id: str,
        channel_name: str,
        step: int,
        delta_items: list[Any],
    ) -> None:
        await asyncio.to_thread(self._append_delta_sync, thread_id, channel_name, step, delta_items)

    def _load_deltas_sync(
        self,
        thread_id: str,
        channel_name: str,
        after_step: int,
    ) -> list[tuple[int, list[Any]]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT step, delta_json FROM delta_logs
                WHERE thread_id = ? AND channel_name = ? AND step > ?
                ORDER BY seq ASC
                """,
                (thread_id, channel_name, after_step),
            ).fetchall()
            return [(int(r["step"]), json.loads(str(r["delta_json"]))) for r in rows]

    async def load_deltas(
        self,
        *,
        thread_id: str,
        channel_name: str,
        after_step: int = -1,
    ) -> list[tuple[int, list[Any]]]:
        return await asyncio.to_thread(self._load_deltas_sync, thread_id, channel_name, after_step)

    def _copy_thread_sync(
        self,
        source_thread_id: str,
        target_thread_id: str,
        up_to_checkpoint_id: str | None,
    ) -> str:
        with self._lock:
            blocked = self._conn.execute(
                "SELECT reason FROM thread_blocks WHERE thread_id = ?",
                (source_thread_id,),
            ).fetchone()
            if blocked is not None:
                raise WorkflowBlockedError(
                    f"Cannot fork blocked thread '{source_thread_id}': {blocked['reason']}"
                )
            rows = self._conn.execute(
                "SELECT * FROM checkpoints WHERE thread_id = ? ORDER BY seq ASC",
                (source_thread_id,),
            ).fetchall()
            if not rows:
                raise KeyError(f"Source thread '{source_thread_id}' has no checkpoints")

            copied_rows: list[sqlite3.Row] = []
            found_target = up_to_checkpoint_id is None
            for row in rows:
                copied_rows.append(row)
                if up_to_checkpoint_id is not None and str(row["checkpoint_id"]) == up_to_checkpoint_id:
                    found_target = True
                    break
            if not found_target:
                raise KeyError(
                    f"Checkpoint '{up_to_checkpoint_id}' not found in thread '{source_thread_id}'"
                )

            id_map: dict[str, str] = {}
            last_new_cp = ""
            for idx, row in enumerate(copied_rows, start=1):
                old_cp = str(row["checkpoint_id"])
                new_cp = f"{target_thread_id}_cp_{idx:04d}"
                id_map[old_cp] = new_cp
                old_parent = row["parent_checkpoint_id"]
                new_parent = id_map.get(str(old_parent)) if old_parent is not None else None
                self._conn.execute(
                    """
                    INSERT INTO checkpoints (
                        thread_id, checkpoint_id, parent_checkpoint_id, step,
                        state_json, next_nodes_json, topology_hash,
                        pending_interrupt_json, generation, created_at_utc
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        target_thread_id,
                        new_cp,
                        new_parent,
                        int(row["step"]),
                        str(row["state_json"]),
                        str(row["next_nodes_json"]),
                        str(row["topology_hash"]),
                        row["pending_interrupt_json"],
                        1,
                        str(row["created_at_utc"]),
                    ),
                )
                last_new_cp = new_cp

            max_step = int(copied_rows[-1]["step"])
            delta_rows = self._conn.execute(
                """
                SELECT channel_name, step, delta_json FROM delta_logs
                WHERE thread_id = ? AND step <= ?
                ORDER BY seq ASC
                """,
                (source_thread_id, max_step),
            ).fetchall()
            for dr in delta_rows:
                self._conn.execute(
                    """
                    INSERT INTO delta_logs (thread_id, channel_name, step, delta_json)
                    VALUES (?, ?, ?, ?)
                    """,
                    (target_thread_id, str(dr["channel_name"]), int(dr["step"]), str(dr["delta_json"])),
                )
            patch_rows = self._conn.execute(
                "SELECT change_id FROM patched_markers WHERE thread_id = ?",
                (source_thread_id,),
            ).fetchall()
            for pr in patch_rows:
                self._conn.execute(
                    "INSERT OR IGNORE INTO patched_markers (thread_id, change_id) VALUES (?, ?)",
                    (target_thread_id, str(pr["change_id"])),
                )
            self._conn.commit()
            return last_new_cp

    async def copy_thread(
        self,
        *,
        source_thread_id: str,
        target_thread_id: str,
        up_to_checkpoint_id: str | None = None,
    ) -> str:
        return await asyncio.to_thread(
            self._copy_thread_sync,
            source_thread_id,
            target_thread_id,
            up_to_checkpoint_id,
        )

    def _mark_blocked_sync(self, thread_id: str, reason: str) -> None:
        with self._lock:
            self._conn.execute(
                "INSERT OR REPLACE INTO thread_blocks (thread_id, reason) VALUES (?, ?)",
                (thread_id, reason),
            )
            self._conn.commit()

    async def mark_lineage_blocked(self, *, thread_id: str, reason: str) -> None:
        await asyncio.to_thread(self._mark_blocked_sync, thread_id, reason)

    def _is_blocked_sync(self, thread_id: str) -> tuple[bool, str]:
        with self._lock:
            row = self._conn.execute(
                "SELECT reason FROM thread_blocks WHERE thread_id = ?",
                (thread_id,),
            ).fetchone()
            return (True, str(row["reason"])) if row is not None else (False, "")

    async def is_lineage_blocked(self, *, thread_id: str) -> tuple[bool, str]:
        return await asyncio.to_thread(self._is_blocked_sync, thread_id)

    def _record_patch_sync(self, thread_id: str, change_id: str) -> bool:
        with self._lock:
            cur = self._conn.execute(
                "INSERT OR IGNORE INTO patched_markers (thread_id, change_id) VALUES (?, ?)",
                (thread_id, change_id),
            )
            self._conn.commit()
            return cur.rowcount > 0

    async def record_patch(self, *, thread_id: str, change_id: str) -> bool:
        return await asyncio.to_thread(self._record_patch_sync, thread_id, change_id)

    def _has_patch_sync(self, thread_id: str, change_id: str) -> bool:
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM patched_markers WHERE thread_id = ? AND change_id = ?",
                (thread_id, change_id),
            ).fetchone()
            return row is not None

    async def has_patch(self, *, thread_id: str, change_id: str) -> bool:
        return await asyncio.to_thread(self._has_patch_sync, thread_id, change_id)


def journal_entry_key(*, kind: str, label: str, payload: Any) -> str:
    """Cross-process deterministic SHA-256 journal key delegated to `meowcore.journal.WorkflowJournal`."""
    return _CoreWorkflowJournal.semantic_key(f"{kind}:{label}", payload)


class WorkflowJournal:
    """Cross-process crash-safe append-only journal delegating JSONL storage to `meowcore.journal`."""

    def __init__(self, journal_dir: Path, run_id: str) -> None:
        import re as _re

        if not isinstance(run_id, str) or not _re.match(r"^[A-Za-z0-9._-]{1,128}$", run_id) or ".." in run_id:
            raise ValueError(f"Invalid run_id '{run_id}' for WorkflowJournal.")
        self._dir = journal_dir.resolve()
        self._run_id = run_id
        self._dir.mkdir(parents=True, exist_ok=True)
        self._lock_path = resolve_contained_path(self._dir, f"{run_id}.lock")
        self._journal_path = resolve_contained_path(self._dir, f"{run_id}.journal.jsonl")
        self._snapshot_path = resolve_contained_path(self._dir, f"{run_id}.snapshot.json")
        self._core = _CoreWorkflowJournal(self._dir, filename=f"{run_id}.journal.jsonl")
        self._lock_fd: int | None = None

    def acquire_exclusive_lock(self) -> None:
        """Prevent concurrent resume of the same run via O_CREAT|O_EXCL + non-blocking flock."""
        if self._lock_fd is not None:
            return
        try:
            fd = os.open(
                str(self._lock_path),
                os.O_CREAT | os.O_EXCL | os.O_RDWR,
                0o600,
            )
        except FileExistsError:
            fd = os.open(str(self._lock_path), os.O_RDWR, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            os.close(fd)
            raise WorkflowBlockedError(
                f"Concurrent resume blocked: WorkflowJournal lock held for '{self._run_id}'"
            ) from exc
        self._lock_fd = fd

    def release_exclusive_lock(self) -> None:
        if self._lock_fd is not None:
            try:
                fcntl.flock(self._lock_fd, fcntl.LOCK_UN)
            finally:
                os.close(self._lock_fd)
                self._lock_fd = None

    def __enter__(self) -> WorkflowJournal:
        self.acquire_exclusive_lock()
        return self

    def __exit__(self, *_: object) -> None:
        self.release_exclusive_lock()

    def append_result(self, *, key: str, result: Any) -> None:
        self._core.append(key, {"result": result})

    def load_entries(self) -> dict[str, Any]:
        if not self._journal_path.exists():
            return {}
        entries: dict[str, Any] = {}
        for k, v in self._core.load_all().items():
            entries[k] = v.get("result") if isinstance(v, dict) and "result" in v else v
        if entries:
            return entries
        lines = self._journal_path.read_text(encoding="utf-8").splitlines()
        for idx, line in enumerate(lines):
            if not line.strip():
                continue
            try:
                item = json.loads(line)
                if "key" in item and "result" in item:
                    entries[str(item["key"])] = item["result"]
            except (json.JSONDecodeError, KeyError, TypeError):
                if idx == len(lines) - 1:
                    break
                raise
        return entries

    def write_atomic_snapshot(self, state: dict[str, Any]) -> None:
        tmp_path = self._dir / f"{self._run_id}.snapshot.tmp.{os.getpid()}"
        payload = canonical_json_bytes(state).decode("utf-8")
        with tmp_path.open("w", encoding="utf-8") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, self._snapshot_path)

    def read_snapshot(self) -> dict[str, Any] | None:
        if not self._snapshot_path.exists():
            return None
        return dict(json.loads(self._snapshot_path.read_text(encoding="utf-8")))
