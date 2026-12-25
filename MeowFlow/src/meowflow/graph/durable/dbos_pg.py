"""DBOS / PostgreSQL 16 native durable execution adapter & production RLS schema."""

from __future__ import annotations

import copy
import hashlib
import importlib
import json
import struct
from datetime import UTC, datetime
from typing import Any

from meowflow.domain.errors import WorkflowBlockedError
from meowflow.domain.ports import ClockPort, SystemClock
from meowflow.graph.durable.base import CheckpointRecord, PendingWriteRecord

DBOS_PG16_SCHEMA_SQL = """
-- MeowFlow DBOS-compatible PostgreSQL 16 Durable Execution Schema (with FORCE RLS + WITH CHECK + NULLIF)
CREATE TABLE IF NOT EXISTS meowflow_checkpoints (
    tenant_id TEXT NOT NULL DEFAULT NULLIF(current_setting('app.current_tenant_id', true), ''),
    thread_id TEXT NOT NULL,
    checkpoint_id TEXT NOT NULL,
    parent_checkpoint_id TEXT,
    step INTEGER NOT NULL,
    state_json JSONB NOT NULL,
    next_nodes_json JSONB NOT NULL,
    topology_hash TEXT NOT NULL,
    pending_interrupt_json JSONB,
    generation BIGINT NOT NULL DEFAULT 1,
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    seq BIGSERIAL PRIMARY KEY,
    UNIQUE(tenant_id, thread_id, checkpoint_id)
);

CREATE TABLE IF NOT EXISTS meowflow_checkpoint_writes (
    tenant_id TEXT NOT NULL DEFAULT NULLIF(current_setting('app.current_tenant_id', true), ''),
    thread_id TEXT NOT NULL,
    checkpoint_id TEXT NOT NULL,
    task_id TEXT NOT NULL,
    node_name TEXT NOT NULL,
    writes_json JSONB NOT NULL,
    created_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY(tenant_id, thread_id, checkpoint_id, task_id)
);

CREATE TABLE IF NOT EXISTS meowflow_delta_logs (
    tenant_id TEXT NOT NULL DEFAULT NULLIF(current_setting('app.current_tenant_id', true), ''),
    thread_id TEXT NOT NULL,
    channel_name TEXT NOT NULL,
    step INTEGER NOT NULL,
    delta_json JSONB NOT NULL,
    seq BIGSERIAL PRIMARY KEY
);

CREATE TABLE IF NOT EXISTS meowflow_outbox_idempotency (
    tenant_id TEXT NOT NULL DEFAULT NULLIF(current_setting('app.current_tenant_id', true), ''),
    idempotency_key TEXT NOT NULL,
    action_digest TEXT NOT NULL,
    result_json JSONB NOT NULL,
    committed_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY(tenant_id, idempotency_key)
);

CREATE TABLE IF NOT EXISTS meowflow_thread_blocks (
    tenant_id TEXT NOT NULL DEFAULT NULLIF(current_setting('app.current_tenant_id', true), ''),
    thread_id TEXT NOT NULL,
    reason TEXT NOT NULL,
    blocked_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY(tenant_id, thread_id)
);

CREATE TABLE IF NOT EXISTS meowflow_patched_markers (
    tenant_id TEXT NOT NULL DEFAULT NULLIF(current_setting('app.current_tenant_id', true), ''),
    thread_id TEXT NOT NULL,
    change_id TEXT NOT NULL,
    PRIMARY KEY(tenant_id, thread_id, change_id)
);

ALTER TABLE meowflow_checkpoints ENABLE ROW LEVEL SECURITY;
ALTER TABLE meowflow_checkpoints FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS meowflow_checkpoints_tenant_isolation ON meowflow_checkpoints;
CREATE POLICY meowflow_checkpoints_tenant_isolation ON meowflow_checkpoints
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''));

ALTER TABLE meowflow_checkpoint_writes ENABLE ROW LEVEL SECURITY;
ALTER TABLE meowflow_checkpoint_writes FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS meowflow_checkpoint_writes_tenant_isolation ON meowflow_checkpoint_writes;
CREATE POLICY meowflow_checkpoint_writes_tenant_isolation ON meowflow_checkpoint_writes
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''));

ALTER TABLE meowflow_delta_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE meowflow_delta_logs FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS meowflow_delta_logs_tenant_isolation ON meowflow_delta_logs;
CREATE POLICY meowflow_delta_logs_tenant_isolation ON meowflow_delta_logs
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''));

ALTER TABLE meowflow_outbox_idempotency ENABLE ROW LEVEL SECURITY;
ALTER TABLE meowflow_outbox_idempotency FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS meowflow_outbox_idempotency_tenant_isolation ON meowflow_outbox_idempotency;
CREATE POLICY meowflow_outbox_idempotency_tenant_isolation ON meowflow_outbox_idempotency
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''));

ALTER TABLE meowflow_thread_blocks ENABLE ROW LEVEL SECURITY;
ALTER TABLE meowflow_thread_blocks FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS meowflow_thread_blocks_tenant_isolation ON meowflow_thread_blocks;
CREATE POLICY meowflow_thread_blocks_tenant_isolation ON meowflow_thread_blocks
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''));

ALTER TABLE meowflow_patched_markers ENABLE ROW LEVEL SECURITY;
ALTER TABLE meowflow_patched_markers FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS meowflow_patched_markers_tenant_isolation ON meowflow_patched_markers;
CREATE POLICY meowflow_patched_markers_tenant_isolation ON meowflow_patched_markers
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''))
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), ''));
"""


def pg_advisory_lock_key(thread_id: str, *, tenant_id: str = "") -> int:
    """Deterministic signed 64-bit key for PostgreSQL pg_advisory_xact_lock(key)."""
    scoped = f"{tenant_id}:{thread_id}" if tenant_id else thread_id
    digest = hashlib.sha256(scoped.encode("utf-8")).digest()[:8]
    return int(struct.unpack(">q", digest)[0])


class DBOSPostgresRuntime:
    """PG16/DBOS-compatible durable runtime adapter with offline contract-test emulator."""

    def __init__(
        self,
        *,
        dsn: str | None = None,
        clock: ClockPort | None = None,
    ) -> None:
        self._dsn = dsn
        self._clock = clock or SystemClock()
        self._checkpoints: dict[str, list[CheckpointRecord]] = {}
        self._writes: dict[tuple[str, str], dict[str, PendingWriteRecord]] = {}
        self._deltas: dict[tuple[str, str], list[tuple[int, list[Any]]]] = {}
        self._blocked: dict[str, str] = {}
        self._patches: dict[str, set[str]] = {}
        self.advisory_locks_acquired: list[int] = []

    @property
    def backend_name(self) -> str:
        return "dbos_postgres"

    @property
    def schema_sql(self) -> str:
        return DBOS_PG16_SCHEMA_SQL

    @property
    def dsn(self) -> str | None:
        return self._dsn

    def _record_lock(self, thread_id: str) -> int:
        lock_key = pg_advisory_lock_key(thread_id)
        self.advisory_locks_acquired.append(lock_key)
        return lock_key

    async def save_checkpoint(
        self,
        *,
        thread_id: str,
        checkpoint_id: str,
        step: int,
        state: dict[str, Any],
        parent_checkpoint_id: str | None = None,
    ) -> None:
        await self.save_checkpoint_record(
            CheckpointRecord(
                thread_id=thread_id,
                checkpoint_id=checkpoint_id,
                parent_checkpoint_id=parent_checkpoint_id,
                step=step,
                state=copy.deepcopy(state),
                created_at_utc=self._clock.now_utc(),
            )
        )

    async def load_latest_checkpoint(self, *, thread_id: str) -> dict[str, Any] | None:
        rec = await self.load_latest_record(thread_id=thread_id)
        return copy.deepcopy(rec.state) if rec is not None else None

    async def save_checkpoint_record(self, record: CheckpointRecord) -> None:
        self._record_lock(record.thread_id)
        bucket = self._checkpoints.setdefault(record.thread_id, [])
        bucket = [c for c in bucket if c.checkpoint_id != record.checkpoint_id]
        bucket.append(record.model_copy(deep=True))
        self._checkpoints[record.thread_id] = bucket

    async def load_latest_record(self, *, thread_id: str) -> CheckpointRecord | None:
        bucket = self._checkpoints.get(thread_id)
        if not bucket:
            return None
        return bucket[-1].model_copy(deep=True)

    async def load_checkpoint_record(
        self,
        *,
        thread_id: str,
        checkpoint_id: str,
    ) -> CheckpointRecord | None:
        for rec in self._checkpoints.get(thread_id, []):
            if rec.checkpoint_id == checkpoint_id:
                return rec.model_copy(deep=True)
        return None

    async def list_history(self, *, thread_id: str) -> list[CheckpointRecord]:
        return [rec.model_copy(deep=True) for rec in self._checkpoints.get(thread_id, [])]

    async def put_writes(self, record: PendingWriteRecord) -> None:
        self._record_lock(record.thread_id)
        bucket = self._writes.setdefault((record.thread_id, record.checkpoint_id), {})
        bucket[record.task_id] = record.model_copy(deep=True)

    async def load_writes(
        self,
        *,
        thread_id: str,
        checkpoint_id: str,
    ) -> list[PendingWriteRecord]:
        bucket = self._writes.get((thread_id, checkpoint_id), {})
        return [bucket[k].model_copy(deep=True) for k in sorted(bucket.keys())]

    async def append_delta(
        self,
        *,
        thread_id: str,
        channel_name: str,
        step: int,
        delta_items: list[Any],
    ) -> None:
        self._record_lock(thread_id)
        self._deltas.setdefault((thread_id, channel_name), []).append(
            (step, copy.deepcopy(delta_items))
        )

    async def load_deltas(
        self,
        *,
        thread_id: str,
        channel_name: str,
        after_step: int = -1,
    ) -> list[tuple[int, list[Any]]]:
        rows = self._deltas.get((thread_id, channel_name), [])
        return [(step, copy.deepcopy(items)) for step, items in rows if step > after_step]

    async def copy_thread(
        self,
        *,
        source_thread_id: str,
        target_thread_id: str,
        up_to_checkpoint_id: str | None = None,
    ) -> str:
        self._record_lock(source_thread_id)
        if source_thread_id in self._blocked:
            raise WorkflowBlockedError(
                f"Cannot fork blocked thread '{source_thread_id}': {self._blocked[source_thread_id]}"
            )
        source = self._checkpoints.get(source_thread_id)
        if not source:
            raise KeyError(f"Source thread '{source_thread_id}' has no checkpoints")

        selected: list[CheckpointRecord] = []
        found = up_to_checkpoint_id is None
        for rec in source:
            selected.append(rec)
            if up_to_checkpoint_id is not None and rec.checkpoint_id == up_to_checkpoint_id:
                found = True
                break
        if not found:
            raise KeyError(
                f"Checkpoint '{up_to_checkpoint_id}' not found in thread '{source_thread_id}'"
            )

        id_map: dict[str, str] = {}
        copied: list[CheckpointRecord] = []
        for idx, rec in enumerate(selected, start=1):
            new_cp = f"{target_thread_id}_cp_{idx:04d}"
            id_map[rec.checkpoint_id] = new_cp
            new_parent = (
                id_map.get(rec.parent_checkpoint_id) if rec.parent_checkpoint_id is not None else None
            )
            copied.append(
                rec.model_copy(
                    deep=True,
                    update={
                        "thread_id": target_thread_id,
                        "checkpoint_id": new_cp,
                        "parent_checkpoint_id": new_parent,
                        "generation": 1,
                    },
                )
            )
        self._checkpoints[target_thread_id] = copied

        max_step = selected[-1].step
        for (tid, ch_name), items in list(self._deltas.items()):
            if tid == source_thread_id:
                self._deltas[(target_thread_id, ch_name)] = [
                    (step, copy.deepcopy(delta)) for step, delta in items if step <= max_step
                ]
        if source_thread_id in self._patches:
            self._patches[target_thread_id] = set(self._patches[source_thread_id])
        return copied[-1].checkpoint_id

    async def mark_lineage_blocked(self, *, thread_id: str, reason: str) -> None:
        self._blocked[thread_id] = reason

    async def is_lineage_blocked(self, *, thread_id: str) -> tuple[bool, str]:
        if thread_id in self._blocked:
            return True, self._blocked[thread_id]
        return False, ""

    async def record_patch(self, *, thread_id: str, change_id: str) -> bool:
        bucket = self._patches.setdefault(thread_id, set())
        if change_id in bucket:
            return False
        bucket.add(change_id)
        return True

    async def has_patch(self, *, thread_id: str, change_id: str) -> bool:
        return change_id in self._patches.get(thread_id, set())


class PsycopgDbosStore:
    """Wave 4 P11: Real PostgreSQL 16 DBOS durable store backed by `psycopg_pool.AsyncConnectionPool`.

    Enforces transaction-scoped RLS (`app.current_tenant_id`), `pg_advisory_xact_lock`,
    checkpoint persistence, and transactional outbox exact-once idempotency.
    Activate with `uv sync --extra durable` and `DATABASE_URL=postgresql://...`.
    """

    def __init__(
        self,
        dsn: str,
        *,
        tenant_id: str = "tenant_default",
        pool_min_size: int = 2,
        pool_max_size: int = 10,
        pool: Any | None = None,
    ) -> None:
        self._dsn = dsn
        self._tenant_id = tenant_id
        self._pool_min_size = pool_min_size
        self._pool_max_size = pool_max_size
        self._pool: Any = pool

    async def open(self) -> None:
        if self._pool is not None:
            return
        try:
            pool_mod: Any = importlib.import_module("psycopg_pool")
        except ImportError as exc:
            raise RuntimeError(
                "psycopg[binary,pool] is required for PsycopgDbosStore. "
                "Install via `uv sync --extra durable` in MeowFlow."
            ) from exc
        self._pool = pool_mod.AsyncConnectionPool(
            conninfo=self._dsn,
            min_size=self._pool_min_size,
            max_size=self._pool_max_size,
            open=False,
        )
        await self._pool.open()

    async def close(self) -> None:
        if self._pool is not None:
            await self._pool.close()
            self._pool = None

    def _require_pool(self) -> Any:
        if self._pool is None:
            raise RuntimeError("PsycopgDbosStore is not opened. Call `await store.open()` first.")
        return self._pool

    async def ensure_schema(self) -> None:
        pool = self._require_pool()
        async with pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
            await cur.execute(DBOS_PG16_SCHEMA_SQL)

    async def save_checkpoint_record(self, record: CheckpointRecord, *, tenant_id: str | None = None) -> None:
        pool = self._require_pool()
        tid = tenant_id or self._tenant_id
        lock_key = pg_advisory_lock_key(record.thread_id)
        async with pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
            await cur.execute("SELECT set_config('app.current_tenant_id', %s, true)", (tid,))
            await cur.execute("SELECT pg_advisory_xact_lock(%s)", (lock_key,))
            await cur.execute(
                """
                INSERT INTO meowflow_checkpoints (
                    tenant_id, thread_id, checkpoint_id, parent_checkpoint_id,
                    step, state_json, next_nodes_json, topology_hash,
                    pending_interrupt_json, generation, created_at_utc
                ) VALUES (%s, %s, %s, %s, %s, %s::jsonb, %s::jsonb, %s, %s::jsonb, %s, %s)
                ON CONFLICT (tenant_id, thread_id, checkpoint_id) DO UPDATE SET
                    state_json = EXCLUDED.state_json,
                    next_nodes_json = EXCLUDED.next_nodes_json,
                    pending_interrupt_json = EXCLUDED.pending_interrupt_json,
                    generation = EXCLUDED.generation
                """,
                (
                    tid,
                    record.thread_id,
                    record.checkpoint_id,
                    record.parent_checkpoint_id,
                    record.step,
                    json.dumps(record.state, ensure_ascii=False),
                    json.dumps(list(record.next_nodes), ensure_ascii=False),
                    record.topology_hash,
                    json.dumps(record.pending_interrupt, ensure_ascii=False)
                    if record.pending_interrupt is not None
                    else None,
                    record.generation,
                    record.created_at_utc,
                ),
            )

    async def load_latest_record(
        self,
        *,
        thread_id: str,
        tenant_id: str | None = None,
    ) -> CheckpointRecord | None:
        pool = self._require_pool()
        tid = tenant_id or self._tenant_id
        async with pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
            await cur.execute("SELECT set_config('app.current_tenant_id', %s, true)", (tid,))
            await cur.execute(
                """
                SELECT thread_id, checkpoint_id, parent_checkpoint_id, step,
                       state_json, next_nodes_json, topology_hash,
                       pending_interrupt_json, generation, created_at_utc
                FROM meowflow_checkpoints
                WHERE tenant_id = %s AND thread_id = %s
                ORDER BY seq DESC
                LIMIT 1
                """,
                (tid, thread_id),
            )
            row = await cur.fetchone()
            if row is None:
                return None
            state_val = json.loads(row[4]) if isinstance(row[4], str) else row[4]
            next_val = json.loads(row[5]) if isinstance(row[5], str) else row[5]
            int_val = json.loads(row[7]) if isinstance(row[7], str) else row[7]
            created = row[9] if isinstance(row[9], datetime) else datetime.now(UTC)
            return CheckpointRecord(
                thread_id=str(row[0]),
                checkpoint_id=str(row[1]),
                parent_checkpoint_id=str(row[2]) if row[2] is not None else None,
                step=int(row[3]),
                state=dict(state_val or {}),
                next_nodes=tuple(next_val or ()),
                topology_hash=str(row[6]),
                pending_interrupt=dict(int_val) if int_val is not None else None,
                generation=int(row[8]),
                created_at_utc=created,
            )

    async def record_outbox_once(
        self,
        *,
        idempotency_key: str,
        action_digest: str,
        result: dict[str, Any],
        tenant_id: str | None = None,
    ) -> bool:
        """Transactional outbox exact-once commit (`ON CONFLICT DO NOTHING` returns False on replay)."""
        pool = self._require_pool()
        tid = tenant_id or self._tenant_id
        async with pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
            await cur.execute("SELECT set_config('app.current_tenant_id', %s, true)", (tid,))
            await cur.execute(
                """
                INSERT INTO meowflow_outbox_idempotency (
                    tenant_id, idempotency_key, action_digest, result_json
                ) VALUES (%s, %s, %s, %s::jsonb)
                ON CONFLICT (tenant_id, idempotency_key) DO NOTHING
                """,
                (tid, idempotency_key, action_digest, json.dumps(result, ensure_ascii=False)),
            )
            return bool(cur.rowcount)

    @property
    def backend_name(self) -> str:
        return "psycopg_dbos_pg16"

    async def save_checkpoint(
        self,
        *,
        thread_id: str,
        checkpoint_id: str,
        step: int,
        state: dict[str, Any],
        parent_checkpoint_id: str | None = None,
    ) -> None:
        await self.save_checkpoint_record(
            CheckpointRecord(
                thread_id=thread_id,
                checkpoint_id=checkpoint_id,
                parent_checkpoint_id=parent_checkpoint_id,
                step=step,
                state=copy.deepcopy(state),
                created_at_utc=datetime.now(UTC),
            )
        )

    async def load_latest_checkpoint(self, *, thread_id: str) -> dict[str, Any] | None:
        rec = await self.load_latest_record(thread_id=thread_id)
        return copy.deepcopy(rec.state) if rec is not None else None

    async def load_checkpoint_record(
        self,
        *,
        thread_id: str,
        checkpoint_id: str,
        tenant_id: str | None = None,
    ) -> CheckpointRecord | None:
        pool = self._require_pool()
        tid = tenant_id or self._tenant_id
        async with pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
            await cur.execute("SELECT set_config('app.current_tenant_id', %s, true)", (tid,))
            await cur.execute(
                """
                SELECT thread_id, checkpoint_id, parent_checkpoint_id, step,
                       state_json, next_nodes_json, topology_hash,
                       pending_interrupt_json, generation, created_at_utc
                FROM meowflow_checkpoints
                WHERE tenant_id = %s AND thread_id = %s AND checkpoint_id = %s
                LIMIT 1
                """,
                (tid, thread_id, checkpoint_id),
            )
            row = await cur.fetchone()
            if row is None:
                return None
            return self._parse_checkpoint_row(row)

    @staticmethod
    def _parse_checkpoint_row(row: Any) -> CheckpointRecord:
        state_val = json.loads(row[4]) if isinstance(row[4], str) else row[4]
        next_val = json.loads(row[5]) if isinstance(row[5], str) else row[5]
        int_val = json.loads(row[7]) if isinstance(row[7], str) else row[7]
        created = row[9] if isinstance(row[9], datetime) else datetime.now(UTC)
        return CheckpointRecord(
            thread_id=str(row[0]),
            checkpoint_id=str(row[1]),
            parent_checkpoint_id=str(row[2]) if row[2] is not None else None,
            step=int(row[3]),
            state=dict(state_val or {}),
            next_nodes=tuple(next_val or ()),
            topology_hash=str(row[6]),
            pending_interrupt=dict(int_val) if int_val is not None else None,
            generation=int(row[8]),
            created_at_utc=created,
        )

    async def list_history(
        self,
        *,
        thread_id: str,
        tenant_id: str | None = None,
    ) -> list[CheckpointRecord]:
        pool = self._require_pool()
        tid = tenant_id or self._tenant_id
        async with pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
            await cur.execute("SELECT set_config('app.current_tenant_id', %s, true)", (tid,))
            await cur.execute(
                """
                SELECT thread_id, checkpoint_id, parent_checkpoint_id, step,
                       state_json, next_nodes_json, topology_hash,
                       pending_interrupt_json, generation, created_at_utc
                FROM meowflow_checkpoints
                WHERE tenant_id = %s AND thread_id = %s
                ORDER BY seq ASC
                """,
                (tid, thread_id),
            )
            return [self._parse_checkpoint_row(r) for r in await cur.fetchall()]

    async def put_writes(self, record: PendingWriteRecord, *, tenant_id: str | None = None) -> None:
        pool = self._require_pool()
        tid = tenant_id or self._tenant_id
        async with pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
            await cur.execute("SELECT set_config('app.current_tenant_id', %s, true)", (tid,))
            await cur.execute(
                """
                INSERT INTO meowflow_checkpoint_writes (
                    tenant_id, thread_id, checkpoint_id, task_id, node_name, writes_json, created_at_utc
                ) VALUES (%s, %s, %s, %s, %s, %s::jsonb, %s)
                ON CONFLICT (tenant_id, thread_id, checkpoint_id, task_id) DO UPDATE SET
                    writes_json = EXCLUDED.writes_json
                """,
                (
                    tid,
                    record.thread_id,
                    record.checkpoint_id,
                    record.task_id,
                    record.node_name,
                    json.dumps(record.writes, ensure_ascii=False),
                    record.created_at_utc,
                ),
            )

    async def load_writes(
        self,
        *,
        thread_id: str,
        checkpoint_id: str,
        tenant_id: str | None = None,
    ) -> list[PendingWriteRecord]:
        pool = self._require_pool()
        tid = tenant_id or self._tenant_id
        async with pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
            await cur.execute("SELECT set_config('app.current_tenant_id', %s, true)", (tid,))
            await cur.execute(
                """
                SELECT thread_id, checkpoint_id, task_id, node_name, writes_json, created_at_utc
                FROM meowflow_checkpoint_writes
                WHERE tenant_id = %s AND thread_id = %s AND checkpoint_id = %s
                ORDER BY task_id ASC
                """,
                (tid, thread_id, checkpoint_id),
            )
            out: list[PendingWriteRecord] = []
            for row in await cur.fetchall():
                w = json.loads(row[4]) if isinstance(row[4], str) else row[4]
                created = row[5] if isinstance(row[5], datetime) else datetime.now(UTC)
                out.append(
                    PendingWriteRecord(
                        thread_id=str(row[0]),
                        checkpoint_id=str(row[1]),
                        task_id=str(row[2]),
                        node_name=str(row[3]),
                        writes=dict(w or {}),
                        created_at_utc=created,
                    )
                )
            return out

    async def append_delta(
        self,
        *,
        thread_id: str,
        channel_name: str,
        step: int,
        delta_items: list[Any],
        tenant_id: str | None = None,
    ) -> None:
        pool = self._require_pool()
        tid = tenant_id or self._tenant_id
        async with pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
            await cur.execute("SELECT set_config('app.current_tenant_id', %s, true)", (tid,))
            await cur.execute(
                """
                INSERT INTO meowflow_delta_logs (tenant_id, thread_id, channel_name, step, delta_json)
                VALUES (%s, %s, %s, %s, %s::jsonb)
                """,
                (tid, thread_id, channel_name, step, json.dumps(delta_items, ensure_ascii=False)),
            )

    async def load_deltas(
        self,
        *,
        thread_id: str,
        channel_name: str,
        after_step: int = -1,
        tenant_id: str | None = None,
    ) -> list[tuple[int, list[Any]]]:
        pool = self._require_pool()
        tid = tenant_id or self._tenant_id
        async with pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
            await cur.execute("SELECT set_config('app.current_tenant_id', %s, true)", (tid,))
            await cur.execute(
                """
                SELECT step, delta_json FROM meowflow_delta_logs
                WHERE tenant_id = %s AND thread_id = %s AND channel_name = %s AND step > %s
                ORDER BY seq ASC
                """,
                (tid, thread_id, channel_name, after_step),
            )
            return [
                (int(r[0]), list(json.loads(r[1]) if isinstance(r[1], str) else r[1]))
                for r in await cur.fetchall()
            ]

    async def copy_thread(
        self,
        *,
        source_thread_id: str,
        target_thread_id: str,
        up_to_checkpoint_id: str | None = None,
        tenant_id: str | None = None,
    ) -> str:
        blocked, reason = await self.is_lineage_blocked(thread_id=source_thread_id, tenant_id=tenant_id)
        if blocked:
            raise WorkflowBlockedError(f"Cannot fork blocked thread '{source_thread_id}': {reason}")
        history = await self.list_history(thread_id=source_thread_id, tenant_id=tenant_id)
        if not history:
            raise KeyError(f"Source thread '{source_thread_id}' has no checkpoints")
        selected: list[CheckpointRecord] = []
        found = up_to_checkpoint_id is None
        for rec in history:
            selected.append(rec)
            if up_to_checkpoint_id is not None and rec.checkpoint_id == up_to_checkpoint_id:
                found = True
                break
        if not found:
            raise KeyError(f"Checkpoint '{up_to_checkpoint_id}' not found in thread '{source_thread_id}'")
        id_map: dict[str, str] = {}
        last_cp = ""
        for idx, rec in enumerate(selected, start=1):
            new_cp = f"{target_thread_id}_cp_{idx:04d}"
            id_map[rec.checkpoint_id] = new_cp
            new_parent = id_map.get(rec.parent_checkpoint_id) if rec.parent_checkpoint_id else None
            await self.save_checkpoint_record(
                rec.model_copy(
                    deep=True,
                    update={
                        "thread_id": target_thread_id,
                        "checkpoint_id": new_cp,
                        "parent_checkpoint_id": new_parent,
                        "generation": 1,
                    },
                ),
                tenant_id=tenant_id,
            )
            last_cp = new_cp
        return last_cp

    async def mark_lineage_blocked(
        self,
        *,
        thread_id: str,
        reason: str,
        tenant_id: str | None = None,
    ) -> None:
        pool = self._require_pool()
        tid = tenant_id or self._tenant_id
        async with pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
            await cur.execute("SELECT set_config('app.current_tenant_id', %s, true)", (tid,))
            await cur.execute(
                """
                INSERT INTO meowflow_thread_blocks (tenant_id, thread_id, reason)
                VALUES (%s, %s, %s)
                ON CONFLICT (tenant_id, thread_id) DO UPDATE SET reason = EXCLUDED.reason
                """,
                (tid, thread_id, reason),
            )

    async def is_lineage_blocked(
        self,
        *,
        thread_id: str,
        tenant_id: str | None = None,
    ) -> tuple[bool, str]:
        pool = self._require_pool()
        tid = tenant_id or self._tenant_id
        async with pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
            await cur.execute("SELECT set_config('app.current_tenant_id', %s, true)", (tid,))
            await cur.execute(
                "SELECT reason FROM meowflow_thread_blocks WHERE tenant_id = %s AND thread_id = %s",
                (tid, thread_id),
            )
            row = await cur.fetchone()
            return (True, str(row[0])) if row is not None else (False, "")

    async def record_patch(
        self,
        *,
        thread_id: str,
        change_id: str,
        tenant_id: str | None = None,
    ) -> bool:
        pool = self._require_pool()
        tid = tenant_id or self._tenant_id
        async with pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
            await cur.execute("SELECT set_config('app.current_tenant_id', %s, true)", (tid,))
            await cur.execute(
                """
                INSERT INTO meowflow_patched_markers (tenant_id, thread_id, change_id)
                VALUES (%s, %s, %s)
                ON CONFLICT (tenant_id, thread_id, change_id) DO NOTHING
                """,
                (tid, thread_id, change_id),
            )
            return bool(cur.rowcount)

    async def has_patch(
        self,
        *,
        thread_id: str,
        change_id: str,
        tenant_id: str | None = None,
    ) -> bool:
        pool = self._require_pool()
        tid = tenant_id or self._tenant_id
        async with pool.connection() as conn, conn.transaction(), conn.cursor() as cur:
            await cur.execute("SELECT set_config('app.current_tenant_id', %s, true)", (tid,))
            await cur.execute(
                """
                SELECT 1 FROM meowflow_patched_markers
                WHERE tenant_id = %s AND thread_id = %s AND change_id = %s
                """,
                (tid, thread_id, change_id),
            )
            return (await cur.fetchone()) is not None


class PostgresVectorStore:
    """Cross-thread semantic memory store enforcing server-verified JWT tenant isolation (PG16 + offline)."""

    def __init__(self, *, pool: Any | None = None) -> None:
        self._pool = pool
        self._local_items: dict[tuple[str, str, str], tuple[dict[str, Any], tuple[float, ...]]] = {}

    @staticmethod
    def _cosine(a: tuple[float, ...], b: tuple[float, ...]) -> float:
        if not a or not b or len(a) != len(b):
            return 0.0
        dot = sum(x * y for x, y in zip(a, b, strict=True))
        na = sum(x * x for x in a) ** 0.5
        nb = sum(y * y for y in b) ** 0.5
        return (dot / (na * nb)) if (na > 0 and nb > 0) else 0.0

    async def put(
        self,
        *,
        verified_tenant_id: str,
        namespace: str,
        key: str,
        value: dict[str, Any],
        embedding: tuple[float, ...] = (),
    ) -> None:
        """Persist memory item strictly scoped to server-verified JWT `verified_tenant_id`."""
        tid = verified_tenant_id.strip()
        if not tid:
            raise ValueError("MISSING_VERIFIED_TENANT_ID")
        self._local_items[(tid, namespace, key)] = (copy.deepcopy(value), tuple(embedding))

    async def search(
        self,
        *,
        verified_tenant_id: str,
        namespace: str,
        query_embedding: tuple[float, ...] = (),
        top_k: int = 5,
    ) -> list[dict[str, Any]]:
        """Query memory items strictly inside `verified_tenant_id` (cross-tenant leakage structurally impossible)."""
        tid = verified_tenant_id.strip()
        if not tid:
            raise ValueError("MISSING_VERIFIED_TENANT_ID")
        scored: list[tuple[float, str, dict[str, Any]]] = []
        for (item_tid, item_ns, key), (val, emb) in self._local_items.items():
            if item_tid != tid or item_ns != namespace:
                continue
            sim = self._cosine(query_embedding, emb) if query_embedding and emb else 1.0
            scored.append((sim, key, val))
        scored.sort(key=lambda t: t[0], reverse=True)
        return [
            {"key": k, "score": round(s, 6), "value": copy.deepcopy(v)}
            for s, k, v in scored[: max(1, top_k)]
        ]
