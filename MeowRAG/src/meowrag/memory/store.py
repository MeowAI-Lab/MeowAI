"""Multi-replica-compatible 4-scope bi-temporal Memory Store + Atomic Right-to-be-Forgotten.

Scopes (ADK / Ch 6):
- `session` : single conversation thread
- `user:`   : cross-session user preference (e.g. "默认使用简洁结构化中文输出")
- `app:`    : tenant-wide business preference (requires reviewed/admin write in production)
- `temp:`   : single-turn scratchpad (auto-cleared via `clear_temp_scope`)

Never relies on local `MEMORY.md` files (multi-replica safe). Supports:
- Versioned Upsert/Supersede + bi-temporal validity (`valid_from` / `valid_to`).
- Atomic physical Right-to-be-Forgotten across DB + hot cache with auditable ForgetReceipt.
"""

from __future__ import annotations

import asyncio
import json
import sqlite3
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

from meowrag.domain.context import RequestContext
from meowrag.domain.errors import TenantAccessDeniedError
from meowrag.gateway.mock_provider import _tokenize_cjk_and_words
from meowrag.memory.write_gate import MemoryWriteGate

MemoryScope = Literal["session", "user:", "app:", "temp:"]


class MemoryRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    memory_id: str = Field(default_factory=lambda: f"mem_{uuid4().hex[:12]}")
    tenant_id: str
    scope: MemoryScope
    owner_id: str
    key: str = Field(default="default")
    content: str
    version: int = Field(default=1, ge=1)
    superseded_by: str | None = None
    valid_from: datetime = Field(default_factory=lambda: datetime.now(UTC))
    valid_to: datetime | None = None
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class ForgetReceipt(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    tenant_id: str
    owner_id: str
    deleted_db_rows: int
    deleted_cache_keys: int
    executed_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


_MEMORY_DDL = """
CREATE TABLE IF NOT EXISTS user_memories (
    tenant_id     TEXT NOT NULL,
    memory_id     TEXT NOT NULL,
    scope         TEXT NOT NULL,
    owner_id      TEXT NOT NULL,
    mem_key       TEXT NOT NULL,
    content       TEXT NOT NULL,
    version       INTEGER NOT NULL,
    superseded_by TEXT,
    valid_from    TEXT NOT NULL,
    valid_to      TEXT,
    created_at    TEXT NOT NULL,
    PRIMARY KEY (tenant_id, memory_id)
);
CREATE INDEX IF NOT EXISTS idx_mem_tenant_scope_owner
    ON user_memories (tenant_id, scope, owner_id, mem_key);
"""


class PersistentMemoryStore:
    """SQLite-backed 4-scope bi-temporal memory store + hot cache mirror (PG-schema compatible)."""

    def __init__(
        self,
        db_path: str | Path = ":memory:",
        *,
        write_gate: MemoryWriteGate | None = None,
    ) -> None:
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.executescript(_MEMORY_DDL)
            self._conn.commit()
        self._write_gate = write_gate or MemoryWriteGate()
        # Hot profile cache mirror keyed by (tenant_id, scope, owner_id)
        self._hot_cache: dict[tuple[str, str, str], list[MemoryRecord]] = {}

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _invalidate_cache(self, tenant_id: str, owner_id: str) -> int:
        to_del = [k for k in self._hot_cache if k[0] == tenant_id and k[2] == owner_id]
        for k in to_del:
            del self._hot_cache[k]
        return len(to_del)

    async def upsert_memory(
        self,
        ctx: RequestContext,
        *,
        scope: MemoryScope,
        content: str,
        key: str = "default",
        owner_id: str | None = None,
        valid_from: datetime | None = None,
        valid_to: datetime | None = None,
    ) -> MemoryRecord | None:
        """Gate, PII-scrub, and upsert/supersede a memory record with bi-temporal versioning."""
        if scope == "app:" and "admin" not in ctx.acl_roles:
            raise TenantAccessDeniedError("Admin role required to write tenant-wide app: memories.")
        decision = await self._write_gate.evaluate(content, scope=scope)
        if not decision.allowed:
            return None

        resolved_owner = owner_id or (ctx.run_id if scope == "temp:" else ctx.user_id)
        now = datetime.now(UTC)
        vf = valid_from or now

        def _upsert_sync() -> MemoryRecord:
            with self._lock:
                cur = self._conn.cursor()
                try:
                    cur.execute("BEGIN IMMEDIATE")
                    prev = cur.execute(
                        """
                        SELECT memory_id, version FROM user_memories
                        WHERE tenant_id = ? AND scope = ? AND owner_id = ? AND mem_key = ?
                          AND superseded_by IS NULL
                        ORDER BY version DESC LIMIT 1
                        """,
                        (ctx.tenant_id, scope, resolved_owner, key),
                    ).fetchone()

                    next_version = (int(prev["version"]) + 1) if prev is not None else 1
                    new_rec = MemoryRecord(
                        tenant_id=ctx.tenant_id,
                        scope=scope,
                        owner_id=resolved_owner,
                        key=key,
                        content=decision.cleaned_content,
                        version=next_version,
                        valid_from=vf,
                        valid_to=valid_to,
                        created_at=now,
                    )

                    if prev is not None:
                        cur.execute(
                            """
                            UPDATE user_memories
                            SET superseded_by = ?, valid_to = COALESCE(valid_to, ?)
                            WHERE tenant_id = ? AND memory_id = ?
                            """,
                            (new_rec.memory_id, vf.isoformat(), ctx.tenant_id, prev["memory_id"]),
                        )

                    cur.execute(
                        """
                        INSERT INTO user_memories (
                            tenant_id, memory_id, scope, owner_id, mem_key, content,
                            version, superseded_by, valid_from, valid_to, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?)
                        """,
                        (
                            new_rec.tenant_id,
                            new_rec.memory_id,
                            new_rec.scope,
                            new_rec.owner_id,
                            new_rec.key,
                            new_rec.content,
                            new_rec.version,
                            new_rec.valid_from.isoformat(),
                            new_rec.valid_to.isoformat() if new_rec.valid_to else None,
                            new_rec.created_at.isoformat(),
                        ),
                    )
                    self._conn.commit()
                except Exception:
                    self._conn.rollback()
                    raise

                self._invalidate_cache(ctx.tenant_id, resolved_owner)
                return new_rec

        return await asyncio.to_thread(_upsert_sync)

    async def query_memories(
        self,
        ctx: RequestContext,
        *,
        query: str = "",
        scopes: tuple[MemoryScope, ...] = ("user:", "app:"),
        owner_id: str | None = None,
        as_of: datetime | None = None,
        limit: int = 10,
    ) -> list[MemoryRecord]:
        """Return only currently active, non-superseded, time-valid memories inside tenant scope."""
        if not scopes:
            return []
        resolved_owner = owner_id or ctx.user_id
        ref_time = (as_of or datetime.now(UTC)).isoformat()
        placeholders = ",".join("?" for _ in scopes)

        def _query_sync() -> list[sqlite3.Row]:
            with self._lock:
                return self._conn.execute(
                    f"""
                    SELECT * FROM user_memories
                    WHERE tenant_id = ?
                      AND scope IN ({placeholders})
                      AND (scope = 'app:' OR owner_id = ?)
                      AND superseded_by IS NULL
                      AND valid_from <= ?
                      AND (valid_to IS NULL OR valid_to > ?)
                    ORDER BY created_at DESC
                    """,
                    (ctx.tenant_id, *scopes, resolved_owner, ref_time, ref_time),
                ).fetchall()

        rows = await asyncio.to_thread(_query_sync)

        records = [
            MemoryRecord(
                memory_id=r["memory_id"],
                tenant_id=r["tenant_id"],
                scope=r["scope"],
                owner_id=r["owner_id"],
                key=r["mem_key"],
                content=r["content"],
                version=int(r["version"]),
                superseded_by=r["superseded_by"],
                valid_from=datetime.fromisoformat(r["valid_from"]),
                valid_to=datetime.fromisoformat(r["valid_to"]) if r["valid_to"] else None,
                created_at=datetime.fromisoformat(r["created_at"]),
            )
            for r in rows
        ]
        # Populate hot cache for user scope
        if "user:" in scopes:
            self._hot_cache[(ctx.tenant_id, "user:", resolved_owner)] = [
                m for m in records if m.scope == "user:"
            ]

        if not query.strip():
            return records[:limit]

        q_tokens = set(_tokenize_cjk_and_words(query))
        scored = []
        for rec in records:
            c_tokens = set(_tokenize_cjk_and_words(rec.content))
            overlap = len(q_tokens & c_tokens) / max(1, len(q_tokens))
            scored.append((overlap, rec))
        scored.sort(key=lambda pair: pair[0], reverse=True)
        return [r for _, r in scored[:limit]]

    async def clear_temp_scope(self, ctx: RequestContext) -> int:
        """Auto-clear ephemeral `temp:` scratchpad entries at turn end."""

        def _clear_sync() -> int:
            with self._lock:
                cur = self._conn.execute(
                    "DELETE FROM user_memories WHERE tenant_id = ? AND scope = 'temp:' AND owner_id = ?",
                    (ctx.tenant_id, ctx.run_id),
                )
                self._conn.commit()
                self._invalidate_cache(ctx.tenant_id, ctx.run_id)
                return int(cur.rowcount)

        return await asyncio.to_thread(_clear_sync)

    async def forget_owner(self, ctx: RequestContext, *, owner_id: str | None = None) -> ForgetReceipt:
        """Atomic Physical Right-to-be-Forgotten across DB + hot cache (hard delete, preserves app:)."""
        target_owner = owner_id or ctx.user_id
        if target_owner != ctx.user_id and "admin" not in ctx.acl_roles:
            raise TenantAccessDeniedError("Admin role required to forget another user's memories.")

        def _forget_sync() -> ForgetReceipt:
            with self._lock:
                cur = self._conn.execute(
                    "DELETE FROM user_memories WHERE tenant_id = ? AND owner_id = ? AND scope != 'app:'",
                    (ctx.tenant_id, target_owner),
                )
                self._conn.commit()
                cache_deleted = self._invalidate_cache(ctx.tenant_id, target_owner)
                return ForgetReceipt(
                    tenant_id=ctx.tenant_id,
                    owner_id=target_owner,
                    deleted_db_rows=int(cur.rowcount),
                    deleted_cache_keys=cache_deleted,
                )

        return await asyncio.to_thread(_forget_sync)

    def dump_audit_snapshot(self, tenant_id: str) -> str:
        with self._lock:
            rows = self._conn.execute(
                "SELECT memory_id, scope, owner_id, version, superseded_by FROM user_memories WHERE tenant_id = ?",
                (tenant_id,),
            ).fetchall()
        return json.dumps([dict(r) for r in rows], ensure_ascii=False)
