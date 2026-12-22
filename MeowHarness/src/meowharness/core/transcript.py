"""Immutable Event-Sourced Transcript Store (session.vN.jsonl + SQLite FTS5 + fork + rewind + orphan repair)."""

from __future__ import annotations

import json
import re
import sqlite3
import threading
from datetime import datetime
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

from meowharness.domain.errors import ToolResultEnvelope
from meowharness.domain.models import Message, ToolResult
from meowharness.domain.ports import DeterministicEnv, canonical_json_bytes


class TranscriptEntry(BaseModel):
    """Immutable append-only record ('Model-visible means logged')."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    schema_version: int = 1
    entry_id: str
    parent_uuid: str | None = None
    session_id: str
    tenant_id: str
    kind: Literal["message", "progress", "compact_boundary", "rewind_marker"] = "message"
    timestamp_utc: datetime
    message: Message | None = None
    metadata: dict[str, Any] = {}


class EventSourcedTranscriptStore:
    """Append-only versioned JSONL + SQLite FTS5 BM25 store with lossless fork & orphan tool repair."""

    def __init__(
        self,
        store_dir: Path,
        *,
        env: DeterministicEnv | None = None,
    ) -> None:
        self._dir = store_dir.resolve()
        self._dir.mkdir(parents=True, exist_ok=True)
        self._env = env or DeterministicEnv.deterministic(namespace="tr")
        self._lock = threading.Lock()
        self._db = sqlite3.connect(str(self._dir / "sessions_fts.sqlite3"), check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        with self._lock:
            self._db.execute("PRAGMA busy_timeout=5000;")
            self._db.execute("PRAGMA journal_mode=WAL;")
            self._db.executescript(
                """
                CREATE VIRTUAL TABLE IF NOT EXISTS session_messages_fts USING fts5(
                    tenant_id UNINDEXED,
                    session_id UNINDEXED,
                    entry_id UNINDEXED,
                    role UNINDEXED,
                    content
                );
                CREATE TABLE IF NOT EXISTS session_tombstones (
                    tenant_id TEXT NOT NULL,
                    session_id TEXT NOT NULL,
                    PRIMARY KEY(tenant_id, session_id)
                );
                """
            )
            self._db.commit()

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def _jsonl_path(self, session_id: str) -> Path:
        if not re.fullmatch(r"[A-Za-z0-9._-]+", session_id) or ".." in session_id:
            raise ValueError(f"Invalid session_id '{session_id}': path traversal blocked.")
        cand = (self._dir / f"{session_id}.v1.jsonl").resolve()
        if not cand.is_relative_to(self._dir):
            raise ValueError(f"Session path escapes transcript store: '{session_id}'")
        return cand

    def append(
        self,
        *,
        session_id: str,
        tenant_id: str,
        message: Message | None = None,
        kind: Literal["message", "progress", "compact_boundary", "rewind_marker"] = "message",
        parent_uuid: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> TranscriptEntry:
        entry = TranscriptEntry(
            entry_id=self._env.id_gen.next_id("ent"),
            parent_uuid=parent_uuid,
            session_id=session_id,
            tenant_id=tenant_id,
            kind=kind,
            timestamp_utc=self._env.clock.now_utc(),
            message=message,
            metadata=dict(metadata or {}),
        )
        line = canonical_json_bytes(entry.model_dump(mode="json")).decode("utf-8") + "\n"
        with self._lock:
            with self._jsonl_path(session_id).open("a", encoding="utf-8") as fh:
                fh.write(line)
                fh.flush()
            if message is not None and message.content:
                self._db.execute(
                    "INSERT INTO session_messages_fts (tenant_id, session_id, entry_id, role, content) VALUES (?, ?, ?, ?, ?)",
                    (tenant_id, session_id, entry.entry_id, message.role, message.content),
                )
                self._db.commit()
        return entry

    def load_entries(self, session_id: str) -> list[TranscriptEntry]:
        path = self._jsonl_path(session_id)
        if not path.exists():
            return []
        entries: list[TranscriptEntry] = []
        for raw_line in path.read_text(encoding="utf-8").splitlines():
            if raw_line.strip():
                entries.append(TranscriptEntry.model_validate(json.loads(raw_line)))
        return entries

    def derive_messages(self, session_id: str) -> list[Message]:
        """Pure projection deriving live model messages, honoring compact_boundary & rewind_marker & repairing orphan tool_calls."""
        entries = self.load_entries(session_id)
        if not entries:
            return []

        # Respect latest rewind_marker (keep messages up to rewind_target + any entries appended AFTER the rewind_marker)
        rewind_idx: int | None = None
        rewind_target: str | None = None
        for idx in range(len(entries) - 1, -1, -1):
            if entries[idx].kind == "rewind_marker":
                rewind_idx = idx
                rewind_target = str(entries[idx].metadata.get("up_to_message_id", ""))
                break

        effective_entries: list[TranscriptEntry] = []
        if rewind_idx is not None and rewind_target:
            for ent in entries[:rewind_idx]:
                if ent.kind in ("progress", "rewind_marker"):
                    continue
                effective_entries.append(ent)
                if ent.message is not None and ent.message.message_id == rewind_target:
                    break
            for ent in entries[rewind_idx + 1 :]:
                if ent.kind not in ("progress", "rewind_marker"):
                    effective_entries.append(ent)
        else:
            effective_entries = [e for e in entries if e.kind not in ("progress", "rewind_marker")]

        # Honor latest compact_boundary while keeping pinned/system messages before it
        last_compact_idx = max(
            (i for i, e in enumerate(effective_entries) if e.kind == "compact_boundary"),
            default=None,
        )
        raw_msgs: list[Message] = []
        if last_compact_idx is not None:
            for ent in effective_entries[:last_compact_idx]:
                if ent.message is not None and (ent.message.role in ("system", "developer") or ent.message.pinned):
                    raw_msgs.append(ent.message)
            for ent in effective_entries[last_compact_idx:]:
                if ent.message is not None:
                    raw_msgs.append(ent.message)
        else:
            for ent in effective_entries:
                if ent.message is not None:
                    raw_msgs.append(ent.message)

        return repair_orphaned_tool_calls(raw_msgs)

    def fork_session(
        self,
        *,
        source_session_id: str,
        target_session_id: str,
        tenant_id: str,
        up_to_message_id: str | None = None,
    ) -> list[TranscriptEntry]:
        """Lossless fork rewriting parent_uuid chain and skipping volatile progress entries (validated before write)."""
        src_entries = self.load_entries(source_session_id)
        if not src_entries:
            raise KeyError(f"Source session '{source_session_id}' not found")

        planned: list[TranscriptEntry] = []
        found = up_to_message_id is None
        for ent in src_entries:
            if ent.tenant_id != tenant_id:
                raise PermissionError("Cross-tenant fork denied")
            if ent.kind == "progress":
                continue
            planned.append(ent)
            if (
                up_to_message_id is not None
                and ent.message is not None
                and ent.message.message_id == up_to_message_id
            ):
                found = True
                break
        if not found:
            raise KeyError(f"Message '{up_to_message_id}' not found in '{source_session_id}'")

        forked: list[TranscriptEntry] = []
        prev_parent: str | None = None
        for ent in planned:
            cloned_msg = (
                ent.message.model_copy(
                    deep=True,
                    update={"message_id": self._env.id_gen.next_id("fmsg")},
                )
                if ent.message is not None
                else None
            )
            new_ent = self.append(
                session_id=target_session_id,
                tenant_id=tenant_id,
                message=cloned_msg,
                kind=ent.kind,
                parent_uuid=prev_parent,
                metadata=ent.metadata,
            )
            prev_parent = new_ent.entry_id
            forked.append(new_ent)
        return forked

    def rewind_session(
        self,
        *,
        session_id: str,
        tenant_id: str,
        up_to_message_id: str,
    ) -> dict[str, Any]:
        """Append rewind marker (honestly declares Bash/DB/API external effects are NOT auto-reverted)."""
        self.append(
            session_id=session_id,
            tenant_id=tenant_id,
            kind="rewind_marker",
            metadata={"up_to_message_id": up_to_message_id},
        )
        return {
            "session_id": session_id,
            "rewound_to": up_to_message_id,
            "warning": "Session transcript view rewound; external Bash/DB/API mutations require Git Stash or Saga compensation.",
        }

    def search_fts(self, *, tenant_id: str, query: str, limit: int = 10) -> list[dict[str, Any]]:
        """SQLite FTS5 BM25 search strictly pre-filtered by tenant_id & anti-resurrection tombstones."""
        tokens = [t for t in query.replace('"', " ").split() if t]
        if not tokens:
            return []
        fts_query = " OR ".join(f'"{t}"' for t in tokens)
        with self._lock:
            rows = self._db.execute(
                """
                SELECT f.session_id, f.entry_id, f.role, f.content, bm25(session_messages_fts) AS rank
                FROM session_messages_fts AS f
                LEFT JOIN session_tombstones AS t
                    ON f.tenant_id = t.tenant_id AND f.session_id = t.session_id
                WHERE f.tenant_id = ? AND t.session_id IS NULL AND session_messages_fts MATCH ?
                ORDER BY rank ASC
                LIMIT ?
                """,
                (tenant_id, fts_query, limit),
            ).fetchall()
            return [
                {
                    "session_id": str(r["session_id"]),
                    "entry_id": str(r["entry_id"]),
                    "role": str(r["role"]),
                    "snippet": str(r["content"])[:200],
                }
                for r in rows
            ]

    def tombstone_delete_session(self, *, tenant_id: str, session_id: str) -> None:
        """Mark session deleted with anti-resurrection tombstone in SQLite FTS."""
        with self._lock:
            self._db.execute(
                "INSERT OR IGNORE INTO session_tombstones (tenant_id, session_id) VALUES (?, ?)",
                (tenant_id, session_id),
            )
            self._db.commit()


def repair_orphaned_tool_calls(messages: list[Message]) -> list[Message]:
    """Synthesize error ToolResults for any dangling assistant tool_calls after a crash (prevents HTTP 400)."""
    seen_result_ids = {m.tool_result.call_id for m in messages if m.tool_result is not None}
    repaired: list[Message] = []
    for msg in messages:
        repaired.append(msg)
        if msg.role == "assistant" and msg.tool_calls:
            for tc in msg.tool_calls:
                if tc.call_id not in seen_result_ids:
                    seen_result_ids.add(tc.call_id)
                    repaired.append(
                        Message(
                            message_id=f"repaired_{tc.call_id}",
                            role="tool",
                            content='{"status":"error","ok":false,"error_code":"ORPHAN_TOOL_CALL_REPAIRED"}',
                            tool_result=ToolResult(
                                call_id=tc.call_id,
                                tool_name=tc.name,
                                envelope=ToolResultEnvelope.failure(
                                    error_code="ORPHAN_TOOL_CALL_REPAIRED",
                                    hint="Prior turn crashed before tool completed; inspect state before retrying.",
                                ),
                                is_error=True,
                            ),
                        )
                    )
    return repaired
