"""Wave A-06: ADR-001 Compliant Layer-0 SQLite WAL Record + Tombstone + Idempotency Store.

Zero domain model coupling (accepts only primitive strings/JSON/timestamps) so `MeowHarness`,
`MeowFlow`, and future templates can compose crash-safe persistence for dual-timeline memories,
anti-resurrection GDPR tombstones, and post-tool hook dedup markers without polluting `MeowCore`.
"""

from __future__ import annotations

import json
import re
import sqlite3
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from meowcore.schema_version import ensure_sqlite_schema_version

_CREDENTIAL_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bsk-[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    re.compile(r"\bBearer\s+[A-Za-z0-9._-]{24,}\b"),
)


def contains_plaintext_credential(text: str) -> bool:
    """Return True if text appears to contain a raw API key, PAT, AWS key, or private key."""
    return any(p.search(text) is not None for p in _CREDENTIAL_PATTERNS)


@dataclass(frozen=True, slots=True)
class StoredRecordRow:
    record_id: str
    tenant_id: str
    owner_id: str
    kind: str
    content: str
    content_hash: str
    valid_at_iso: str
    invalid_at_iso: str | None
    observed_at_iso: str
    human_locked: bool
    confidence: float
    epoch_id: int
    metadata: dict[str, Any]


class SqliteTombstoneRecordStore:
    """Thread-safe SQLite WAL persistence primitive for scoped records, tombstones, and dedup keys."""

    def __init__(self, sqlite_path: str | Path = ":memory:") -> None:
        self._lock = threading.Lock()
        path_str = str(sqlite_path)
        self._path_str = path_str
        if path_str != ":memory:":
            Path(path_str).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(path_str, check_same_thread=False, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA busy_timeout = 5000;")
        if path_str != ":memory:":
            self._conn.execute("PRAGMA journal_mode = WAL;")
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS scoped_records (
                record_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                owner_id TEXT NOT NULL,
                kind TEXT NOT NULL DEFAULT 'semantic',
                content TEXT NOT NULL,
                content_hash TEXT NOT NULL,
                valid_at_iso TEXT NOT NULL,
                invalid_at_iso TEXT,
                observed_at_iso TEXT NOT NULL,
                human_locked INTEGER NOT NULL DEFAULT 0,
                confidence REAL NOT NULL DEFAULT 0.9,
                epoch_id INTEGER NOT NULL DEFAULT 1,
                metadata_json TEXT NOT NULL DEFAULT '{}'
            );
            CREATE INDEX IF NOT EXISTS idx_scoped_records_owner
                ON scoped_records(tenant_id, owner_id);

            CREATE TABLE IF NOT EXISTS record_tombstones (
                tenant_id TEXT NOT NULL,
                owner_id TEXT NOT NULL,
                content_hash TEXT NOT NULL,
                PRIMARY KEY (tenant_id, owner_id, content_hash)
            );

            CREATE TABLE IF NOT EXISTS dedup_markers (
                namespace TEXT NOT NULL,
                marker_id TEXT NOT NULL,
                PRIMARY KEY (namespace, marker_id)
            );
            """
        )
        self._conn.commit()
        ensure_sqlite_schema_version(
            self._conn,
            component="meowcore_tombstone",
            expected_version=1,
            description="Scoped records, RTBF tombstones, and dedup markers",
        )

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def get_record(self, record_id: str) -> StoredRecordRow | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM scoped_records WHERE record_id = ?", (record_id,)
            ).fetchone()
        return self._to_row(row) if row is not None else None

    def put_record(self, row: StoredRecordRow) -> None:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                existing = self._conn.execute(
                    "SELECT tenant_id, owner_id FROM scoped_records WHERE record_id = ?",
                    (row.record_id,),
                ).fetchone()
                if existing is not None and (
                    str(existing["tenant_id"]) != row.tenant_id or str(existing["owner_id"]) != row.owner_id
                ):
                    raise PermissionError(
                        f"CROSS_TENANT_RECORD_OVERWRITE_FORBIDDEN:{row.record_id}"
                    )
                self._conn.execute(
                    """
                    INSERT INTO scoped_records (
                        record_id, tenant_id, owner_id, kind, content, content_hash,
                        valid_at_iso, invalid_at_iso, observed_at_iso, human_locked,
                        confidence, epoch_id, metadata_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(record_id) DO UPDATE SET
                        kind = excluded.kind,
                        content = excluded.content,
                        content_hash = excluded.content_hash,
                        valid_at_iso = excluded.valid_at_iso,
                        invalid_at_iso = excluded.invalid_at_iso,
                        observed_at_iso = excluded.observed_at_iso,
                        human_locked = excluded.human_locked,
                        confidence = excluded.confidence,
                        epoch_id = excluded.epoch_id,
                        metadata_json = excluded.metadata_json
                    """,
                    (
                        row.record_id,
                        row.tenant_id,
                        row.owner_id,
                        row.kind,
                        row.content,
                        row.content_hash,
                        row.valid_at_iso,
                        row.invalid_at_iso,
                        row.observed_at_iso,
                        1 if row.human_locked else 0,
                        row.confidence,
                        row.epoch_id,
                        json.dumps(row.metadata, ensure_ascii=False),
                    ),
                )
                self._conn.execute("COMMIT")
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def delete_and_tombstone(self, *, tenant_id: str, owner_id: str, record_id: str) -> bool:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    "SELECT tenant_id, owner_id, content_hash FROM scoped_records WHERE record_id = ?",
                    (record_id,),
                ).fetchone()
                if row is None or str(row["tenant_id"]) != tenant_id or str(row["owner_id"]) != owner_id:
                    self._conn.execute("COMMIT")
                    return False
                self._conn.execute(
                    "INSERT OR IGNORE INTO record_tombstones (tenant_id, owner_id, content_hash) VALUES (?, ?, ?)",
                    (tenant_id, owner_id, str(row["content_hash"])),
                )
                self._conn.execute("DELETE FROM scoped_records WHERE record_id = ?", (record_id,))
                self._conn.execute("COMMIT")
                return True
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def is_tombstoned(self, *, tenant_id: str, owner_id: str, content_hash: str) -> bool:
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM record_tombstones WHERE tenant_id = ? AND owner_id = ? AND content_hash = ?",
                (tenant_id, owner_id, content_hash),
            ).fetchone()
        return row is not None

    def list_records(self, *, tenant_id: str, owner_id: str) -> list[StoredRecordRow]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM scoped_records WHERE tenant_id = ? AND owner_id = ?",
                (tenant_id, owner_id),
            ).fetchall()
        return [self._to_row(r) for r in rows]

    def mark_dedup_once(self, *, namespace: str, marker_id: str) -> bool:
        """Atomically record a dedup marker; returns True if newly inserted, False if already seen."""
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                cur = self._conn.execute(
                    "INSERT OR IGNORE INTO dedup_markers (namespace, marker_id) VALUES (?, ?)",
                    (namespace, marker_id),
                )
                self._conn.execute("COMMIT")
                return bool(cur.rowcount)
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def has_dedup_marker(self, *, namespace: str, marker_id: str) -> bool:
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM dedup_markers WHERE namespace = ? AND marker_id = ?",
                (namespace, marker_id),
            ).fetchone()
        return row is not None

    @staticmethod
    def _to_row(row: sqlite3.Row) -> StoredRecordRow:
        return StoredRecordRow(
            record_id=str(row["record_id"]),
            tenant_id=str(row["tenant_id"]),
            owner_id=str(row["owner_id"]),
            kind=str(row["kind"]),
            content=str(row["content"]),
            content_hash=str(row["content_hash"]),
            valid_at_iso=str(row["valid_at_iso"]),
            invalid_at_iso=str(row["invalid_at_iso"]) if row["invalid_at_iso"] is not None else None,
            observed_at_iso=str(row["observed_at_iso"]),
            human_locked=bool(row["human_locked"]),
            confidence=float(row["confidence"]),
            epoch_id=int(row["epoch_id"]),
            metadata=dict(json.loads(str(row["metadata_json"] or "{}"))),
        )
