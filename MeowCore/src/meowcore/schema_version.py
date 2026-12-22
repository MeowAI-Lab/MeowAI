"""Wave C-05: Lightweight `meow_schema_versions` Table & Startup Version Verification (SQLite & PG).

Guards against silent schema drift or downgrade corruption when an older service binary starts
against a newer database (fail-closed `SchemaVersionMismatchError`), without introducing a heavy
external migration rollback framework into pure templates.
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from typing import Any

from meowcore.crypto import utc_now_iso

SQLITE_SCHEMA_VERSION_DDL = """
CREATE TABLE IF NOT EXISTS meow_schema_versions (
    component   TEXT PRIMARY KEY,
    version     INTEGER NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    applied_at  TEXT NOT NULL
);
"""

POSTGRES_SCHEMA_VERSION_DDL = """
CREATE TABLE IF NOT EXISTS meow_schema_versions (
    component   TEXT PRIMARY KEY,
    version     INTEGER NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    applied_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
"""


class SchemaVersionMismatchError(RuntimeError):
    """Raised fail-closed when persisted DB schema version is incompatible with this runtime."""

    def __init__(
        self,
        *,
        component: str,
        expected_version: int,
        actual_version: int,
        message: str | None = None,
    ) -> None:
        self.component = component
        self.expected_version = expected_version
        self.actual_version = actual_version
        super().__init__(
            message
            or (
                f"SCHEMA_VERSION_MISMATCH:{component}: "
                f"database is at v{actual_version}, runtime expects v{expected_version}"
            )
        )


@dataclass(frozen=True, slots=True)
class SchemaVersionInfo:
    component: str
    version: int
    description: str
    applied_at: str


def ensure_sqlite_schema_version(
    conn: sqlite3.Connection,
    *,
    component: str,
    expected_version: int,
    description: str = "",
    allow_upgrade: bool = True,
) -> SchemaVersionInfo:
    """Verify or initialize `meow_schema_versions` on SQLite (fail-closed on downgrade/incompatible version)."""
    conn.execute(SQLITE_SCHEMA_VERSION_DDL)
    row = conn.execute(
        "SELECT version, description, applied_at FROM meow_schema_versions WHERE component = ?",
        (component,),
    ).fetchone()
    now_iso = utc_now_iso()

    if row is None:
        conn.execute(
            """
            INSERT OR IGNORE INTO meow_schema_versions (component, version, description, applied_at)
            VALUES (?, ?, ?, ?)
            """,
            (component, int(expected_version), description, now_iso),
        )
        conn.commit()
        row = conn.execute(
            "SELECT version, description, applied_at FROM meow_schema_versions WHERE component = ?",
            (component,),
        ).fetchone()
        if row is None:
            return SchemaVersionInfo(
                component=component,
                version=int(expected_version),
                description=description,
                applied_at=now_iso,
            )

    actual_version = int(row[0])
    actual_desc = str(row[1] or "")
    actual_at = str(row[2] or now_iso)

    if actual_version > expected_version:
        raise SchemaVersionMismatchError(
            component=component,
            expected_version=expected_version,
            actual_version=actual_version,
            message=(
                f"SCHEMA_DOWNGRADE_FORBIDDEN:{component}: database schema v{actual_version} "
                f"is newer than runtime v{expected_version}; upgrade binary before starting."
            ),
        )
    if actual_version < expected_version:
        if not allow_upgrade:
            raise SchemaVersionMismatchError(
                component=component,
                expected_version=expected_version,
                actual_version=actual_version,
            )
        conn.execute(
            """
            UPDATE meow_schema_versions
               SET version = ?, description = ?, applied_at = ?
             WHERE component = ?
            """,
            (int(expected_version), description or actual_desc, now_iso, component),
        )
        conn.commit()
        return SchemaVersionInfo(
            component=component,
            version=int(expected_version),
            description=description or actual_desc,
            applied_at=now_iso,
        )

    return SchemaVersionInfo(
        component=component,
        version=actual_version,
        description=actual_desc,
        applied_at=actual_at,
    )


async def ensure_postgres_schema_version(
    cur: Any,
    *,
    component: str,
    expected_version: int,
    description: str = "",
    allow_upgrade: bool = True,
) -> SchemaVersionInfo:
    """Async PostgreSQL cursor verifier for `meow_schema_versions` (fail-closed on downgrade)."""
    await cur.execute(POSTGRES_SCHEMA_VERSION_DDL)
    await cur.execute(
        "SELECT version, description, applied_at FROM meow_schema_versions WHERE component = %s",
        (component,),
    )
    row = await cur.fetchone()
    now_iso = utc_now_iso()

    if row is None:
        await cur.execute(
            """
            INSERT INTO meow_schema_versions (component, version, description, applied_at)
            VALUES (%s, %s, %s, NOW())
            ON CONFLICT (component) DO NOTHING
            """,
            (component, int(expected_version), description),
        )
        await cur.execute(
            "SELECT version, description, applied_at FROM meow_schema_versions WHERE component = %s",
            (component,),
        )
        row = await cur.fetchone()
        if row is None:
            return SchemaVersionInfo(
                component=component,
                version=int(expected_version),
                description=description,
                applied_at=now_iso,
            )

    actual_version = int(row[0])
    actual_desc = str(row[1] or "")
    actual_at = str(row[2] or now_iso)

    if actual_version > expected_version:
        raise SchemaVersionMismatchError(
            component=component,
            expected_version=expected_version,
            actual_version=actual_version,
            message=(
                f"SCHEMA_DOWNGRADE_FORBIDDEN:{component}: database schema v{actual_version} "
                f"is newer than runtime v{expected_version}; upgrade binary before starting."
            ),
        )
    if actual_version < expected_version:
        if not allow_upgrade:
            raise SchemaVersionMismatchError(
                component=component,
                expected_version=expected_version,
                actual_version=actual_version,
            )
        await cur.execute(
            """
            UPDATE meow_schema_versions
               SET version = %s, description = %s, applied_at = NOW()
             WHERE component = %s
            """,
            (int(expected_version), description or actual_desc, component),
        )
        return SchemaVersionInfo(
            component=component,
            version=int(expected_version),
            description=description or actual_desc,
            applied_at=now_iso,
        )

    return SchemaVersionInfo(
        component=component,
        version=actual_version,
        description=actual_desc,
        applied_at=actual_at,
    )
