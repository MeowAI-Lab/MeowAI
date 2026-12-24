"""Runnable Optional Module #4 (Track 0): Read-Only Deterministic SQL Guard & Executor.

Implements StructuredSQLTrackProtocol with an 8-Check Static SQL Guard so
high-precision business facts (SKU prices, inventory quantities, warranty years)
NEVER go through lossy vector RAG and NEVER expose SQL injection or cross-tenant rows.

8 Static SQL Guard Checks:
1. Non-empty single statement only (blocks `;` chaining and `--` / `/* */` comments).
2. Must start strictly with SELECT or WITH ... SELECT.
3. Blocks all DDL/DML/admin keywords (INSERT/UPDATE/DELETE/DROP/ALTER/CREATE/ATTACH/PRAGMA/COPY/GRANT/REVOKE/TRUNCATE/EXEC).
4. Blocks dangerous SQL functions (load_extension, pg_read_file, pg_ls_dir, dblink, lo_import, randomblob, sleep).
5. Enforces explicit table whitelist (`sku_catalog` by default).
6. Rejects `SELECT *` to prevent accidental exposure of hidden/internal columns.
7. Enforces explicit numeric `LIMIT` <= max_limit (default 100).
8. Enforces server-verified `tenant_id` isolation via a sandboxed tenant-scoped CTE/subquery
   on a `PRAGMA query_only = ON` read-only connection!
"""

from __future__ import annotations

import asyncio
import re
import sqlite3
from collections.abc import Iterable
from typing import Any

from meowrag.domain.context import RequestContext
from meowrag.domain.errors import MeowRAGError


class SQLGuardViolationError(MeowRAGError):
    code = "SQL_GUARD_VIOLATION"

    def __init__(self, message: str) -> None:
        super().__init__(
            message,
            safe_public_message="SQL query rejected by read-only deterministic SQL security guard.",
            recoverable_hint=(
                "Write a single SELECT statement over allowed tables with explicit columns and LIMIT <= 100."
            ),
        )


_FORBIDDEN_KEYWORDS_RE = re.compile(
    r"\b(INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|REPLACE|ATTACH|DETACH|PRAGMA|"
    r"VACUUM|REINDEX|COPY|GRANT|REVOKE|TRUNCATE|MERGE|CALL|EXEC|EXECUTE|INTO\s+OUTFILE|"
    r"UNION|INTERSECT|EXCEPT|RECURSIVE)\b",
    re.IGNORECASE,
)
_FORBIDDEN_FUNCTIONS_RE = re.compile(
    r"\b(load_extension|pg_read_file|pg_ls_dir|pg_sleep|dblink|lo_import|lo_export|"
    r"randomblob|zeroblob|sqlite_master|sqlite_schema|pg_catalog|information_schema)\b",
    re.IGNORECASE,
)
_STRING_LITERAL_RE = re.compile(r"'(?:''|[^'])*'")
_TABLE_REF_RE = re.compile(r"\b(?:FROM|JOIN)\s+([a-zA-Z_][a-zA-Z0-9_.]*)", re.IGNORECASE)
_PAREN_TABLE_REF_RE = re.compile(r"\b(?:FROM|JOIN)\s*\(", re.IGNORECASE)
_FROM_CLAUSE_RE = re.compile(
    r"\bFROM\s+(.*?)(?=\bWHERE\b|\bGROUP\b|\bHAVING\b|\bORDER\b|\bLIMIT\b|\bUNION\b|\bINTERSECT\b|\bEXCEPT\b|\)|$)",
    re.IGNORECASE | re.DOTALL,
)
_QUOTED_IDENT_RE = re.compile(r'["`\[]\s*[a-zA-Z_][a-zA-Z0-9_.]*\s*["`\]]')
_OUTER_LIMIT_RE = re.compile(r"\bLIMIT\s+(\d+)(?:\s+OFFSET\s+\d+)?\s*$", re.IGNORECASE)
_SELECT_PROJ_RE = re.compile(r"\bSELECT\s+(.*?)\bFROM\b", re.IGNORECASE | re.DOTALL)
_COUNT_STAR_RE = re.compile(r"\bCOUNT\s*\(\s*\*\s*\)", re.IGNORECASE)


def _strip_sql_string_literals(sql: str) -> str:
    """Replace single-quoted SQL string literals with empty literals for safe static inspection."""
    return _STRING_LITERAL_RE.sub("''", sql)


def _rewrite_sql_outside_literals(sql: str, rewriter: Any) -> str:
    """Apply `rewriter` ONLY to non-string-literal SQL segments so string literals are never corrupted."""
    parts: list[str] = []
    last = 0
    for m in _STRING_LITERAL_RE.finditer(sql):
        parts.append(rewriter(sql[last : m.start()]))
        parts.append(m.group(0))
        last = m.end()
    parts.append(rewriter(sql[last:]))
    return "".join(parts)


class SafeReadOnlySQLTrack:
    """8-Check Static SQL Guard + Read-Only SQLite Catalog Executor (StructuredSQLTrackProtocol)."""

    def __init__(
        self,
        *,
        allowed_tables: set[str] | None = None,
        max_limit: int = 100,
        seed_rows: Iterable[dict[str, Any]] | None = None,
    ) -> None:
        self._allowed_tables = {t.lower() for t in (allowed_tables or {"sku_catalog"})}
        self._max_limit = max_limit
        self._lock = asyncio.Lock()
        self._conn = sqlite3.connect(":memory:", check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_and_seed(seed_rows if seed_rows is not None else ())
        # Lock SQLite connection to read-only mode AFTER seeding!
        self._conn.execute("PRAGMA query_only = ON;")

    def _init_and_seed(self, rows: Iterable[dict[str, Any]]) -> None:
        self._conn.execute(
            """
            CREATE TABLE sku_catalog (
                tenant_id      TEXT NOT NULL,
                sku            TEXT NOT NULL,
                name           TEXT NOT NULL,
                category       TEXT NOT NULL,
                list_price_cny REAL NOT NULL,
                stock_qty      INTEGER NOT NULL,
                warranty_years INTEGER NOT NULL,
                PRIMARY KEY (tenant_id, sku)
            )
            """
        )
        for row in rows:
            self._conn.execute(
                """
                INSERT INTO sku_catalog (
                    tenant_id, sku, name, category, list_price_cny, stock_qty, warranty_years
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(row["tenant_id"]),
                    str(row["sku"]),
                    str(row["name"]),
                    str(row["category"]),
                    float(row["list_price_cny"]),
                    int(row["stock_qty"]),
                    int(row["warranty_years"]),
                ),
            )
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()

    def register_readonly_table(
        self,
        *,
        table_name: str,
        columns: dict[str, str],
        rows: Iterable[dict[str, Any]],
    ) -> None:
        """Register an additional tenant-scoped read-only wide table (requires `tenant_id` column)."""
        safe_tbl = table_name.strip().lower()
        if not re.match(r"^[a-z_][a-z0-9_]*$", safe_tbl):
            raise ValueError(f"Invalid SQL table identifier: {table_name!r}")
        if "tenant_id" not in columns:
            raise ValueError("Registered read-only SQL table MUST include a `tenant_id` column.")
        col_defs: list[str] = []
        col_names: list[str] = []
        for col_name, col_type in columns.items():
            if not re.match(r"^[a-z_][a-z0-9_]*$", col_name):
                raise ValueError(f"Invalid SQL column identifier: {col_name!r}")
            safe_type = col_type.upper()
            if safe_type not in ("TEXT", "INTEGER", "REAL"):
                raise ValueError(f"Unsupported SQL column type {col_type!r}; use TEXT/INTEGER/REAL.")
            col_names.append(col_name)
            col_defs.append(f"{col_name} {safe_type}")

        self._conn.execute("PRAGMA query_only = OFF;")
        try:
            self._conn.execute(f"CREATE TABLE IF NOT EXISTS {safe_tbl} ({', '.join(col_defs)})")
            placeholders = ", ".join("?" for _ in col_names)
            insert_sql = f"INSERT INTO {safe_tbl} ({', '.join(col_names)}) VALUES ({placeholders})"
            for row in rows:
                self._conn.execute(insert_sql, tuple(row.get(c) for c in col_names))
            self._conn.commit()
            self._allowed_tables.add(safe_tbl)
        finally:
            self._conn.execute("PRAGMA query_only = ON;")

    async def validate_sql(self, sql: str) -> None:
        """Run all 8 static SQL safety checks; raises SQLGuardViolationError on any violation."""
        cleaned = sql.strip()
        if not cleaned:
            raise SQLGuardViolationError("Check 1 failed: empty SQL.")

        # Check 1: Single statement, no comments, no stacked queries (inspect outside string literals)
        code_only = _strip_sql_string_literals(cleaned)
        if "--" in code_only or "/*" in code_only or "*/" in code_only:
            raise SQLGuardViolationError("Check 1 failed: SQL comments are forbidden.")
        stripped_trailing = cleaned.rstrip(";").strip()
        code_stripped = _strip_sql_string_literals(stripped_trailing)
        if ";" in code_stripped:
            raise SQLGuardViolationError("Check 1 failed: stacked multi-statement SQL is forbidden.")

        # Check 2: Strictly SELECT (or non-recursive WITH ... SELECT)
        upper = code_stripped.upper()
        if not (upper.startswith("SELECT ") or upper.startswith("WITH ")):
            raise SQLGuardViolationError("Check 2 failed: only SELECT statements are permitted.")

        # Check 3: No DDL/DML/admin/set-op/recursive keywords
        kw = _FORBIDDEN_KEYWORDS_RE.search(code_stripped)
        if kw:
            raise SQLGuardViolationError(f"Check 3 failed: forbidden keyword {kw.group(0)!r}.")

        # Check 4: No dangerous functions or system catalogs
        fn = _FORBIDDEN_FUNCTIONS_RE.search(code_stripped)
        if fn:
            raise SQLGuardViolationError(f"Check 4 failed: forbidden function/catalog {fn.group(0)!r}.")

        # Check 5: Table whitelist + forbid parenthesized table refs, quoted identifiers, & comma joins
        if _PAREN_TABLE_REF_RE.search(code_stripped):
            raise SQLGuardViolationError(
                "Check 5 failed: parenthesized table references / derived tables are forbidden."
            )
        if _QUOTED_IDENT_RE.search(code_stripped):
            raise SQLGuardViolationError(
                "Check 5 failed: quoted table/column identifiers are forbidden in read-only SQL track."
            )
        for from_match in _FROM_CLAUSE_RE.finditer(code_stripped):
            from_segment = from_match.group(1)
            depth = 0
            top_level_chars: list[str] = []
            for ch in from_segment:
                if ch == "(":
                    depth += 1
                elif ch == ")":
                    depth = max(0, depth - 1)
                elif depth == 0:
                    top_level_chars.append(ch)
            if "," in "".join(top_level_chars):
                raise SQLGuardViolationError(
                    "Check 5 failed: implicit comma joins (FROM t1, t2) are forbidden; use explicit JOIN."
                )

        referenced = [m.group(1).lower() for m in _TABLE_REF_RE.finditer(code_stripped)]
        if not referenced:
            raise SQLGuardViolationError("Check 5 failed: SELECT must reference an allowed table.")
        for tbl in referenced:
            if tbl not in self._allowed_tables:
                raise SQLGuardViolationError(f"Check 5 failed: table {tbl!r} is not in whitelist.")

        # Check 6: Forbid wildcards anywhere in SELECT projection (e.g. `SELECT *`, `SELECT 1, *`, `SELECT t.*`), allowing COUNT(*)
        for proj_match in _SELECT_PROJ_RE.finditer(code_stripped):
            proj_without_count = _COUNT_STAR_RE.sub("COUNT(1)", proj_match.group(1))
            if re.search(r"(?:^|,|\s|\.)\*(?:\s|,|$)", proj_without_count):
                raise SQLGuardViolationError("Check 6 failed: SELECT * is forbidden; name explicit columns.")

        # Check 7: Explicit outer LIMIT <= max_limit at query tail
        lim_match = _OUTER_LIMIT_RE.search(code_stripped)
        if not lim_match:
            raise SQLGuardViolationError(
                f"Check 7 failed: explicit outer LIMIT (<= {self._max_limit}) is required."
            )
        lim_val = int(lim_match.group(1))
        if lim_val <= 0 or lim_val > self._max_limit:
            raise SQLGuardViolationError(
                f"Check 7 failed: LIMIT {lim_val} exceeds allowed range 1..{self._max_limit}."
            )

        # Check 8: Reject attempts to reference internal tenant parameter directly
        if "_ctx_tenant_id" in code_stripped:
            raise SQLGuardViolationError("Check 8 failed: reserved tenant bind parameter referenced.")

    def _execute_sync_with_step_budget(
        self,
        scoped_sql: str,
        bind_params: dict[str, Any],
        *,
        max_vm_steps: int = 50_000,
    ) -> list[dict[str, Any]]:
        steps = 0

        def _progress() -> int:
            nonlocal steps
            steps += 1000
            return 1 if steps > max_vm_steps else 0

        self._conn.set_progress_handler(_progress, 1000)
        try:
            rows = self._conn.execute(scoped_sql, bind_params).fetchall()
            return [dict(r) for r in rows]
        except sqlite3.OperationalError as exc:
            if "interrupted" in str(exc).lower():
                raise SQLGuardViolationError("Query exceeded SQLite VM step budget.") from exc
            raise
        finally:
            self._conn.set_progress_handler(None, 0)

    async def execute_readonly(
        self,
        ctx: RequestContext,
        sql: str,
        params: dict[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        """Validate SQL and execute inside a tenant-isolated read-only scope (non-blocking)."""
        await self.validate_sql(sql)
        normalized_sql = sql.strip().rstrip(";").strip()

        # Check 8 runtime enforcement: rewrite EVERY table reference outside string literals
        def _rewrite_segment(segment: str) -> str:
            out = segment
            for tbl in self._allowed_tables:
                def _rewrite_table(match: re.Match[str], table_name: str = tbl) -> str:
                    kw = match.group(1)
                    tail = match.group(2) or ""
                    if tail:
                        return f"{kw} (SELECT * FROM {table_name} WHERE tenant_id = :_ctx_tenant_id){tail}"
                    return f"{kw} (SELECT * FROM {table_name} WHERE tenant_id = :_ctx_tenant_id) AS {table_name}"

                out = re.sub(
                    rf"\b(FROM|JOIN)\s+{re.escape(tbl)}\b"
                    rf"(\s+(?:AS\s+)?(?!WHERE\b|JOIN\b|LEFT\b|RIGHT\b|INNER\b|OUTER\b|CROSS\b|ON\b|GROUP\b|HAVING\b|ORDER\b|LIMIT\b|UNION\b)[a-zA-Z_][a-zA-Z0-9_]*)?",
                    _rewrite_table,
                    out,
                    flags=re.IGNORECASE,
                )
            return out

        scoped_sql = _rewrite_sql_outside_literals(normalized_sql, _rewrite_segment)
        bind_params = dict(params or {})
        bind_params["_ctx_tenant_id"] = ctx.tenant_id

        async with self._lock:
            return await asyncio.to_thread(self._execute_sync_with_step_budget, scoped_sql, bind_params)
