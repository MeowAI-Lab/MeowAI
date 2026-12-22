"""Zero-Vector Authoritative SQLite WAL + FTS5 WikiStore (PG16-Schema Compatible).

Features:
- 100% standalone — ZERO vector DB or Embedding dependency!
- SQLite3 WAL + FTS5 virtual table fed by CJK-safe bigram + exact model-code tokenizer
  (avoids MinerU FTS whitespace stripping & QMD/PageIndex CJK tokenization pitfalls).
- Strict Tenant & ACL Pre-Filtering on EVERY read including `index.md`, `sub-index`,
  `backlinks`, `fts_search`, and `raw/` reads (zero existence side-channel leakage!).
- Single-Writer per-tenant async lock + Optimistic Lock (`expected_version`) +
  `<!-- human-locked -->` protection + immutable `wiki_page_revisions` + 1-click rollback.
- `WikiContribution` tracking + `decide_page_fate` deletion cascade planner.
"""

from __future__ import annotations

import asyncio
import json
import re
import sqlite3
import threading
from collections import defaultdict
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, TypeVar

from meowcore.schema_version import ensure_sqlite_schema_version

from meowwiki.domain.context import RequestContext
from meowwiki.domain.errors import OptimisticLockConflictError
from meowwiki.domain.models import TaintLevel
from meowwiki.storage.memory_store import utf8_truncate_lines
from meowwiki.wiki.models import (
    RawSource,
    WikiContribution,
    WikiFrontmatter,
    WikiLogEntry,
    WikiPageRecord,
    WikiPageRevision,
    WikiReviewItem,
    assert_human_locked_blocks_intact,
    extract_wikilinks,
    parse_wiki_markdown,
    render_wiki_markdown,
)
from meowwiki.wiki.raw_store import RawPathSecurityError, is_sensitive_or_excluded_path


def build_cjk_fts_tokens(text: str) -> str:
    """Emit space-separated lowercase ASCII codes/words + CJK unigrams & bigrams for FTS5.

    Preserves exact SKU / error codes like `item-100` and `err-sys-402`
    as single searchable tokens (normalizing hyphens to underscores for FTS5 safety)
    alongside CJK bigrams so pure Chinese queries match with high BM25 precision.
    """
    lowered = text.lower()
    tokens: list[str] = []

    # Exact hyphenated codes (normalize `-` -> `_` so FTS5 never treats `-` as NOT operator!)
    for code in re.findall(r"[a-z0-9]+(?:-[a-z0-9]+)+", lowered):
        tokens.append(code.replace("-", "_"))
        tokens.extend(code.split("-"))

    # Plain alphanumeric words
    for word in re.findall(r"[a-z0-9_]+", lowered):
        if len(word) >= 2:
            tokens.append(word)

    # CJK bigrams + unigrams
    for run in re.findall(r"[\u4e00-\u9fff]+", lowered):
        if len(run) == 1:
            tokens.append(run)
        else:
            for i in range(len(run) - 1):
                tokens.append(run[i : i + 2])
            for ch in run:
                tokens.append(ch)

    return " ".join(tokens)


def extract_precision_tokens(text: str) -> list[str]:
    """Extract high-precision tokens (exact hyphenated codes, alphanumeric words, CJK bigrams)."""
    lowered = text.lower()
    out: list[str] = []
    for code in re.findall(r"[a-z0-9]+(?:-[a-z0-9]+)+", lowered):
        out.append(code.replace("-", "_"))
    for word in re.findall(r"[a-z0-9_]+", lowered):
        if len(word) >= 2:
            out.append(word)
    for run in re.findall(r"[\u4e00-\u9fff]+", lowered):
        if len(run) >= 2:
            for i in range(len(run) - 1):
                out.append(run[i : i + 2])
        else:
            out.append(run)
    return out


def build_fts5_match_query(query: str) -> str:
    """Convert raw user query into a high-precision FTS5 OR-query prioritizing codes, words & CJK bigrams."""
    seen: list[str] = []
    for t in extract_precision_tokens(query):
        if t not in seen:
            seen.append(t)
        if len(seen) >= 48:
            break
    if not seen:
        return ""
    return " OR ".join(f'"{t}"' for t in seen)


_SQLITE_WIKI_DDL = """
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS wiki_raw_sources (
    tenant_id    TEXT NOT NULL,
    source_id    TEXT NOT NULL,
    title        TEXT NOT NULL,
    rel_path     TEXT NOT NULL,
    category     TEXT NOT NULL,
    content      TEXT NOT NULL,
    acl_roles    TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    taint_level  TEXT NOT NULL,
    metadata     TEXT NOT NULL,
    created_at   TEXT NOT NULL,
    PRIMARY KEY (tenant_id, source_id)
);

CREATE TABLE IF NOT EXISTS wiki_pages (
    tenant_id           TEXT NOT NULL,
    slug                TEXT NOT NULL,
    page_id             TEXT NOT NULL,
    title               TEXT NOT NULL,
    page_type           TEXT NOT NULL,
    summary             TEXT NOT NULL,
    aliases             TEXT NOT NULL,
    tags                TEXT NOT NULL,
    status              TEXT NOT NULL,
    confidence          TEXT NOT NULL,
    sources             TEXT NOT NULL,
    acl_roles           TEXT NOT NULL,
    locked_by_human     INTEGER NOT NULL,
    valid_from          TEXT NOT NULL,
    valid_to            TEXT,
    git_commit_sha      TEXT,
    version             INTEGER NOT NULL,
    body                TEXT NOT NULL,
    markdown            TEXT NOT NULL,
    human_locked_hashes TEXT NOT NULL,
    source_sha256       TEXT NOT NULL,
    line_count          INTEGER NOT NULL,
    created_at          TEXT NOT NULL,
    updated_at          TEXT NOT NULL,
    last_verified       TEXT NOT NULL,
    PRIMARY KEY (tenant_id, slug)
);

CREATE VIRTUAL TABLE IF NOT EXISTS wiki_pages_fts USING fts5(
    tenant_id UNINDEXED,
    slug UNINDEXED,
    title_tokens,
    alias_tokens,
    body_tokens,
    tokenize = 'unicode61 tokenchars _'
);

CREATE TABLE IF NOT EXISTS wiki_page_links (
    tenant_id   TEXT NOT NULL,
    source_slug TEXT NOT NULL,
    target_slug TEXT NOT NULL,
    PRIMARY KEY (tenant_id, source_slug, target_slug),
    FOREIGN KEY (tenant_id, source_slug) REFERENCES wiki_pages (tenant_id, slug) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_sqlite_wiki_links_target
    ON wiki_page_links (tenant_id, target_slug);

CREATE TABLE IF NOT EXISTS wiki_contributions (
    tenant_id     TEXT NOT NULL,
    source_id     TEXT NOT NULL,
    page_slug     TEXT NOT NULL,
    source_sha256 TEXT NOT NULL,
    updated_at    TEXT NOT NULL,
    PRIMARY KEY (tenant_id, source_id, page_slug),
    FOREIGN KEY (tenant_id, page_slug) REFERENCES wiki_pages (tenant_id, slug) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS wiki_page_revisions (
    tenant_id   TEXT NOT NULL,
    revision_id TEXT NOT NULL,
    slug        TEXT NOT NULL,
    version     INTEGER NOT NULL,
    markdown    TEXT NOT NULL,
    reason      TEXT NOT NULL,
    author_id   TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    PRIMARY KEY (tenant_id, revision_id)
);

CREATE INDEX IF NOT EXISTS idx_sqlite_wiki_rev_slug
    ON wiki_page_revisions (tenant_id, slug, version DESC);

CREATE TABLE IF NOT EXISTS wiki_review_queue (
    tenant_id    TEXT NOT NULL,
    review_id    TEXT NOT NULL,
    kind         TEXT NOT NULL,
    slug         TEXT NOT NULL,
    severity     TEXT NOT NULL,
    summary      TEXT NOT NULL,
    diff_preview TEXT NOT NULL,
    status       TEXT NOT NULL,
    created_at   TEXT NOT NULL,
    resolved_at  TEXT,
    PRIMARY KEY (tenant_id, review_id)
);

CREATE TABLE IF NOT EXISTS wiki_log_entries (
    tenant_id      TEXT NOT NULL,
    entry_id       TEXT NOT NULL,
    operation      TEXT NOT NULL,
    summary        TEXT NOT NULL,
    affected_slugs TEXT NOT NULL,
    created_at     TEXT NOT NULL,
    PRIMARY KEY (tenant_id, entry_id)
);
"""


_T = TypeVar("_T")


class SQLiteWikiStore:
    """Zero-Vector persistent SQLite WAL + FTS5 store for Enterprise LLM Wiki."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self._db_path = str(db_path)
        self._db_lock = threading.Lock()
        self._conn = sqlite3.connect(self._db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._db_lock:
            self._conn.executescript(_SQLITE_WIKI_DDL)
            self._conn.commit()
            self.schema_info = ensure_sqlite_schema_version(
                self._conn,
                component="meowwiki_sqlite",
                expected_version=2,
                description="Zero-vector Wiki raw sources, pages, CJK FTS5, revisions, and audit ledger",
            )
        self._global_lock = asyncio.Lock()
        self._tenant_locks: dict[str, asyncio.Lock] = defaultdict(asyncio.Lock)

    async def _run_db(self, fn: Callable[[], _T]) -> _T:
        """Run a synchronous SQLite block off the event loop under thread-safe serialization."""

        def _locked() -> _T:
            with self._db_lock:
                return fn()

        return await asyncio.to_thread(_locked)

    def close(self) -> None:
        with self._db_lock:
            self._conn.close()

    def _lock_for(self, tenant_id: str) -> asyncio.Lock:
        return self._tenant_locks[tenant_id]

    # ------------------------------------------------------------------
    # Row Deserializers
    # ------------------------------------------------------------------
    @staticmethod
    def _row_to_raw(row: sqlite3.Row) -> RawSource:
        return RawSource(
            source_id=row["source_id"],
            tenant_id=row["tenant_id"],
            title=row["title"],
            rel_path=row["rel_path"],
            category=row["category"],
            content=row["content"],
            acl_roles=frozenset(json.loads(row["acl_roles"])),
            content_hash=row["content_hash"],
            taint_level=TaintLevel(row["taint_level"]),
            metadata=json.loads(row["metadata"]),
            created_at=datetime.fromisoformat(row["created_at"]),
        )

    @staticmethod
    def _row_to_page(row: sqlite3.Row, wikilinks: list[str] | None = None) -> WikiPageRecord:
        fm = WikiFrontmatter(
            id=row["page_id"],
            slug=row["slug"],
            title=row["title"],
            type=row["page_type"],
            summary=row["summary"],
            aliases=json.loads(row["aliases"]),
            tags=json.loads(row["tags"]),
            status=row["status"],
            confidence=row["confidence"],
            sources=json.loads(row["sources"]),
            tenant_id=row["tenant_id"],
            acl_roles=json.loads(row["acl_roles"]),
            locked_by_human=bool(row["locked_by_human"]),
            valid_from=datetime.fromisoformat(row["valid_from"]),
            valid_to=datetime.fromisoformat(row["valid_to"]) if row["valid_to"] else None,
            git_commit_sha=row["git_commit_sha"],
            version=int(row["version"]),
            created_at=datetime.fromisoformat(row["created_at"]),
            updated_at=datetime.fromisoformat(row["updated_at"]),
            last_verified=datetime.fromisoformat(row["last_verified"]),
        )
        return WikiPageRecord(
            frontmatter=fm,
            body=row["body"],
            markdown=row["markdown"],
            wikilinks=wikilinks if wikilinks is not None else extract_wikilinks(row["body"]),
            human_locked_hashes=json.loads(row["human_locked_hashes"]),
            source_sha256=row["source_sha256"],
            line_count=int(row["line_count"]),
        )

    # ------------------------------------------------------------------
    # Immutable `raw/` Sources
    # ------------------------------------------------------------------
    async def put_raw_source(
        self,
        source: RawSource,
        *,
        caller_ctx: RequestContext | None = None,
    ) -> tuple[RawSource, bool]:
        """Store immutable raw source; returns `(source, changed)` using SHA-256 dedup & ACL overwrite guard."""
        if is_sensitive_or_excluded_path(source.rel_path):
            raise RawPathSecurityError(f"Sensitive/excluded raw path rejected: {source.rel_path!r}")

        def _put_sync() -> tuple[RawSource, bool]:
            from meowwiki.domain.errors import TenantAccessDeniedError

            existing = self._conn.execute(
                "SELECT content_hash, acl_roles FROM wiki_raw_sources WHERE tenant_id = ? AND source_id = ?",
                (source.tenant_id, source.source_id),
            ).fetchone()
            if existing is not None:
                if caller_ctx is not None and "admin" not in caller_ctx.acl_roles:
                    existing_acl = frozenset(json.loads(existing["acl_roles"]))
                    if not caller_ctx.can_access_roles(existing_acl):
                        raise TenantAccessDeniedError(
                            "Cannot overwrite restricted raw source outside caller ACL roles."
                        )
                if existing["content_hash"] == source.content_hash:
                    return source, False

            self._conn.execute(
                """
                INSERT INTO wiki_raw_sources (
                    tenant_id, source_id, title, rel_path, category, content,
                    acl_roles, content_hash, taint_level, metadata, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT (tenant_id, source_id) DO UPDATE SET
                    title = excluded.title,
                    rel_path = excluded.rel_path,
                    category = excluded.category,
                    content = excluded.content,
                    acl_roles = excluded.acl_roles,
                    content_hash = excluded.content_hash,
                    taint_level = excluded.taint_level,
                    metadata = excluded.metadata
                """,
                (
                    source.tenant_id,
                    source.source_id,
                    source.title,
                    source.rel_path,
                    source.category,
                    source.content,
                    json.dumps(sorted(source.acl_roles)),
                    source.content_hash,
                    source.taint_level.value,
                    json.dumps(source.metadata, ensure_ascii=False),
                    source.created_at.isoformat(),
                ),
            )
            self._conn.commit()
            return source, True

        async with self._lock_for(source.tenant_id), self._global_lock:
            return await self._run_db(_put_sync)

    async def get_raw_source(self, ctx: RequestContext, source_id: str) -> RawSource | None:
        async with self._global_lock:
            row = await self._run_db(
                lambda: self._conn.execute(
                    "SELECT * FROM wiki_raw_sources WHERE tenant_id = ? AND source_id = ?",
                    (ctx.tenant_id, source_id),
                ).fetchone()
            )
        if row is None:
            return None
        src = self._row_to_raw(row)
        return src if ctx.can_access_roles(src.acl_roles) else None

    async def list_raw_sources(self, ctx: RequestContext, *, category: str | None = None) -> list[RawSource]:
        sql = "SELECT * FROM wiki_raw_sources WHERE tenant_id = ?"
        params: list[Any] = [ctx.tenant_id]
        if category is not None:
            sql += " AND category = ?"
            params.append(category)
        sql += " ORDER BY source_id"
        async with self._global_lock:
            rows = await self._run_db(lambda: self._conn.execute(sql, tuple(params)).fetchall())
        sources = [self._row_to_raw(r) for r in rows]
        return [s for s in sources if ctx.can_access_roles(s.acl_roles)]

    async def read_raw_lines(
        self,
        ctx: RequestContext,
        source_id: str,
        *,
        start_line: int = 1,
        end_line: int | None = None,
        max_bytes: int = 30720,
    ) -> tuple[str, str | None]:
        src = await self.get_raw_source(ctx, source_id)
        if src is None:
            return "", None
        lines = src.content.splitlines()
        safe_start = max(1, start_line)
        safe_end = min(len(lines), end_line) if end_line is not None else len(lines)
        if safe_start > len(lines) or safe_start > safe_end:
            return "", None
        formatted, next_line = utf8_truncate_lines(
            lines[safe_start - 1 : safe_end], start_line_no=safe_start, max_bytes=max_bytes
        )
        return formatted, (f"{source_id}:{next_line}" if next_line is not None else None)

    async def get_contributing_sources(self, ctx: RequestContext, page_slug: str) -> list[RawSource]:
        """Return ONLY surviving raw sources explicitly linked via `wiki_contributions` and authorized for `ctx`."""
        async with self._global_lock:
            rows = await self._run_db(
                lambda: self._conn.execute(
                    """
                    SELECT r.* FROM wiki_contributions c
                    JOIN wiki_raw_sources r ON r.tenant_id = c.tenant_id AND r.source_id = c.source_id
                    WHERE c.tenant_id = ? AND c.page_slug = ?
                    ORDER BY r.source_id
                    """,
                    (ctx.tenant_id, page_slug),
                ).fetchall()
            )
        sources = [self._row_to_raw(r) for r in rows]
        return [s for s in sources if ctx.can_access_roles(s.acl_roles)]

    async def has_completed_dream_window(self, tenant_id: str, biz_date: str) -> bool:
        def _check() -> bool:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS wiki_dream_windows (
                    tenant_id TEXT NOT NULL,
                    biz_date  TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, biz_date)
                )
                """
            )
            row = self._conn.execute(
                "SELECT 1 FROM wiki_dream_windows WHERE tenant_id = ? AND biz_date = ?",
                (tenant_id, biz_date),
            ).fetchone()
            return row is not None

        async with self._global_lock:
            return await self._run_db(_check)

    async def mark_dream_window_completed(self, tenant_id: str, biz_date: str) -> bool:
        """Atomically record a completed dream window; returns False if already claimed."""
        def _mark() -> bool:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS wiki_dream_windows (
                    tenant_id TEXT NOT NULL,
                    biz_date  TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (tenant_id, biz_date)
                )
                """
            )
            cur = self._conn.execute(
                "INSERT OR IGNORE INTO wiki_dream_windows (tenant_id, biz_date, created_at) VALUES (?, ?, ?)",
                (tenant_id, biz_date, datetime.now(UTC).isoformat()),
            )
            self._conn.commit()
            return cur.rowcount > 0

        async with self._lock_for(tenant_id), self._global_lock:
            return await self._run_db(_mark)

    async def decide_page_fate(self, ctx: RequestContext, source_id: str) -> dict[str, list[str]]:
        """Determine which ACL-accessible Wiki pages lose ALL sources vs partial sources if `source_id` is deleted."""

        def _decide_sync() -> dict[str, list[str]]:
            affected_rows = self._conn.execute(
                """
                SELECT c.page_slug, p.acl_roles
                FROM wiki_contributions c
                LEFT JOIN wiki_pages p ON p.tenant_id = c.tenant_id AND p.slug = c.page_slug
                WHERE c.tenant_id = ? AND c.source_id = ?
                """,
                (ctx.tenant_id, source_id),
            ).fetchall()
            delete_candidates: list[str] = []
            recompile_candidates: list[str] = []
            for r in affected_rows:
                slug = str(r["page_slug"])
                if r["acl_roles"] is not None:
                    page_acl = frozenset(json.loads(r["acl_roles"]))
                    if not ctx.can_access_roles(page_acl):
                        continue
                others = self._conn.execute(
                    "SELECT COUNT(*) AS cnt FROM wiki_contributions WHERE tenant_id = ? AND page_slug = ? AND source_id != ?",
                    (ctx.tenant_id, slug, source_id),
                ).fetchone()
                if int(others["cnt"]) == 0:
                    delete_candidates.append(slug)
                else:
                    recompile_candidates.append(slug)
            return {
                "delete_candidates": sorted(delete_candidates),
                "recompile_candidates": sorted(recompile_candidates),
            }

        async with self._global_lock:
            return await self._run_db(_decide_sync)

    async def delete_raw_source(self, ctx: RequestContext, source_id: str) -> dict[str, Any]:
        """Delete raw source and return cascade fate (`delete_candidates` / `recompile_candidates`)."""
        src = await self.get_raw_source(ctx, source_id)
        if src is None:
            return {"deleted": False, "delete_candidates": [], "recompile_candidates": []}
        fate = await self.decide_page_fate(ctx, source_id)

        def _delete_raw_sync() -> None:
            self._conn.execute(
                "DELETE FROM wiki_contributions WHERE tenant_id = ? AND source_id = ?",
                (ctx.tenant_id, source_id),
            )
            self._conn.execute(
                "DELETE FROM wiki_raw_sources WHERE tenant_id = ? AND source_id = ?",
                (ctx.tenant_id, source_id),
            )
            self._conn.commit()

        async with self._lock_for(ctx.tenant_id), self._global_lock:
            await self._run_db(_delete_raw_sync)
        return {"deleted": True, **fate}

    # ------------------------------------------------------------------
    # Compiled Wiki Pages, Links, Contributions & Revisions
    # ------------------------------------------------------------------
    async def save_page(
        self,
        page: WikiPageRecord,
        *,
        expected_version: int | None = None,
        reason: str = "compile",
        author_id: str = "system",
        allow_human_override: bool = False,
        contributions: list[WikiContribution] | None = None,
        caller_ctx: RequestContext | None = None,
    ) -> WikiPageRecord:
        """Atomically save Wiki page, update FTS5 + links + contributions, and write immutable revision."""
        fm = page.frontmatter
        def _save_sync() -> WikiPageRecord:
            from meowwiki.domain.errors import TenantAccessDeniedError

            existing_row = self._conn.execute(
                "SELECT version, markdown, locked_by_human, acl_roles FROM wiki_pages WHERE tenant_id = ? AND slug = ?",
                (fm.tenant_id, fm.slug),
            ).fetchone()

            if existing_row is not None:
                if caller_ctx is not None and "admin" not in caller_ctx.acl_roles:
                    existing_acl = frozenset(json.loads(existing_row["acl_roles"]))
                    if not caller_ctx.can_access_roles(existing_acl):
                        raise TenantAccessDeniedError(
                            f"Cannot overwrite restricted Wiki page '{fm.slug}' outside caller ACL roles."
                        )
                cur_ver = int(existing_row["version"])
                if expected_version is not None and cur_ver != expected_version:
                    raise OptimisticLockConflictError(
                        f"Wiki page '{fm.slug}' version mismatch: expected {expected_version}, actual {cur_ver}."
                    )
                if bool(existing_row["locked_by_human"]) and not allow_human_override:
                    raise OptimisticLockConflictError(
                        f"Wiki page '{fm.slug}' is locked_by_human=true; human override required."
                    )
                next_version = cur_ver + 1
            else:
                if expected_version is not None and expected_version != 0:
                    raise OptimisticLockConflictError(
                        f"Wiki page '{fm.slug}' does not exist yet (expected_version={expected_version})."
                    )
                next_version = 1

            now = datetime.now(UTC)
            updated_fm = fm.model_copy(update={"version": next_version, "updated_at": now})
            # Render candidate markdown BEFORE asserting human-locked blocks intact (fixes P0-17 Saga wipe!)
            rendered_md = render_wiki_markdown(updated_fm, page.body)
            if existing_row is not None:
                assert_human_locked_blocks_intact(
                    slug=fm.slug,
                    existing_markdown=str(existing_row["markdown"]),
                    candidate_markdown=rendered_md,
                    allow_human_override=allow_human_override,
                )
            final_page = WikiPageRecord(
                frontmatter=updated_fm,
                body=page.body,
                markdown=rendered_md,
            )

            cur = self._conn.cursor()
            try:
                cur.execute("BEGIN IMMEDIATE")
                cur.execute(
                    """
                    INSERT INTO wiki_pages (
                        tenant_id, slug, page_id, title, page_type, summary, aliases, tags,
                        status, confidence, sources, acl_roles, locked_by_human, valid_from,
                        valid_to, git_commit_sha, version, body, markdown, human_locked_hashes,
                        source_sha256, line_count, created_at, updated_at, last_verified
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT (tenant_id, slug) DO UPDATE SET
                        title = excluded.title,
                        page_type = excluded.page_type,
                        summary = excluded.summary,
                        aliases = excluded.aliases,
                        tags = excluded.tags,
                        status = excluded.status,
                        confidence = excluded.confidence,
                        sources = excluded.sources,
                        acl_roles = excluded.acl_roles,
                        locked_by_human = excluded.locked_by_human,
                        valid_from = excluded.valid_from,
                        valid_to = excluded.valid_to,
                        git_commit_sha = excluded.git_commit_sha,
                        version = excluded.version,
                        body = excluded.body,
                        markdown = excluded.markdown,
                        human_locked_hashes = excluded.human_locked_hashes,
                        source_sha256 = excluded.source_sha256,
                        line_count = excluded.line_count,
                        updated_at = excluded.updated_at,
                        last_verified = excluded.last_verified
                    """,
                    (
                        updated_fm.tenant_id,
                        updated_fm.slug,
                        updated_fm.id,
                        updated_fm.title,
                        updated_fm.type,
                        updated_fm.summary,
                        json.dumps(updated_fm.aliases, ensure_ascii=False),
                        json.dumps(updated_fm.tags, ensure_ascii=False),
                        updated_fm.status,
                        updated_fm.confidence,
                        json.dumps(updated_fm.sources, ensure_ascii=False),
                        json.dumps(sorted(set(updated_fm.acl_roles))),
                        int(updated_fm.locked_by_human),
                        updated_fm.valid_from.isoformat(),
                        updated_fm.valid_to.isoformat() if updated_fm.valid_to else None,
                        updated_fm.git_commit_sha,
                        updated_fm.version,
                        final_page.body,
                        final_page.markdown,
                        json.dumps(final_page.human_locked_hashes),
                        final_page.source_sha256,
                        final_page.line_count,
                        updated_fm.created_at.isoformat(),
                        updated_fm.updated_at.isoformat(),
                        updated_fm.last_verified.isoformat(),
                    ),
                )

                cur.execute(
                    "DELETE FROM wiki_pages_fts WHERE tenant_id = ? AND slug = ?",
                    (updated_fm.tenant_id, updated_fm.slug),
                )
                cur.execute(
                    """
                    INSERT INTO wiki_pages_fts (tenant_id, slug, title_tokens, alias_tokens, body_tokens)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (
                        updated_fm.tenant_id,
                        updated_fm.slug,
                        build_cjk_fts_tokens(f"{updated_fm.title} {updated_fm.summary}"),
                        build_cjk_fts_tokens(" ".join(updated_fm.aliases + updated_fm.tags)),
                        build_cjk_fts_tokens(final_page.body),
                    ),
                )

                cur.execute(
                    "DELETE FROM wiki_page_links WHERE tenant_id = ? AND source_slug = ?",
                    (updated_fm.tenant_id, updated_fm.slug),
                )
                for target in final_page.wikilinks:
                    cur.execute(
                        """
                        INSERT OR IGNORE INTO wiki_page_links (tenant_id, source_slug, target_slug)
                        VALUES (?, ?, ?)
                        """,
                        (updated_fm.tenant_id, updated_fm.slug, target),
                    )

                if contributions:
                    for contrib in contributions:
                        cur.execute(
                            """
                            INSERT INTO wiki_contributions (tenant_id, source_id, page_slug, source_sha256, updated_at)
                            VALUES (?, ?, ?, ?, ?)
                            ON CONFLICT (tenant_id, source_id, page_slug) DO UPDATE SET
                                source_sha256 = excluded.source_sha256,
                                updated_at = excluded.updated_at
                            """,
                            (
                                contrib.tenant_id,
                                contrib.source_id,
                                contrib.page_slug,
                                contrib.source_sha256,
                                contrib.updated_at.isoformat(),
                            ),
                        )

                rev = WikiPageRevision(
                    tenant_id=updated_fm.tenant_id,
                    slug=updated_fm.slug,
                    version=updated_fm.version,
                    markdown=final_page.markdown,
                    reason=reason,
                    author_id=author_id,
                    created_at=now,
                )
                cur.execute(
                    """
                    INSERT INTO wiki_page_revisions (
                        tenant_id, revision_id, slug, version, markdown, reason, author_id, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        rev.tenant_id,
                        rev.revision_id,
                        rev.slug,
                        rev.version,
                        rev.markdown,
                        rev.reason,
                        rev.author_id,
                        rev.created_at.isoformat(),
                    ),
                )
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise

            return final_page

        async with self._lock_for(fm.tenant_id), self._global_lock:
            return await self._run_db(_save_sync)

    async def get_page(self, ctx: RequestContext, slug: str) -> WikiPageRecord | None:
        def _get_sync() -> WikiPageRecord | None:
            row = self._conn.execute(
                "SELECT * FROM wiki_pages WHERE tenant_id = ? AND slug = ?",
                (ctx.tenant_id, slug),
            ).fetchone()
            if row is None:
                return None
            roles = frozenset(json.loads(row["acl_roles"]))
            if not ctx.can_access_roles(roles):
                return None
            link_rows = self._conn.execute(
                "SELECT target_slug FROM wiki_page_links WHERE tenant_id = ? AND source_slug = ? ORDER BY target_slug",
                (ctx.tenant_id, slug),
            ).fetchall()
            return self._row_to_page(row, [str(r["target_slug"]) for r in link_rows])

        async with self._global_lock:
            return await self._run_db(_get_sync)

    async def list_pages(
        self,
        ctx: RequestContext,
        *,
        page_type: str | None = None,
        tag: str | None = None,
        status: str | None = None,
        domain_prefix: str | None = None,
    ) -> list[WikiPageRecord]:
        clauses = ["tenant_id = ?"]
        params: list[Any] = [ctx.tenant_id]
        if page_type is not None:
            clauses.append("page_type = ?")
            params.append(page_type)
        if status is not None:
            clauses.append("status = ?")
            params.append(status)
        if domain_prefix is not None:
            clauses.append("slug LIKE ?")
            params.append(f"{domain_prefix.rstrip('/')}/%")

        sql = f"SELECT * FROM wiki_pages WHERE {' AND '.join(clauses)} ORDER BY slug"
        async with self._global_lock:
            rows = await self._run_db(lambda: self._conn.execute(sql, tuple(params)).fetchall())

        pages: list[WikiPageRecord] = []
        for r in rows:
            roles = frozenset(json.loads(r["acl_roles"]))
            if not ctx.can_access_roles(roles):
                continue
            p = self._row_to_page(r)
            if tag is not None and tag not in p.frontmatter.tags:
                continue
            pages.append(p)
        return pages

    async def delete_page(self, ctx: RequestContext, slug: str) -> bool:
        page = await self.get_page(ctx, slug)
        if page is None:
            return False

        def _del_sync() -> bool:
            self._conn.execute(
                "DELETE FROM wiki_pages_fts WHERE tenant_id = ? AND slug = ?",
                (ctx.tenant_id, slug),
            )
            cur = self._conn.execute(
                "DELETE FROM wiki_pages WHERE tenant_id = ? AND slug = ?",
                (ctx.tenant_id, slug),
            )
            self._conn.commit()
            return cur.rowcount > 0

        async with self._lock_for(ctx.tenant_id), self._global_lock:
            return await self._run_db(_del_sync)

    async def read_page_lines(
        self,
        ctx: RequestContext,
        slug: str,
        *,
        start_line: int = 1,
        end_line: int | None = None,
        max_bytes: int = 30720,
    ) -> tuple[str, str | None]:
        page = await self.get_page(ctx, slug)
        if page is None:
            return "", None
        lines = page.markdown.splitlines()
        safe_start = max(1, start_line)
        safe_end = min(len(lines), end_line) if end_line is not None else len(lines)
        if safe_start > len(lines) or safe_start > safe_end:
            return "", None
        formatted, next_line = utf8_truncate_lines(
            lines[safe_start - 1 : safe_end], start_line_no=safe_start, max_bytes=max_bytes
        )
        return formatted, (f"{slug}:{next_line}" if next_line is not None else None)

    async def get_backlinks(self, ctx: RequestContext, target_slug: str) -> list[str]:
        """Return ONLY authorized inbound linking pages (prevents existence side-channel leaks!)."""
        target = await self.get_page(ctx, target_slug)
        if target is None:
            return []
        async with self._global_lock:
            rows = await self._run_db(
                lambda: self._conn.execute(
                    """
                    SELECT p.slug, p.acl_roles
                    FROM wiki_page_links l
                    JOIN wiki_pages p ON p.tenant_id = l.tenant_id AND p.slug = l.source_slug
                    WHERE l.tenant_id = ? AND l.target_slug = ?
                    ORDER BY p.slug
                    """,
                    (ctx.tenant_id, target_slug),
                ).fetchall()
            )
        return [
            str(r["slug"])
            for r in rows
            if ctx.can_access_roles(frozenset(json.loads(r["acl_roles"])))
        ]

    async def list_revisions(self, ctx: RequestContext, slug: str) -> list[WikiPageRevision]:
        page = await self.get_page(ctx, slug)
        if page is None:
            return []
        async with self._global_lock:
            rows = await self._run_db(
                lambda: self._conn.execute(
                    """
                    SELECT * FROM wiki_page_revisions
                    WHERE tenant_id = ? AND slug = ?
                    ORDER BY version DESC
                    """,
                    (ctx.tenant_id, slug),
                ).fetchall()
            )
        authorized_revs: list[WikiPageRevision] = []
        for r in rows:
            raw_md = str(r["markdown"])
            try:
                rev_fm, _ = parse_wiki_markdown(raw_md)
            except Exception:
                continue
            if not ctx.can_access_roles(frozenset(rev_fm.acl_roles)):
                continue
            authorized_revs.append(
                WikiPageRevision(
                    revision_id=r["revision_id"],
                    tenant_id=r["tenant_id"],
                    slug=r["slug"],
                    version=int(r["version"]),
                    markdown=raw_md,
                    reason=r["reason"],
                    author_id=r["author_id"],
                    created_at=datetime.fromisoformat(r["created_at"]),
                )
            )
        return authorized_revs

    async def rollback_page(
        self,
        ctx: RequestContext,
        slug: str,
        *,
        target_version: int,
        author_id: str | None = None,
        allow_human_override: bool = False,
    ) -> WikiPageRecord:
        """1-click rollback to a prior authorized immutable revision snapshot (never downgrades ACL)."""
        from meowwiki.domain.errors import TenantAccessDeniedError

        if allow_human_override and "admin" not in ctx.acl_roles:
            raise TenantAccessDeniedError("Admin role required for human override rollback.")
        revs = await self.list_revisions(ctx, slug)
        chosen = next((r for r in revs if r.version == target_version), None)
        if chosen is None:
            raise ValueError(f"Revision v{target_version} not found for wiki page '{slug}'.")
        fm, body = parse_wiki_markdown(chosen.markdown)
        if not ctx.can_access_roles(frozenset(fm.acl_roles)):
            raise TenantAccessDeniedError("Cannot rollback to a revision outside caller ACL roles.")
        restored = WikiPageRecord(frontmatter=fm, body=body)
        return await self.save_page(
            restored,
            reason=f"rollback_to_v{target_version}",
            author_id=author_id or ctx.user_id,
            allow_human_override=allow_human_override,
            caller_ctx=ctx,
        )

    # ------------------------------------------------------------------
    # Zero-Vector CJK-Safe FTS5 Search (Tenant & ACL Pre-Filtered)
    # ------------------------------------------------------------------
    async def fts_search(
        self,
        ctx: RequestContext,
        query: str,
        *,
        top_k: int = 10,
        page_type: str | None = None,
        tag: str | None = None,
    ) -> list[tuple[WikiPageRecord, float]]:
        """SQLite FTS5 BM25 search with CJK bigram + exact model tokens & strict ACL Pre-Filtering."""
        match_expr = build_fts5_match_query(query)
        if not match_expr:
            return []

        allowed_roles = sorted(ctx.acl_roles | {"public"})
        role_placeholders = ", ".join("?" for _ in allowed_roles)
        sql_clauses = [
            "f.tenant_id = ?",
            "wiki_pages_fts MATCH ?",
            (
                f"(json_valid(p.acl_roles) AND json_type(p.acl_roles) = 'array' "
                f"AND EXISTS (SELECT 1 FROM json_each(p.acl_roles) AS r WHERE r.value IN ({role_placeholders})))"
            ),
        ]
        sql_params: list[Any] = [ctx.tenant_id, match_expr, *allowed_roles]
        if page_type is not None:
            sql_clauses.append("p.page_type = ?")
            sql_params.append(page_type)
        if tag is not None:
            sql_clauses.append("EXISTS (SELECT 1 FROM json_each(p.tags) AS t WHERE t.value = ?)")
            sql_params.append(tag)
        sql_params.append(max(top_k * 4, 30))

        async with self._global_lock:
            rows = await self._run_db(
                lambda: self._conn.execute(
                    f"""
                    SELECT p.*, bm25(wiki_pages_fts, 0.0, 0.0, 3.0, 2.5, 1.0) AS raw_bm25
                    FROM wiki_pages_fts f
                    JOIN wiki_pages p ON p.tenant_id = f.tenant_id AND p.slug = f.slug
                    WHERE {' AND '.join(sql_clauses)}
                    ORDER BY raw_bm25 ASC
                    LIMIT ?
                    """,
                    tuple(sql_params),
                ).fetchall()
            )

        scored: list[tuple[WikiPageRecord, float]] = []
        raw_vals: list[float] = []
        candidates: list[tuple[WikiPageRecord, float]] = []
        for r in rows:
            roles = frozenset(json.loads(r["acl_roles"]))
            if not ctx.can_access_roles(roles):
                continue
            page = self._row_to_page(r)
            # SQLite bm25() returns negative numbers (more negative = stronger match)
            pos_score = abs(float(r["raw_bm25"]))
            candidates.append((page, pos_score))
            raw_vals.append(pos_score)

        if not candidates:
            return []

        # Compute IDF-weighted high-precision coverage across candidates so rare terms
        # (e.g. "应急", "审批", "sla", "故障码") beat generic terms ("系统", "24")!
        q_tokens = set(extract_precision_tokens(query))
        page_token_sets = [
            set(
                extract_precision_tokens(
                    f"{page.frontmatter.title} {' '.join(page.frontmatter.aliases)} {page.body}"
                )
            )
            for page, _ in candidates
        ]
        n_docs = len(candidates)
        df: dict[str, int] = {
            t: sum(1 for pset in page_token_sets if t in pset) for t in q_tokens
        }
        idf: dict[str, float] = {
            t: (1.0 + (n_docs / (1.0 + df[t]))) for t in q_tokens
        }
        total_idf = sum(idf.values()) or 1.0

        for (page, bm25_mag), p_tokens in zip(candidates, page_token_sets, strict=True):
            matched_idf = sum(idf[t] for t in q_tokens if t in p_tokens)
            idf_coverage = matched_idf / total_idf
            norm_bm25 = bm25_mag / (bm25_mag + 6.0)
            combined = min(1.0, 0.78 * idf_coverage + 0.22 * norm_bm25)
            scored.append((page, round(combined, 6)))

        scored.sort(key=lambda pair: pair[1], reverse=True)
        return scored[:top_k]

    # ------------------------------------------------------------------
    # Dynamic ACL-Filtered `index.md`, `sub-index/<domain>.md`, `log.md`
    # ------------------------------------------------------------------
    async def render_index_md(self, ctx: RequestContext) -> str:
        """Render ACL-filtered root `index.md` with <=50-char high-density summaries."""
        pages = await self.list_pages(ctx)
        lines = [
            f"# Wiki Index (`{ctx.tenant_id}`)",
            "",
            f"> Total authorized pages: {len(pages)}",
            "",
        ]
        by_type: dict[str, list[WikiPageRecord]] = defaultdict(list)
        for p in pages:
            by_type[p.frontmatter.type].append(p)

        for ptype in ("source", "entity", "concept", "synthesis", "decision"):
            group = by_type.get(ptype)
            if not group:
                continue
            lines.append(f"## {ptype}")
            for p in group:
                summary = p.frontmatter.summary or p.frontmatter.title
                aliases_str = f" (aliases: {', '.join(p.frontmatter.aliases[:3])})" if p.frontmatter.aliases else ""
                lines.append(f"- [[{p.frontmatter.slug}|{p.frontmatter.title}]]: {summary[:50]}{aliases_str}")
            lines.append("")
        return "\n".join(lines).strip() + "\n"

    async def render_sub_index_md(self, ctx: RequestContext, domain: str) -> str:
        pages = await self.list_pages(ctx, domain_prefix=domain)
        lines = [f"# Sub-Index: `{domain}`", ""]
        for p in pages:
            summary = p.frontmatter.summary or p.frontmatter.title
            lines.append(f"- [[{p.frontmatter.slug}|{p.frontmatter.title}]]: {summary[:50]}")
        return "\n".join(lines).strip() + "\n"

    async def append_log(self, entry: WikiLogEntry) -> WikiLogEntry:
        def _log_sync() -> None:
            self._conn.execute(
                """
                INSERT INTO wiki_log_entries (
                    tenant_id, entry_id, operation, summary, affected_slugs, created_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    entry.tenant_id,
                    entry.entry_id,
                    entry.operation,
                    entry.summary,
                    json.dumps(entry.affected_slugs, ensure_ascii=False),
                    entry.created_at.isoformat(),
                ),
            )
            self._conn.commit()

        async with self._lock_for(entry.tenant_id), self._global_lock:
            await self._run_db(_log_sync)
        return entry

    async def list_logs(self, ctx: RequestContext, *, limit: int = 50) -> list[WikiLogEntry]:
        safe_limit = max(1, min(int(limit), 500))

        def _query() -> tuple[list[sqlite3.Row], dict[str, frozenset[str]]]:
            rows = self._conn.execute(
                """
                SELECT * FROM wiki_log_entries
                WHERE tenant_id = ?
                ORDER BY created_at DESC LIMIT ?
                """,
                (ctx.tenant_id, safe_limit * 2),
            ).fetchall()
            page_acls = {
                str(r["slug"]): frozenset(json.loads(r["acl_roles"]))
                for r in self._conn.execute(
                    "SELECT slug, acl_roles FROM wiki_pages WHERE tenant_id = ?",
                    (ctx.tenant_id,),
                ).fetchall()
            }
            return rows, page_acls

        async with self._global_lock:
            rows, page_acls = await self._run_db(_query)

        out: list[WikiLogEntry] = []
        for r in rows:
            slugs = json.loads(r["affected_slugs"])
            if "admin" not in ctx.acl_roles and any(
                (s in page_acls and not ctx.can_access_roles(page_acls[s])) for s in slugs
            ):
                continue
            out.append(
                WikiLogEntry(
                    entry_id=r["entry_id"],
                    tenant_id=r["tenant_id"],
                    operation=r["operation"],
                    summary=r["summary"],
                    affected_slugs=slugs,
                    created_at=datetime.fromisoformat(r["created_at"]),
                )
            )
            if len(out) >= safe_limit:
                break
        return out

    async def render_log_md(self, ctx: RequestContext, *, limit: int = 100) -> str:
        logs = await self.list_logs(ctx, limit=limit)
        lines = ["# Wiki Changelog (`log.md`)", ""]
        for entry in logs:
            date_str = entry.created_at.strftime("%Y-%m-%d %H:%M UTC")
            slugs_str = ", ".join(f"[[{s}]]" for s in entry.affected_slugs)
            lines.append(f"## [{date_str}] {entry.operation} | {entry.summary}")
            if slugs_str:
                lines.append(f"- Affected: {slugs_str}")
            lines.append("")
        return "\n".join(lines).strip() + "\n"

    # ------------------------------------------------------------------
    # HITL Review Queue
    # ------------------------------------------------------------------
    async def create_review(self, item: WikiReviewItem) -> WikiReviewItem:
        def _create_rev_sync() -> None:
            self._conn.execute(
                """
                INSERT INTO wiki_review_queue (
                    tenant_id, review_id, kind, slug, severity, summary,
                    diff_preview, status, created_at, resolved_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    item.tenant_id,
                    item.review_id,
                    item.kind,
                    item.slug,
                    item.severity,
                    item.summary,
                    item.diff_preview,
                    item.status,
                    item.created_at.isoformat(),
                    item.resolved_at.isoformat() if item.resolved_at else None,
                ),
            )
            self._conn.commit()

        async with self._lock_for(item.tenant_id), self._global_lock:
            await self._run_db(_create_rev_sync)
        return item

    async def list_reviews(
        self,
        ctx: RequestContext,
        *,
        status: str | None = "open",
    ) -> list[WikiReviewItem]:
        sql = """
            SELECT q.*, p.acl_roles AS page_acl_roles
            FROM wiki_review_queue q
            LEFT JOIN wiki_pages p ON p.tenant_id = q.tenant_id AND p.slug = q.slug
            WHERE q.tenant_id = ?
        """
        params: list[Any] = [ctx.tenant_id]
        if status is not None:
            sql += " AND q.status = ?"
            params.append(status)
        sql += " ORDER BY q.created_at DESC"
        async with self._global_lock:
            rows = await self._run_db(lambda: self._conn.execute(sql, tuple(params)).fetchall())
        out: list[WikiReviewItem] = []
        for r in rows:
            if "admin" not in ctx.acl_roles and r["page_acl_roles"] is not None:
                page_acl = frozenset(json.loads(r["page_acl_roles"]))
                if not ctx.can_access_roles(page_acl):
                    continue
            out.append(
                WikiReviewItem(
                    review_id=r["review_id"],
                    tenant_id=r["tenant_id"],
                    kind=r["kind"],
                    slug=r["slug"],
                    severity=r["severity"],
                    summary=r["summary"],
                    diff_preview=r["diff_preview"],
                    status=r["status"],
                    created_at=datetime.fromisoformat(r["created_at"]),
                    resolved_at=datetime.fromisoformat(r["resolved_at"]) if r["resolved_at"] else None,
                )
            )
        return out

    async def resolve_review(self, ctx: RequestContext, review_id: str, *, status: str = "resolved") -> bool:
        now = datetime.now(UTC).isoformat()

        def _resolve_sync() -> bool:
            cur = self._conn.execute(
                """
                UPDATE wiki_review_queue SET status = ?, resolved_at = ?
                WHERE tenant_id = ? AND review_id = ?
                """,
                (status, now, ctx.tenant_id, review_id),
            )
            self._conn.commit()
            return cur.rowcount > 0

        async with self._lock_for(ctx.tenant_id), self._global_lock:
            return await self._run_db(_resolve_sync)
