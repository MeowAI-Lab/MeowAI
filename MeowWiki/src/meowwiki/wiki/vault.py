"""Bidirectional Obsidian-Compatible Markdown Vault Exporter & Importer.

Enables humans to browse, visualize `[[wikilinks]]` graphs, and edit
`<!-- human-locked: start/end -->` sections directly inside Obsidian while
keeping `SQLiteWikiStore` / PostgreSQL as the multi-replica authoritative store.
"""

from __future__ import annotations

import asyncio
import os
import tempfile
from pathlib import Path
from typing import Any

from meowwiki.domain.context import RequestContext
from meowwiki.wiki.models import WikiLogEntry, WikiPageRecord, parse_wiki_markdown
from meowwiki.wiki.raw_store import (
    is_sensitive_or_excluded_path,
    resolve_within_root,
    safe_utf8_filename,
)
from meowwiki.wiki.store import SQLiteWikiStore

DEFAULT_WIKI_SCHEMA_MD = """# MeowRAG Enterprise LLM Wiki Constitution (`SCHEMA.md`)

1. `raw/` is strictly READ-ONLY immutable primary evidence; automated agents MUST NEVER modify or delete files under `raw/`.
2. Every compiled page under `wiki/` MUST declare valid YAML Frontmatter (`id`, `slug`, `title`, `type`, `aliases`, `tags`, `status`, `confidence`, `sources`, `tenant_id`, `acl_roles`, `version`).
3. Facts from primary sources MUST carry `[src: raw/...]`; cross-document extrapolations MUST carry `[inferred]`; unresolved items go to `## Open Questions` with `[open-question]`.
4. Sections wrapped in `<!-- human-locked: start --> ... <!-- human-locked: end -->` are human-owned and CANNOT be altered by automated agents.
5. Keep every compiled Wiki page <= 400 lines; split oversized topics into hub + atomic sub-pages linked via `[[wikilinks]]`.
"""

_GENERATED_ROOT_FILES: frozenset[str] = frozenset({"index.md", "overview.md", "log.md"})


def _atomic_write_text(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".tmp_wiki_", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


class ObsidianVaultSync:
    """Bidirectional atomic export/import between SQLiteWikiStore and an Obsidian Markdown Vault."""

    def __init__(self, store: SQLiteWikiStore) -> None:
        self._store = store

    async def export_vault(
        self,
        ctx: RequestContext,
        vault_dir: str | Path,
        *,
        schema_md: str = DEFAULT_WIKI_SCHEMA_MD,
    ) -> dict[str, Any]:
        """Export authorized tenant `raw/` sources and `wiki/` pages atomically into an Obsidian vault."""
        sources = await self._store.list_raw_sources(ctx)
        pages = await self._store.list_pages(ctx)
        index_md = await self._store.render_index_md(ctx)
        log_md = await self._store.render_log_md(ctx)

        domains = sorted({p.frontmatter.slug.split("/", 1)[0] for p in pages if "/" in p.frontmatter.slug})
        sub_indexes: dict[str, str] = {}
        for dom in domains:
            sub_indexes[dom] = await self._store.render_sub_index_md(ctx, dom)

        def _write_all() -> dict[str, Any]:
            root = Path(vault_dir).resolve()
            root.mkdir(parents=True, exist_ok=True)
            _atomic_write_text(resolve_within_root(root, "SCHEMA.md"), schema_md)
            _atomic_write_text(resolve_within_root(root, "wiki/index.md"), index_md)
            _atomic_write_text(resolve_within_root(root, "wiki/log.md"), log_md)

            for dom, content in sub_indexes.items():
                _atomic_write_text(resolve_within_root(root, f"wiki/sub-index/{dom}.md"), content)

            raw_written = 0
            for src in sources:
                fname = safe_utf8_filename(src.source_id, suffix=".md")
                target = resolve_within_root(root, f"raw/sources/{fname}")
                _atomic_write_text(target, src.content)
                raw_written += 1

            pages_written = 0
            for page in pages:
                rel = f"wiki/{page.frontmatter.slug.strip('/')}.md"
                target = resolve_within_root(root, rel)
                _atomic_write_text(target, page.markdown)
                pages_written += 1

            return {
                "vault_dir": str(root),
                "raw_sources_exported": raw_written,
                "wiki_pages_exported": pages_written,
                "sub_indexes_exported": len(sub_indexes),
            }

        return await asyncio.to_thread(_write_all)

    async def import_human_edits(
        self,
        ctx: RequestContext,
        vault_dir: str | Path,
    ) -> dict[str, Any]:
        """Import human-edited Markdown pages from an Obsidian vault back into SQLiteWikiStore.

        Permits human updates to `<!-- human-locked -->` blocks (refreshing their SHA-256 hashes),
        strictly enforces tenant scope, and skips excluded/sensitive files via `fnmatch`.
        """
        def _scan_files() -> list[tuple[str, str]]:
            root = Path(vault_dir).resolve()
            wiki_root = resolve_within_root(root, "wiki")
            if not wiki_root.exists():
                return []
            found: list[tuple[str, str]] = []
            for path in sorted(wiki_root.rglob("*.md")):
                rel_from_vault = path.relative_to(root).as_posix()
                rel_from_wiki = path.relative_to(wiki_root).as_posix()
                if rel_from_wiki in _GENERATED_ROOT_FILES or rel_from_wiki.startswith("sub-index/"):
                    continue
                if is_sensitive_or_excluded_path(rel_from_vault):
                    continue
                # Verify real path stays within vault root (blocks symlinks escaping root)
                resolve_within_root(root, rel_from_vault)
                found.append((rel_from_wiki, path.read_text(encoding="utf-8")))
            return found

        scanned = await asyncio.to_thread(_scan_files)
        imported_slugs: list[str] = []
        skipped_unchanged = 0

        for _rel, raw_md in scanned:
            fm, body = parse_wiki_markdown(raw_md)
            if fm.tenant_id != ctx.tenant_id:
                continue
            if not ctx.can_access_roles(frozenset(fm.acl_roles)):
                continue

            existing = await self._store.get_page(ctx, fm.slug)
            if existing is not None:
                efm = existing.frontmatter
                same_body = existing.body.strip() == body.strip()
                same_meta = (
                    efm.title == fm.title
                    and efm.summary == fm.summary
                    and efm.status == fm.status
                    and efm.confidence == fm.confidence
                    and sorted(efm.tags) == sorted(fm.tags)
                    and sorted(efm.aliases) == sorted(fm.aliases)
                    and sorted(efm.acl_roles) == sorted(fm.acl_roles)
                    and efm.locked_by_human == fm.locked_by_human
                )
                if same_body and same_meta:
                    skipped_unchanged += 1
                    continue

            rec = WikiPageRecord(frontmatter=fm, body=body)
            saved = await self._store.save_page(
                rec,
                reason="human_obsidian_vault_import",
                author_id=ctx.user_id,
                allow_human_override=bool(ctx.acl_roles & {"admin", "steward", "engineer"}),
                caller_ctx=ctx,
            )
            imported_slugs.append(saved.frontmatter.slug)

        if imported_slugs:
            await self._store.append_log(
                WikiLogEntry(
                    tenant_id=ctx.tenant_id,
                    operation="edit",
                    summary=f"Imported {len(imported_slugs)} human edit(s) from Obsidian vault",
                    affected_slugs=imported_slugs,
                )
            )

        return {
            "imported_count": len(imported_slugs),
            "imported_slugs": imported_slugs,
            "skipped_unchanged": skipped_unchanged,
        }
