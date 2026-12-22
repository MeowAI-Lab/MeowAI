"""Reverse-Export Enterprise Wiki into a Portable `SKILL.md` + `references/` ZIP Pack (OpenDeepWiki pattern).

Enables ANY external Coding Agent (Claude Code, Cursor, Codex, OpenClaw) to mount
your compiled tenant/ACL-authorized Enterprise Wiki offline as a standard Agent Skill.
"""

from __future__ import annotations

import io
import re
import zipfile
from typing import Any

import yaml

from meowwiki.domain.context import RequestContext
from meowwiki.wiki.models import WikiSchemaError
from meowwiki.wiki.raw_store import safe_utf8_filename
from meowwiki.wiki.search import WikiSearchEngine
from meowwiki.wiki.store import SQLiteWikiStore
from meowwiki.wiki.vault import DEFAULT_WIKI_SCHEMA_MD

_SAFE_SKILL_NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


async def export_wiki_skill_zip(
    ctx: RequestContext,
    *,
    store: SQLiteWikiStore,
    search_engine: WikiSearchEngine,
    skill_name: str = "enterprise-wiki-kb",
    description_scope: str = "Querying compiled enterprise Wiki pages, product entities, SOPs, and verified raw sources.",
) -> tuple[bytes, dict[str, Any]]:
    """Build an ACL-filtered portable `SKILL.md` + `references/` ZIP archive in memory."""
    if not _SAFE_SKILL_NAME_RE.match(skill_name):
        raise WikiSchemaError(
            f"Invalid skill_name {skill_name!r}: must match ^[A-Za-z0-9_-]{{1,64}}$."
        )
    pages = await store.list_pages(ctx)
    raw_sources = await store.list_raw_sources(ctx)
    index_md = await store.render_index_md(ctx)
    docmap = await search_engine.build_docmap(ctx)

    top_nodes = docmap.get("nodes", [])[:15]
    nav_rows = "\n".join(
        f"| `{n['slug']}` | {n['type']} | {n['pagerank']:.4f} | {str(n['summary'])[:48]} |"
        for n in top_nodes
    )

    fm_yaml = yaml.safe_dump(
        {
            "name": skill_name,
            "description": (
                f"USE FOR: {description_scope}\n"
                "DO NOT USE FOR: Inventing unverified specs, editing immutable raw/ sources, "
                "or bypassing tenant ACL boundaries."
            ),
        },
        sort_keys=False,
        allow_unicode=True,
    ).strip()

    skill_md = f"""---
{fm_yaml}
---

# {skill_name} (Exported from MeowWiki Enterprise LLM Wiki)

**CORE RULES (First 512 chars — mandatory):**
1. Start with `references/wiki/index.md` to locate 2-4 relevant pages; never scan every file blindly.
2. Follow `[[wikilinks]]` 1-2 hops for related entities/concepts; verify exact numbers/clauses in `references/raw/sources/`.
3. Preserve `[src]` vs `[inferred]` distinction; flag any `status: contested` or `confidence: low` page for human review.
4. Tenant scope of this export: `{ctx.tenant_id}` (ACL-filtered at export time).

## High-Importance Pages (Personalized PageRank DocMap)

| Slug | Type | PageRank | Summary |
|---|---|---:|---|
{nav_rows or "| *(empty)* | - | 0.0 | No pages compiled yet |"}

## Directory Layout

- `references/SCHEMA.md` — Wiki constitution & Frontmatter contract
- `references/wiki/index.md` — Authorized catalog of {len(pages)} compiled Wiki pages
- `references/wiki/<slug>.md` — Individual compiled Wiki pages
- `references/raw/sources/<source_id>.md` — Immutable primary truth anchors ({len(raw_sources)} sources)
"""

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("SKILL.md", skill_md.encode("utf-8"))
        zf.writestr("references/SCHEMA.md", DEFAULT_WIKI_SCHEMA_MD.encode("utf-8"))
        zf.writestr("references/wiki/index.md", index_md.encode("utf-8"))

        for page in pages:
            rel_slug = page.frontmatter.slug.replace("\\", "/").strip("/")
            if not rel_slug or ".." in rel_slug.split("/") or rel_slug.startswith("/"):
                continue
            zf.writestr(f"references/wiki/{rel_slug}.md", page.markdown.encode("utf-8"))

        for src in raw_sources:
            fname = safe_utf8_filename(src.source_id, suffix=".md")
            zf.writestr(f"references/raw/sources/{fname}", src.content.encode("utf-8"))

    zip_bytes = buf.getvalue()
    meta = {
        "skill_name": skill_name,
        "tenant_id": ctx.tenant_id,
        "pages_included": len(pages),
        "raw_sources_included": len(raw_sources),
        "zip_bytes": len(zip_bytes),
    }
    return zip_bytes, meta
