"""5-Step Fan-Out Wiki Ingest Compiler, Mermaid Normalizer, Conflict Escalation & Source Retraction.

Absorbs:
- LLMWiki 3-layer anti-shrink merge (Frontmatter union + 70% floor + immutable scalar lock)
  and `decidePageFate` source-deletion cascade.
- RAGFlow `WikiContribution` per-source tracking.
- WeKnora optimistic-lock write snapshots and receipt tracking.
- OpenDeepWiki deterministic `MermaidMarkdownNormalizer`.
- Ch 06 explicit `contested` / `superseded` evolution (NEVER silently overwrite conflicts!).
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Any

from meowwiki.domain.context import RequestContext
from meowwiki.wiki.compiler import WikiShrinkViolationError, anti_shrink_merge
from meowwiki.wiki.models import (
    RawSource,
    WikiContribution,
    WikiFrontmatter,
    WikiLogEntry,
    WikiPageRecord,
    WikiReviewItem,
)
from meowwiki.wiki.store import SQLiteWikiStore

_SKU_OR_ERR_RE = re.compile(r"\b(?:[A-Z]{2,5}-[A-Z0-9-]+|ERR-[A-Z0-9-]+)\b")
_PROTOCOL_RE = re.compile(r"\b(?:PROTO-[A-Z0-9]+|HTTP/2|MQTT|gRPC|REST|GraphQL|OAuth2)\b", re.IGNORECASE)
_WARRANTY_CLAIM_RE = re.compile(r"([A-Z]{2,5}-[A-Z0-9-]+)[^\n。]*?(\d+)\s*年[^\n。]*?质保")
_MERMAID_BLOCK_RE = re.compile(r"(```mermaid\s*\n)(.*?)(\n```)", re.DOTALL)
_UNQUOTED_NODE_RE = re.compile(r"(\b[A-Za-z0-9_]+)\[([^\"\]\n]*[()/:][^\"\]\n]*)\]")


def normalize_mermaid_blocks(markdown: str) -> str:
    """Deterministic Mermaid normalizer quoting labels with special chars & stripping HTML tags."""
    def _clean_block(match: re.Match[str]) -> str:
        prefix, body, suffix = match.group(1), match.group(2), match.group(3)
        # Strip inline HTML tags like <br/> that break strict Mermaid renderers
        body = re.sub(r"<br\s*/?>", " / ", body, flags=re.IGNORECASE)
        body = re.sub(r"<[^>]+>", "", body)
        # Quote unquoted node labels containing parentheses, slashes, or colons
        body = _UNQUOTED_NODE_RE.sub(lambda m: f'{m.group(1)}["{m.group(2).strip()}"]', body)
        return f"{prefix}{body}{suffix}"

    return _MERMAID_BLOCK_RE.sub(_clean_block, markdown)


def _slugify_segment(text: str) -> str:
    """Collision-free slugifier: preserves pure ASCII slugs, appends 8-hex SHA-256 for CJK/non-ASCII."""
    import hashlib

    raw = text.strip()
    ascii_stem = re.sub(r"[^a-zA-Z0-9_-]+", "-", raw.lower()).strip("-")
    has_non_ascii = any(ord(ch) > 127 for ch in raw)
    if ascii_stem and not has_non_ascii:
        return ascii_stem
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:8]
    return f"{ascii_stem}-{digest}" if ascii_stem else f"doc-{digest}"


def _extract_summary(title: str, content: str) -> str:
    for line in content.splitlines():
        clean = line.strip().lstrip("#-* ").strip()
        if len(clean) >= 8 and clean != title:
            return clean[:50]
    return title[:50]


class WikiIngestEngine:
    """Zero-vector 5-step fan-out Wiki compiler with anti-shrink, conflict detection & retraction."""

    def __init__(
        self,
        store: SQLiteWikiStore,
        *,
        max_lines_per_page: int = 400,
        retention_floor: float = 0.70,
        max_fanout_entities: int = 12,
    ) -> None:
        self._store = store
        self._max_lines = max_lines_per_page
        self._retention_floor = retention_floor
        self._max_fanout = max_fanout_entities

    async def ingest_source(
        self,
        ctx: RequestContext,
        source: RawSource,
        *,
        force_recompile: bool = False,
        force_shrink: bool = False,
    ) -> dict[str, Any]:
        """5-step fan-out compilation of an immutable RawSource into `sources/` + `entities/` pages."""
        if source.tenant_id != ctx.tenant_id or not ctx.can_access_roles(source.acl_roles):
            raise PermissionError("Cannot ingest raw source outside caller's tenant/ACL boundary.")

        # Step 1: Store immutable raw source (SHA-256 dedup, ACL-checked against existing row)
        saved_raw, changed = await self._store.put_raw_source(source, caller_ctx=ctx)
        if not changed and not force_recompile:
            return {
                "source_id": source.source_id,
                "action": "skipped_unchanged",
                "affected_slugs": [],
                "conflicts_detected": 0,
            }

        skus_and_errs = sorted(set(_SKU_OR_ERR_RE.findall(saved_raw.content)))
        protocols = sorted({re.sub(r"\s+", " ", p).strip() for p in _PROTOCOL_RE.findall(saved_raw.content)})
        entity_targets = skus_and_errs[: self._max_fanout]

        affected_slugs: list[str] = []
        conflicts_detected = 0
        source_slug = f"sources/{_slugify_segment(saved_raw.source_id)}"

        is_restricted_source = "public" not in saved_raw.acl_roles
        acl_suffix = (
            "--" + "_".join(sorted(saved_raw.acl_roles)[:2])
            if is_restricted_source and saved_raw.acl_roles
            else ""
        )

        # Step 2: Compile 1:1 `sources/<id>` summary page
        entity_links = [f"entities/{_slugify_segment(e)}{acl_suffix}" for e in entity_targets]
        src_facts: list[str] = []
        for idx, line in enumerate(saved_raw.content.splitlines(), start=1):
            stripped = line.strip()
            if stripped and not stripped.startswith("#"):
                src_facts.append(f"- [src: {saved_raw.rel_path}#L{idx}] {stripped.lstrip('- ')}")
        src_facts = src_facts[: max(10, self._max_lines - 30)]

        inferred_links = (
            ", ".join(f"[[{slug}|{ent}]]" for slug, ent in zip(entity_links, entity_targets, strict=True))
            if entity_links
            else "暂无跨页实体关联"
        )
        source_body = normalize_mermaid_blocks(
            f"# {saved_raw.title}\n\n"
            "## 已核验原文事实 ([src])\n"
            + "\n".join(src_facts)
            + "\n\n## 关联实体与概念 ([inferred])\n"
            + f"- [inferred] 本文涉及核心实体：{inferred_links}\n"
        )

        existing_src_page = await self._store.get_page(ctx, source_slug)
        source_page = await self._merge_and_save_page(
            ctx=ctx,
            existing=existing_src_page,
            slug=source_slug,
            title=saved_raw.title,
            page_type="source",
            summary=_extract_summary(saved_raw.title, saved_raw.content),
            aliases=[saved_raw.source_id, *skus_and_errs[:4]],
            tags=[saved_raw.category, *[_slugify_segment(p) for p in protocols[:4]]],
            new_sources=[saved_raw.rel_path],
            acl_roles=sorted(saved_raw.acl_roles),
            candidate_body=source_body,
            raw_source=saved_raw,
            force_shrink=force_shrink,
        )
        affected_slugs.append(source_page.frontmatter.slug)

        # Step 3 & 4: Fan-out update linked entity pages + explicit conflict/contradiction detection!
        # SECURITY INVARIANT (W-07): A restricted/confidential source (lacking 'public') routes to
        # its role-scoped entity slug (`acl_suffix`) so it NEVER contaminates a public entity page!
        for ent in entity_targets:
            ent_slug = f"entities/{_slugify_segment(ent)}{acl_suffix}"
            raw_lines = saved_raw.content.splitlines()
            matching_lines: list[str] = []
            in_entity_section_level: int | None = None
            for idx, line in enumerate(raw_lines, start=1):
                h_match = re.match(r"^(#{1,6})\s+", line)
                if h_match:
                    lvl = len(h_match.group(1))
                    if ent in line:
                        in_entity_section_level = lvl
                        matching_lines.append(
                            f"- [src: {saved_raw.rel_path}#L{idx}] {line.strip().lstrip('#-* ')}"
                        )
                        continue
                    if in_entity_section_level is not None and lvl <= in_entity_section_level:
                        in_entity_section_level = None

                if in_entity_section_level is not None or ent in line:
                    clean_ln = line.strip()
                    if clean_ln:
                        matching_lines.append(
                            f"- [src: {saved_raw.rel_path}#L{idx}] {clean_ln.lstrip('#-* ')}"
                        )
            if not matching_lines:
                continue

            existing_ent = await self._store.get_page(ctx, ent_slug)
            conflict_note = ""
            page_status: str = "active"

            # Check numeric warranty contradiction against existing entity page (NEVER silently overwrite!)
            if existing_ent is not None:
                old_years = {y for sku, y in _WARRANTY_CLAIM_RE.findall(existing_ent.body) if sku == ent}
                new_years = {y for sku, y in _WARRANTY_CLAIM_RE.findall("\n".join(matching_lines)) if sku == ent}
                if old_years and new_years and old_years != new_years:
                    conflicts_detected += 1
                    page_status = "contested"
                    conflict_note = (
                        "\n\n## Contested / Disagreements\n"
                        f"- [open-question] 检测到 {ent} 质保年限跨源冲突："
                        f"既有记录 {sorted(old_years)} 年 vs 新来源 `{saved_raw.rel_path}` 声称 {sorted(new_years)} 年，待人工复核裁决。\n"
                    )
                    await self._store.create_review(
                        WikiReviewItem(
                            tenant_id=ctx.tenant_id,
                            kind="contradiction",
                            slug=ent_slug,
                            severity="HIGH",
                            summary=f"实体 {ent} 质保年限冲突 ({sorted(old_years)} vs {sorted(new_years)})",
                            diff_preview="\n".join(matching_lines[:3]),
                        )
                    )

            if existing_ent is not None:
                # Preserve existing verified lines + append new source facts (anti-shrink & anti-silent-overwrite)
                existing_lines = existing_ent.body.strip()
                new_lines_only = [ln for ln in matching_lines if ln not in existing_lines]
                merged_body = existing_lines
                if new_lines_only:
                    merged_body += f"\n\n### 来自 [[{source_slug}|{saved_raw.title}]] 的补充事实\n" + "\n".join(new_lines_only)
                merged_body += conflict_note
            else:
                merged_body = (
                    f"# {ent}\n\n"
                    "## 已核验原文事实 ([src])\n"
                    + "\n".join(matching_lines)
                    + f"\n\n## 来源索引 ([inferred])\n- [inferred] 主来源文档：[[{source_slug}|{saved_raw.title}]]\n"
                    + conflict_note
                )

            merged_body = normalize_mermaid_blocks(merged_body)
            # Enforce <= max_lines cap safely
            body_lines = merged_body.splitlines()
            if len(body_lines) > self._max_lines - 25:
                merged_body = "\n".join(body_lines[: self._max_lines - 25])

            if existing_ent is not None:
                existing_acl = set(existing_ent.frontmatter.acl_roles)
                raw_acl = set(saved_raw.acl_roles)
                if "public" not in existing_acl or "public" not in raw_acl:
                    ex_non_pub = existing_acl - {"public"}
                    rw_non_pub = raw_acl - {"public"}
                    common_non_pub = ex_non_pub & rw_non_pub
                    if common_non_pub:
                        merged_acl = sorted(common_non_pub)
                    elif ex_non_pub and rw_non_pub:
                        merged_acl = ["admin"]
                    else:
                        merged_acl = sorted(ex_non_pub or rw_non_pub or {"admin"})
                else:
                    inter = existing_acl & raw_acl
                    merged_acl = sorted(inter) if inter else ["public"]
            else:
                merged_acl = sorted(saved_raw.acl_roles)

            saved_ent = await self._merge_and_save_page(
                ctx=ctx,
                existing=existing_ent,
                slug=ent_slug,
                title=existing_ent.frontmatter.title if existing_ent else f"{ent} 技术档案",
                page_type="entity",
                summary=existing_ent.frontmatter.summary if existing_ent else f"{ent} 规格/排障/质保聚合页",
                aliases=[ent],
                tags=[saved_raw.category],
                new_sources=[saved_raw.rel_path],
                acl_roles=merged_acl,
                candidate_body=merged_body,
                raw_source=saved_raw,
                status_override=page_status,
                force_shrink=force_shrink,
            )
            affected_slugs.append(saved_ent.frontmatter.slug)

        # Step 5: Append episodic `log.md` entry
        await self._store.append_log(
            WikiLogEntry(
                tenant_id=ctx.tenant_id,
                operation="ingest",
                summary=f"Compiled source '{saved_raw.source_id}' ({len(affected_slugs)} page(s), {conflicts_detected} conflict(s))",
                affected_slugs=affected_slugs,
            )
        )

        return {
            "source_id": saved_raw.source_id,
            "action": "compiled",
            "affected_slugs": affected_slugs,
            "conflicts_detected": conflicts_detected,
        }

    async def _merge_and_save_page(
        self,
        *,
        ctx: RequestContext,
        existing: WikiPageRecord | None,
        slug: str,
        title: str,
        page_type: str,
        summary: str,
        aliases: list[str],
        tags: list[str],
        new_sources: list[str],
        acl_roles: list[str],
        candidate_body: str,
        raw_source: RawSource,
        status_override: str | None = None,
        force_shrink: bool = False,
    ) -> WikiPageRecord:
        """Apply 3-Layer Anti-Shrink Merge (Frontmatter union + 70% floor + immutable scalar lock)."""
        if existing is not None:
            # Layer 2: 70% anti-shrink floor on body
            try:
                checked_body = anti_shrink_merge(
                    existing.body,
                    candidate_body,
                    slug=slug,
                    retention_floor=self._retention_floor,
                    force=force_shrink,
                )
            except WikiShrinkViolationError:
                await self._store.create_review(
                    WikiReviewItem(
                        tenant_id=ctx.tenant_id,
                        kind="shrink_blocked",
                        slug=slug,
                        severity="HIGH",
                        summary=f"Page '{slug}' compile update blocked by 70% anti-shrink guard.",
                    )
                )
                raise

            # Layer 1 & 3: Deterministic array set-union + immutable scalar locks (type/created_at/tenant_id)
            merged_fm = existing.frontmatter.model_copy(
                update={
                    "aliases": sorted(set(existing.frontmatter.aliases) | set(aliases)),
                    "tags": sorted(set(existing.frontmatter.tags) | set(tags)),
                    "sources": sorted(set(existing.frontmatter.sources) | set(new_sources)),
                    "acl_roles": sorted(set(acl_roles)),
                    "status": status_override or existing.frontmatter.status,
                    "last_verified": datetime.now(UTC),
                }
            )
            page = WikiPageRecord(frontmatter=merged_fm, body=checked_body)
            return await self._store.save_page(
                page,
                expected_version=existing.frontmatter.version,
                reason=f"ingest:{raw_source.source_id}",
                author_id=ctx.user_id,
                caller_ctx=ctx,
                contributions=[
                    WikiContribution(
                        tenant_id=ctx.tenant_id,
                        source_id=raw_source.source_id,
                        page_slug=slug,
                        source_sha256=raw_source.content_hash,
                    )
                ],
            )

        fm = WikiFrontmatter(
            slug=slug,
            title=title,
            type=page_type,  # type: ignore[arg-type]
            summary=summary[:120],
            aliases=sorted(set(aliases)),
            tags=sorted(set(tags)),
            status=(status_override or "active"),  # type: ignore[arg-type]
            sources=sorted(set(new_sources)),
            tenant_id=ctx.tenant_id,
            acl_roles=sorted(set(acl_roles)),
        )
        page = WikiPageRecord(frontmatter=fm, body=candidate_body)
        return await self._store.save_page(
            page,
            reason=f"ingest:{raw_source.source_id}",
            author_id=ctx.user_id,
            caller_ctx=ctx,
            contributions=[
                WikiContribution(
                    tenant_id=ctx.tenant_id,
                    source_id=raw_source.source_id,
                    page_slug=slug,
                    source_sha256=raw_source.content_hash,
                )
            ],
        )

    async def retract_source(self, ctx: RequestContext, source_id: str) -> dict[str, Any]:
        """Cascade delete/retract raw source using `decide_page_fate` (LLMWiki + WeKnora)."""
        res = await self._store.delete_raw_source(ctx, source_id)
        if not res["deleted"]:
            return {"retracted": False, "deleted_pages": [], "recompile_pages": []}

        deleted_pages: list[str] = []
        for slug in res["delete_candidates"]:
            if await self._store.delete_page(ctx, slug):
                deleted_pages.append(slug)

        recompile_pages: list[str] = list(res["recompile_candidates"])
        rebuilt_pages: list[str] = []
        rebuild_errors: dict[str, str] = {}
        for slug in recompile_pages:
            existing_page = await self._store.get_page(ctx, slug)
            if existing_page is not None:
                # Rebuild ONLY from surviving wiki_contributions explicitly linked to THIS page (zero cross-ACL leak!)
                surviving_sources = await self._store.get_contributing_sources(ctx, slug)
                entity_tokens = [existing_page.frontmatter.title, *existing_page.frontmatter.aliases]
                primary_token = existing_page.frontmatter.aliases[0] if existing_page.frontmatter.aliases else slug.rsplit("/", 1)[-1]
                rebuilt_sections: list[str] = []
                surviving_rels: list[str] = []
                surviving_tags: set[str] = set()
                source_acl_sets: list[set[str]] = []
                for src in surviving_sources:
                    matching = [
                        f"- [src] {ln.strip()} (来源: `{src.rel_path}`)"
                        for ln in src.content.splitlines()
                        if any(tok and tok in ln for tok in entity_tokens) and ln.strip()
                    ]
                    if matching:
                        src_slug = f"sources/{_slugify_segment(src.source_id)}"
                        rebuilt_sections.append(
                            f"### 来自 [[{src_slug}|{src.title}]] 的已核验事实\n" + "\n".join(matching)
                        )
                        surviving_rels.append(src.rel_path)
                        surviving_tags.add(src.category)
                        source_acl_sets.append(set(src.acl_roles))

                if rebuilt_sections:
                    # Conservative ACL: NEVER widen via union; strip "public" if ANY surviving source is non-public!
                    if any("public" not in s for s in source_acl_sets):
                        non_pub_sets = [s - {"public"} for s in source_acl_sets if (s - {"public"})]
                        common_non_pub = set.intersection(*non_pub_sets) if non_pub_sets else set()
                        rebuilt_acl = sorted(common_non_pub) if common_non_pub else ["admin"]
                    else:
                        common_acl = set.intersection(*source_acl_sets) if source_acl_sets else set()
                        rebuilt_acl = sorted(common_acl) if common_acl else existing_page.frontmatter.acl_roles
                    rebuilt_body = (
                        f"# {primary_token}\n\n"
                        "## 已核验原文事实 ([src])\n\n"
                        + "\n\n".join(rebuilt_sections)
                    )
                    rebuilt_fm = existing_page.frontmatter.model_copy(
                        update={
                            "sources": sorted(set(surviving_rels)),
                            "tags": sorted(surviving_tags) or existing_page.frontmatter.tags,
                            "acl_roles": rebuilt_acl,
                            "status": "active",
                            "last_verified": datetime.now(UTC),
                        }
                    )
                    try:
                        await self._store.save_page(
                            WikiPageRecord(frontmatter=rebuilt_fm, body=normalize_mermaid_blocks(rebuilt_body)),
                            expected_version=existing_page.frontmatter.version,
                            reason=f"retract_rebuild:{source_id}",
                            author_id=ctx.user_id,
                            allow_human_override=False,
                            caller_ctx=ctx,
                        )
                        rebuilt_pages.append(slug)
                    except Exception as exc:
                        rebuild_errors[slug] = type(exc).__name__

            await self._store.create_review(
                WikiReviewItem(
                    tenant_id=ctx.tenant_id,
                    kind="stale",
                    slug=slug,
                    severity="LOW" if slug in rebuilt_pages else "MEDIUM",
                    summary=(
                        f"Source '{source_id}' was retracted; page '{slug}' was automatically rebuilt from surviving sources."
                        if slug in rebuilt_pages
                        else f"Source '{source_id}' was retracted; page '{slug}' requires manual recompilation."
                    ),
                )
            )

        await self._store.append_log(
            WikiLogEntry(
                tenant_id=ctx.tenant_id,
                operation="retract",
                summary=f"Retracted source '{source_id}' (deleted={len(deleted_pages)}, recompile={len(recompile_pages)}, rebuilt={len(rebuilt_pages)})",
                affected_slugs=deleted_pages + recompile_pages,
            )
        )
        return {
            "retracted": True,
            "source_id": source_id,
            "deleted_pages": deleted_pages,
            "recompile_pages": recompile_pages,
            "rebuilt_pages": rebuilt_pages,
            "rebuild_errors": rebuild_errors,
        }
