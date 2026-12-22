"""Nightly Sleep-Time Compute `WikiDreamingEngine` (Ch 06 / Ch 12).

Distills daytime session logs (`raw/sessions/`) into draft Wiki syntheses & HITL
review proposals (`dream_pr`) WITHOUT live-mutating shared Wiki pages on the hot path:
- `biz_date` anti-reentrancy business-window lease lock (never double-runs same day).
- Always-On Dual Delivery Guard: defaults to `dry_run=True` (safe preview);
  requires explicit `dry_run=False` to write draft proposals & review tickets.
- Filters ephemeral chatter via `MemoryWriteGate` and scrubs PII via Fail-Closed `DualEndPIIGateway`.
- Anti-Amnesia Step 1: always re-reads live authorized Wiki pages before proposing updates.
"""

from __future__ import annotations

import asyncio
import re
from datetime import UTC, datetime
from typing import Any

from meowwiki.domain.context import RequestContext
from meowwiki.memory.write_gate import MemoryWriteGate
from meowwiki.wiki.models import (
    WikiFrontmatter,
    WikiLogEntry,
    WikiPageRecord,
    WikiReviewItem,
    WikiSchemaError,
)
from meowwiki.wiki.store import SQLiteWikiStore

_BIZ_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


class WikiDreamingEngine:
    """Offline batch session distiller with biz_date anti-reentrancy & dry_run guard."""

    def __init__(
        self,
        store: SQLiteWikiStore,
        *,
        write_gate: MemoryWriteGate | None = None,
    ) -> None:
        self._store = store
        self._write_gate = write_gate or MemoryWriteGate()
        self._locks: dict[tuple[str, str], asyncio.Lock] = {}

    def _window_lock(self, key: tuple[str, str]) -> asyncio.Lock:
        lock = self._locks.get(key)
        if lock is None:
            lock = asyncio.Lock()
            self._locks[key] = lock
        return lock

    async def run_nightly_dream(
        self,
        ctx: RequestContext,
        *,
        session_notes: list[str],
        biz_date: str | None = None,
        dry_run: bool = True,
    ) -> dict[str, Any]:
        """Filter ephemeral/PII notes and distill recurring insights into a draft Wiki PR proposal."""
        window = (biz_date or datetime.now(UTC).strftime("%Y-%m-%d")).strip()
        if not _BIZ_DATE_RE.match(window):
            raise WikiSchemaError(f"Invalid biz_date {window!r}: expected YYYY-MM-DD.")
        lock_key = (ctx.tenant_id, window)

        async with self._window_lock(lock_key):
            if not dry_run and await self._store.has_completed_dream_window(ctx.tenant_id, window):
                return {
                    "biz_date": window,
                    "dry_run": False,
                    "action": "skipped_already_completed_window",
                    "accepted_notes": 0,
                    "rejected_notes": 0,
                }

            # Anti-Amnesia Step 1: re-list live authorized Wiki state before proposing anything
            existing_pages = await self._store.list_pages(ctx)
            existing_slugs = [p.frontmatter.slug for p in existing_pages]

            accepted: list[str] = []
            rejected = 0
            for note in session_notes:
                decision = await self._write_gate.evaluate(note, scope="app:")
                if decision.allowed and decision.cleaned_content:
                    accepted.append(decision.cleaned_content)
                else:
                    rejected += 1

            if not accepted:
                return {
                    "biz_date": window,
                    "dry_run": dry_run,
                    "action": "noop_no_durable_notes",
                    "accepted_notes": 0,
                    "rejected_notes": rejected,
                    "existing_wiki_pages": len(existing_slugs),
                }

            slug = f"syntheses/dream-{window}"
            body = (
                f"# 夜间知识蒸馏提案 ({window})\n\n"
                "## 蒸馏要点 ([inferred] — 待知识主理人审阅)\n"
                + "\n".join(f"- [inferred] {item}" for item in accepted)
                + "\n"
            )

            if dry_run:
                return {
                    "biz_date": window,
                    "dry_run": True,
                    "action": "dry_run_preview",
                    "proposed_slug": slug,
                    "accepted_notes": len(accepted),
                    "rejected_notes": rejected,
                    "existing_wiki_pages": len(existing_slugs),
                    "preview_markdown": body,
                }

            # Durable atomic window claim BEFORE writing (eliminates async TOCTOU & restart duplicates!)
            claimed = await self._store.mark_dream_window_completed(ctx.tenant_id, window)
            if not claimed:
                return {
                    "biz_date": window,
                    "dry_run": False,
                    "action": "skipped_already_completed_window",
                    "accepted_notes": 0,
                    "rejected_notes": 0,
                }

            non_pub_caller = ctx.acl_roles - {"public"}
            safe_acl = sorted(non_pub_caller) if non_pub_caller else ["public"]
            # Persist strictly as `status="draft"` + `WikiReviewItem(kind="dream_pr")` (never auto-publish!)
            fm = WikiFrontmatter(
                slug=slug,
                title=f"夜间知识蒸馏提案 ({window})",
                type="synthesis",
                summary=f"{window} 离线蒸馏 {len(accepted)} 条业务经验（待审）",
                tags=["dreaming", "draft"],
                status="draft",
                confidence="medium",
                tenant_id=ctx.tenant_id,
                acl_roles=safe_acl,
            )
            saved = await self._store.save_page(
                WikiPageRecord(frontmatter=fm, body=body),
                reason=f"nightly_dream:{window}",
                author_id="wiki_dreaming_agent",
                caller_ctx=ctx,
            )
            review = await self._store.create_review(
                WikiReviewItem(
                    tenant_id=ctx.tenant_id,
                    kind="dream_pr",
                    slug=saved.frontmatter.slug,
                    severity="MEDIUM",
                    summary=f"夜间 Dreaming ({window}) 汇总 {len(accepted)} 条经验待人工 Diff 审阅",
                    diff_preview=body[:400],
                )
            )
            await self._store.append_log(
                WikiLogEntry(
                    tenant_id=ctx.tenant_id,
                    operation="dream",
                    summary=f"Nightly dreaming ({window}) distilled {len(accepted)} note(s) into draft PR",
                    affected_slugs=[saved.frontmatter.slug],
                )
            )
            return {
                "biz_date": window,
                "dry_run": False,
                "action": "draft_pr_created",
                "proposed_slug": saved.frontmatter.slug,
                "review_id": review.review_id,
                "accepted_notes": len(accepted),
                "rejected_notes": rejected,
            }
