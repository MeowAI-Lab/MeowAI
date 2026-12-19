"""Multi-View Compilation (RAGFlow 5 views), Semantic Dedup Allowlist & Codex Anti-ASI06 Pollution Gate."""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any, Literal

from meowwiki.domain.errors import MeowWikiError
from meowwiki.wiki.models import WikiPageRecord
from meowwiki.wiki.write_guards import normalize_mermaid_syntax

WikiViewKind = Literal["mindmap", "timeline", "cards", "claims", "index_tree"]

_CLAIM_BULLET_RE = re.compile(r"^-\s+(.{12,240})$")


class PollutedSessionWritebackError(MeowWikiError):
    """Hard gate neutralizing OWASP ASI06 memory poisoning from tainted/unverified Agent sessions (Codex)."""

    code = "WIKI_POLLUTED_SESSION_DENY"

    def __init__(self, reason: str) -> None:
        super().__init__(f"Wiki write-back denied (ASI06 anti-poisoning gate): {reason}")


def assert_clean_writeback_session(
    *,
    thread_polluted: bool,
    verifier_passed: bool,
    origin: str = "external_agent",
) -> None:
    """Enforces Codex `mark_thread_memory_mode_polluted` invariant before accepting Agent write-backs."""
    if thread_polluted:
        raise PollutedSessionWritebackError(
            f"Session from '{origin}' is marked thread_polluted=True (touched untrusted content/injection)."
        )
    if not verifier_passed:
        raise PollutedSessionWritebackError(
            f"Session from '{origin}' has verifier_passed=False; only verified learnings may propose Wiki updates."
        )


@dataclass(slots=True)
class NotDuplicatesAllowlist:
    """Persistent allowlist of rejected semantic-duplicate pairs (LLMWiki dedup-storage.ts)."""

    _pairs: set[tuple[str, str]] = field(default_factory=set)

    @staticmethod
    def _norm(slug_a: str, slug_b: str) -> tuple[str, str]:
        return (slug_a, slug_b) if slug_a <= slug_b else (slug_b, slug_a)

    def mark_not_duplicate(self, slug_a: str, slug_b: str) -> None:
        self._pairs.add(self._norm(slug_a, slug_b))

    def is_allowed_distinct(self, slug_a: str, slug_b: str) -> bool:
        return self._norm(slug_a, slug_b) in self._pairs

    def filter_candidates(self, pairs: Sequence[tuple[str, str]]) -> list[tuple[str, str]]:
        return [p for p in pairs if not self.is_allowed_distinct(p[0], p[1])]


class WikiMultiViewCompiler:
    """Compiles canonical Wiki pages into 5 views: MindMap (Mermaid-repaired), Timeline, Cards, Claims & Index Tree."""

    def compile_view(self, *, view_kind: WikiViewKind, pages: Sequence[WikiPageRecord]) -> dict[str, Any]:
        if view_kind == "mindmap":
            lines = ["```mermaid", "flowchart LR", '  ROOT["MeowWiki Knowledge Graph"]']
            for idx, p in enumerate(pages[:30]):
                nid = f"P{idx}"
                safe_title = p.frontmatter.title.replace('"', "'")
                lines.append(f'  ROOT --> {nid}["{safe_title} ({p.frontmatter.type})"]')
            lines.append("```")
            return {"view": "mindmap", "page_count": len(pages), "markdown": normalize_mermaid_syntax("\n".join(lines))}

        if view_kind == "timeline":
            ordered = sorted(pages, key=lambda p: p.frontmatter.updated_at)
            events = [
                {
                    "updated_at": p.frontmatter.updated_at.isoformat(),
                    "slug": p.frontmatter.slug,
                    "title": p.frontmatter.title,
                    "version": p.frontmatter.version,
                    "status": p.frontmatter.status,
                }
                for p in ordered
            ]
            return {"view": "timeline", "event_count": len(events), "events": events}

        if view_kind == "cards":
            cards = [
                {
                    "slug": p.frontmatter.slug,
                    "question": f"核心要点：{p.frontmatter.title}？",
                    "answer": p.frontmatter.summary or p.body[:200],
                    "tags": list(p.frontmatter.tags),
                }
                for p in pages
            ]
            return {"view": "cards", "card_count": len(cards), "cards": cards}

        if view_kind == "claims":
            claims: list[dict[str, Any]] = []
            for p in pages:
                for ln in p.body.splitlines():
                    m = _CLAIM_BULLET_RE.match(ln.strip())
                    if m is not None:
                        claims.append(
                            {
                                "slug": p.frontmatter.slug,
                                "claim": m.group(1).strip(),
                                "sources": list(p.frontmatter.sources),
                                "status": p.frontmatter.status,
                            }
                        )
            return {"view": "claims", "claim_count": len(claims), "claims": claims}

        # index_tree: 2-level progressive root/domain tree
        by_type: dict[str, list[dict[str, str]]] = {}
        for p in pages:
            by_type.setdefault(p.frontmatter.type, []).append(
                {"slug": p.frontmatter.slug, "title": p.frontmatter.title, "summary": p.frontmatter.summary}
            )
        return {"view": "index_tree", "domains": by_type, "total_pages": len(pages)}
