"""Knowledge-as-Code Wiki Data Models, Safe YAML Frontmatter Parser, and Human-Locked Block Guards.

Zero dependency on VectorIndex or EmbeddingProvider — designed to run 100% standalone
as well as optionally paired with MeowRAG's Hybrid RAG track.
"""

from __future__ import annotations

import hashlib
import re
from datetime import UTC, datetime
from typing import Any, Literal
from uuid import uuid4

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

from meowwiki.domain.errors import MeowWikiError
from meowwiki.domain.models import TaintLevel, compute_sha256

WikiPageType = Literal["source", "concept", "entity", "synthesis", "decision"]
WikiPageStatus = Literal["draft", "active", "contested", "superseded"]
WikiConfidence = Literal["high", "medium", "low"]
WikiReviewStatus = Literal["open", "resolved", "dismissed"]

_WIKILINK_RE = re.compile(r"\[\[([^\[\]|]+)(?:\|[^\[\]]+)?\]\]")
_HUMAN_LOCKED_RE = re.compile(
    r"<!--\s*human-locked:\s*start\s*-->(.*?)<!--\s*human-locked:\s*end\s*-->",
    re.DOTALL | re.IGNORECASE,
)
_FORBIDDEN_YAML_KEYS: frozenset[str] = frozenset({"__proto__", "constructor", "prototype"})
_SAFE_SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9/_.-]{0,199}$")


class _NoAliasSafeLoader(yaml.SafeLoader):  # type: ignore[misc]
    """Parser-level YAML SafeLoader blocking ALL anchors and aliases (incl. flow sequences)."""

    def compose_node(self, parent: Any, index: Any) -> Any:
        if self.check_event(yaml.AliasEvent):
            raise WikiSchemaError("YAML aliases are forbidden in Wiki frontmatter (anti-Alias-Bomb).")
        event = self.peek_event()
        if getattr(event, "anchor", None) is not None:
            raise WikiSchemaError("YAML anchors are forbidden in Wiki frontmatter (anti-Alias-Bomb).")
        return super().compose_node(parent, index)


class WikiSchemaError(MeowWikiError):
    code = "WIKI_SCHEMA_VIOLATION"

    def __init__(self, message: str, *, recoverable_hint: str | None = None) -> None:
        super().__init__(
            message,
            safe_public_message="Wiki page schema or frontmatter validation failed.",
            recoverable_hint=recoverable_hint,
        )


class HumanLockedBlockViolationError(MeowWikiError):
    code = "WIKI_HUMAN_LOCKED_VIOLATION"

    def __init__(self, slug: str) -> None:
        super().__init__(
            f"Attempted unauthorized modification of human-locked block(s) in wiki page '{slug}'.",
            safe_public_message="Human-locked sections cannot be modified by automated agents.",
            recoverable_hint="Preserve all <!-- human-locked: start --> ... <!-- human-locked: end --> blocks verbatim.",
        )


def extract_wikilinks(markdown: str) -> list[str]:
    """Extract normalized sorted unique `[[target]]` targets (excluding fenced code blocks)."""
    lines = markdown.splitlines()
    in_fence = False
    found: set[str] = set()
    for line in lines:
        if line.strip().startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        for match in _WIKILINK_RE.finditer(line):
            target = match.group(1).strip().strip("/")
            if target:
                found.add(target)
    return sorted(found)


def extract_human_locked_hashes(markdown: str) -> list[str]:
    """Return ordered SHA-256 digests of every `<!-- human-locked: start/end -->` block."""
    digests: list[str] = []
    for match in _HUMAN_LOCKED_RE.finditer(markdown):
        block = match.group(1).strip()
        digests.append(hashlib.sha256(block.encode("utf-8")).hexdigest())
    return digests


def assert_human_locked_blocks_intact(
    *,
    slug: str,
    existing_markdown: str,
    candidate_markdown: str,
    allow_human_override: bool = False,
) -> None:
    """Fail-Closed check blocking any agent edit that alters or deletes a human-locked block."""
    if allow_human_override:
        return
    old_hashes = extract_human_locked_hashes(existing_markdown)
    if not old_hashes:
        return
    new_hashes = extract_human_locked_hashes(candidate_markdown)
    if old_hashes != new_hashes:
        raise HumanLockedBlockViolationError(slug)


def safe_load_frontmatter_yaml(raw_yaml: str, *, max_bytes: int = 16384, max_keys: int = 64) -> dict[str, Any]:
    """Parse YAML frontmatter with parser-level Alias-Bomb and prototype-pollution defenses."""
    if len(raw_yaml.encode("utf-8")) > max_bytes:
        raise WikiSchemaError(f"YAML frontmatter exceeds {max_bytes} byte limit.")
    try:
        parsed = yaml.load(raw_yaml, Loader=_NoAliasSafeLoader)
    except WikiSchemaError:
        raise
    except yaml.YAMLError as exc:
        raise WikiSchemaError(f"Malformed YAML frontmatter: {exc}") from exc

    if parsed is None:
        return {}
    if not isinstance(parsed, dict):
        raise WikiSchemaError("YAML frontmatter root must be a mapping.")
    if len(parsed) > max_keys:
        raise WikiSchemaError(f"YAML frontmatter exceeds {max_keys} keys.")
    for k in parsed:
        if not isinstance(k, str) or k in _FORBIDDEN_YAML_KEYS:
            raise WikiSchemaError(f"Forbidden or non-string frontmatter key: {k!r}")
    return parsed


class WikiFrontmatter(BaseModel):
    """Canonical Knowledge-as-Code YAML Frontmatter contract (Ch 06 / LLMWiki / WeKnora)."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(default_factory=lambda: f"wiki_{uuid4().hex[:12]}")
    slug: str = Field(min_length=1, max_length=200)
    title: str = Field(min_length=1, max_length=256)

    @field_validator("slug")
    @classmethod
    def _validate_slug(cls, value: str) -> str:
        s = value.strip()
        if (
            not s
            or s.startswith("/")
            or s.endswith("/")
            or "\\" in s
            or ".." in s.split("/")
            or "//" in s
            or not _SAFE_SLUG_RE.match(s)
        ):
            raise ValueError(f"Invalid Wiki slug {value!r}: path traversal or illegal characters forbidden.")
        return s
    type: WikiPageType = "concept"
    summary: str = Field(default="", max_length=120)
    aliases: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    status: WikiPageStatus = "active"
    confidence: WikiConfidence = "high"
    sources: list[str] = Field(default_factory=list)
    tenant_id: str = Field(min_length=1, max_length=128)
    acl_roles: list[str] = Field(default_factory=lambda: ["public"])
    locked_by_human: bool = False
    valid_from: datetime = Field(default_factory=lambda: datetime.now(UTC))
    valid_to: datetime | None = None
    git_commit_sha: str | None = None
    version: int = Field(default=1, ge=1)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    last_verified: datetime = Field(default_factory=lambda: datetime.now(UTC))

    def to_yaml_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "slug": self.slug,
            "title": self.title,
            "type": self.type,
            "summary": self.summary,
            "aliases": list(self.aliases),
            "tags": list(self.tags),
            "status": self.status,
            "confidence": self.confidence,
            "sources": list(self.sources),
            "tenant_id": self.tenant_id,
            "acl_roles": sorted(set(self.acl_roles)),
            "locked_by_human": self.locked_by_human,
            "valid_from": self.valid_from.isoformat(),
            "valid_to": self.valid_to.isoformat() if self.valid_to else None,
            "git_commit_sha": self.git_commit_sha,
            "version": self.version,
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat(),
            "last_verified": self.last_verified.isoformat(),
        }


def render_wiki_markdown(frontmatter: WikiFrontmatter, body: str) -> str:
    """Serialize WikiFrontmatter + Markdown body deterministically for Git/Obsidian."""
    yaml_text = yaml.safe_dump(
        frontmatter.to_yaml_dict(),
        sort_keys=False,
        allow_unicode=True,
        default_flow_style=False,
    ).strip()
    clean_body = body.strip()
    return f"---\n{yaml_text}\n---\n\n{clean_body}\n"


def parse_wiki_markdown(markdown: str) -> tuple[WikiFrontmatter, str]:
    """Parse a Wiki Markdown document with strict safe Frontmatter validation."""
    text = markdown.lstrip("\ufeff")
    if not text.startswith("---\n") and not text.startswith("---\r\n"):
        raise WikiSchemaError("Wiki page must start with YAML frontmatter delimited by '---'.")
    parts = re.split(r"^---\s*$", text, maxsplit=2, flags=re.MULTILINE)
    if len(parts) < 3:
        raise WikiSchemaError("Unterminated YAML frontmatter block.")
    raw_yaml = parts[1]
    body = parts[2].strip()
    data = safe_load_frontmatter_yaml(raw_yaml)
    try:
        fm = WikiFrontmatter.model_validate(data)
    except Exception as exc:
        raise WikiSchemaError(f"Frontmatter schema validation failed: {exc}") from exc
    return fm, body


class RawSource(BaseModel):
    """Immutable primary source record stored under `raw/sources/`."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    source_id: str = Field(min_length=1, max_length=128)
    tenant_id: str = Field(min_length=1, max_length=128)
    title: str = Field(min_length=1, max_length=256)
    rel_path: str = Field(min_length=1, max_length=255)
    category: str = Field(default="general")
    content: str = Field(min_length=1)
    acl_roles: frozenset[str] = Field(default_factory=lambda: frozenset({"public"}))
    content_hash: str = Field(default="")
    taint_level: TaintLevel = Field(default=TaintLevel.TRUSTED)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    metadata: dict[str, Any] = Field(default_factory=dict)

    def model_post_init(self, __context: Any) -> None:
        if not self.content_hash:
            object.__setattr__(self, "content_hash", compute_sha256(self.content))


class WikiPageRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    frontmatter: WikiFrontmatter
    body: str
    markdown: str = ""
    wikilinks: list[str] = Field(default_factory=list)
    human_locked_hashes: list[str] = Field(default_factory=list)
    source_sha256: str = ""
    line_count: int = 0

    def model_post_init(self, __context: Any) -> None:
        if not self.markdown:
            self.markdown = render_wiki_markdown(self.frontmatter, self.body)
        if not self.wikilinks:
            self.wikilinks = extract_wikilinks(self.body)
        self.human_locked_hashes = extract_human_locked_hashes(self.body)
        if not self.source_sha256:
            self.source_sha256 = compute_sha256(self.markdown)
        self.line_count = len(self.markdown.splitlines())


class WikiContribution(BaseModel):
    """Tracks which raw source contributed to which compiled Wiki page (RAGFlow pattern)."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    tenant_id: str
    source_id: str
    page_slug: str
    source_sha256: str
    updated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class WikiPageRevision(BaseModel):
    """Immutable snapshot enabling 1-click Wiki rollback & audit."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    revision_id: str = Field(default_factory=lambda: f"rev_{uuid4().hex[:12]}")
    tenant_id: str
    slug: str
    version: int = Field(ge=1)
    markdown: str
    reason: str = "update"
    author_id: str = "system"
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class WikiReviewItem(BaseModel):
    """HITL review queue item populated by Ingest / Lint / Dreaming."""

    model_config = ConfigDict(extra="forbid")

    review_id: str = Field(default_factory=lambda: f"revq_{uuid4().hex[:12]}")
    tenant_id: str
    kind: Literal["contradiction", "broken_link", "orphan", "stale", "edit_proposal", "dream_pr", "shrink_blocked"]
    slug: str
    severity: Literal["HIGH", "MEDIUM", "LOW"] = "MEDIUM"
    summary: str
    diff_preview: str = ""
    status: WikiReviewStatus = "open"
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    resolved_at: datetime | None = None


class WikiLogEntry(BaseModel):
    """Append-only episodic entry backing `wiki/log.md`."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    entry_id: str = Field(default_factory=lambda: f"log_{uuid4().hex[:12]}")
    tenant_id: str
    operation: Literal["ingest", "query", "lint", "dream", "file_back", "edit", "rollback", "retract"]
    summary: str
    affected_slugs: list[str] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
