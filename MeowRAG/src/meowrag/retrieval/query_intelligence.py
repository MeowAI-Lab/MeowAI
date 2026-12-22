"""Wave C-02: RAG Retrieval Deepening — 0-LLM QueryPlanner, Parameterized Filter AST, 3-Stage Ledger & `chunk://N` Handles."""

from __future__ import annotations

import re
from collections.abc import Awaitable, Callable, Sequence
from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from meowrag.domain.models import RetrievedEvidence

_EXACT_CODE_RE = re.compile(r"\b[A-Za-z]{2,8}-[A-Za-z0-9]{1,8}(?:-[A-Za-z0-9]{1,8})?\b")
_MULTI_QUERY_SPLIT_RE = re.compile(
    r"(?:\s+(?:and\s+also|as\s+well\s+as|versus|vs\.?)\s+|(?:以及|并且|同时|还有|对比|区别于|和(?=.*(?:区别|对比)))|[;；?？]\s*)",
    re.IGNORECASE,
)
_COMPARISON_HINTS = ("compare", "comparison", "difference", "versus", "vs", "对比", "区别", "比较", "差异")

# Static allowlist mapping AST field names to SQL expressions (prevents SQL injection).
_POSTGRES_COLUMN_MAP: dict[str, str] = {
    "category": "d.category",
    "doc_id": "c.doc_id",
    "title": "c.title",
    "section_path": "c.section_path",
    "taint_level": "c.taint_level",
    "updated_at": "c.updated_at",
}
_SQLITE_COLUMN_MAP: dict[str, str] = {
    "category": "d.category",
    "doc_id": "c.doc_id",
    "title": "c.title",
    "section_path": "c.section_path",
    "taint_level": "c.taint_level",
    "updated_at": "c.updated_at",
}

FilterField = Literal["category", "doc_id", "title", "section_path", "taint_level", "updated_at"]
FilterOp = Literal["eq", "neq", "in", "contains", "gte", "lte"]


# ---------------------------------------------------------------------------
# 1. 0-LLM First QueryPlanner (R-01)
# ---------------------------------------------------------------------------


class QueryPlan(BaseModel):
    model_config = ConfigDict(extra="forbid")

    original_query: str
    normalized_query: str
    sub_queries: list[str] = Field(default_factory=list)
    exact_codes: list[str] = Field(default_factory=list)
    intent: Literal["exact_code", "comparison", "multi_hop", "factual"] = "factual"
    llm_rewritten: bool = False


class QueryPlanner:
    """0-LLM deterministic query planner with optional async LLM expander hook for deep mode."""

    def __init__(
        self,
        *,
        max_sub_queries: int = 3,
        llm_expander: Callable[[str], Awaitable[list[str]]] | None = None,
    ) -> None:
        self._max_sub_queries = max(1, int(max_sub_queries))
        self._llm_expander = llm_expander

    def plan_zero_llm(self, query: str) -> QueryPlan:
        normalized = " ".join(query.strip().split())
        exact_codes: list[str] = []
        for match in _EXACT_CODE_RE.findall(normalized):
            if match not in exact_codes:
                exact_codes.append(match)

        lowered = normalized.lower()
        is_comparison = any(h in lowered for h in _COMPARISON_HINTS)

        raw_parts = [p.strip(" ,，、。?？") for p in _MULTI_QUERY_SPLIT_RE.split(normalized)]
        sub_queries: list[str] = []
        for part in raw_parts:
            if len(part) >= 4 and part not in sub_queries:
                sub_queries.append(part)
            if len(sub_queries) >= self._max_sub_queries:
                break

        if not sub_queries:
            sub_queries = [normalized] if normalized else []
        elif len(sub_queries) == 1 and normalized not in sub_queries:
            sub_queries = [normalized]

        intent: Literal["exact_code", "comparison", "multi_hop", "factual"]
        if exact_codes:
            intent = "exact_code"
        elif is_comparison:
            intent = "comparison"
        elif len(sub_queries) > 1:
            intent = "multi_hop"
        else:
            intent = "factual"

        return QueryPlan(
            original_query=query,
            normalized_query=normalized,
            sub_queries=sub_queries[: self._max_sub_queries],
            exact_codes=exact_codes,
            intent=intent,
            llm_rewritten=False,
        )

    async def plan(self, query: str, *, mode: Literal["auto", "fast", "deep"] = "auto") -> QueryPlan:
        base = self.plan_zero_llm(query)
        if mode == "deep" and self._llm_expander is not None:
            expanded = await self._llm_expander(base.normalized_query)
            merged = list(base.sub_queries)
            for item in expanded:
                cleaned = " ".join(item.strip().split())
                if cleaned and cleaned not in merged and len(merged) < self._max_sub_queries:
                    merged.append(cleaned)
            return base.model_copy(update={"sub_queries": merged, "llm_rewritten": True})
        return base


# ---------------------------------------------------------------------------
# 2. Parameterized Metadata Filter AST (R-02)
# ---------------------------------------------------------------------------


class FilterPredicate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    field: FilterField
    op: FilterOp
    value: str | list[str]


class FilterGroup(BaseModel):
    model_config = ConfigDict(extra="forbid")

    logic: Literal["AND", "OR"] = "AND"
    predicates: list[FilterPredicate] = Field(default_factory=list)
    groups: list[FilterGroup] = Field(default_factory=list)


FilterGroup.model_rebuild()


def _validate_filter_bounds(group: FilterGroup, *, depth: int = 0, counter: list[int] | None = None) -> None:
    if depth > 3:
        raise ValueError("FILTER_AST_MAX_DEPTH_EXCEEDED: max nesting depth is 3")
    seen = counter if counter is not None else [0]
    seen[0] += len(group.predicates)
    if seen[0] > 16:
        raise ValueError("FILTER_AST_MAX_PREDICATES_EXCEEDED: max predicates is 16")
    for sub in group.groups:
        _validate_filter_bounds(sub, depth=depth + 1, counter=seen)


def _extract_evidence_field(ev: RetrievedEvidence, field_name: FilterField) -> str:
    chunk = ev.chunk
    if field_name == "category":
        return str(chunk.metadata.get("category", ""))
    if field_name == "doc_id":
        return chunk.doc_id
    if field_name == "title":
        return chunk.title
    if field_name == "section_path":
        return chunk.section_path
    if field_name == "taint_level":
        return chunk.taint_level.value
    if field_name == "updated_at":
        return chunk.updated_at.isoformat()
    return ""


def _match_predicate(ev: RetrievedEvidence, pred: FilterPredicate) -> bool:
    actual = _extract_evidence_field(ev, pred.field)
    if pred.op == "eq":
        return actual == str(pred.value)
    if pred.op == "neq":
        return actual != str(pred.value)
    if pred.op == "in":
        allowed = pred.value if isinstance(pred.value, list) else [str(pred.value)]
        return actual in allowed
    if pred.op == "contains":
        return str(pred.value).lower() in actual.lower()
    if pred.op in ("gte", "lte"):
        if pred.field == "updated_at":
            try:
                lhs = ev.chunk.updated_at
                if lhs.tzinfo is None:
                    lhs = lhs.replace(tzinfo=UTC)
                rhs = datetime.fromisoformat(str(pred.value).replace("Z", "+00:00"))
                if rhs.tzinfo is None:
                    rhs = rhs.replace(tzinfo=UTC)
                return lhs >= rhs if pred.op == "gte" else lhs <= rhs
            except ValueError:
                return False
        return actual >= str(pred.value) if pred.op == "gte" else actual <= str(pred.value)
    return False


def evaluate_filter_ast(ev: RetrievedEvidence, ast: FilterGroup) -> bool:
    """Evaluate a validated metadata FilterGroup AST against an in-memory RetrievedEvidence."""
    _validate_filter_bounds(ast)
    outcomes = [_match_predicate(ev, p) for p in ast.predicates]
    outcomes.extend(evaluate_filter_ast(ev, g) for g in ast.groups)
    if not outcomes:
        return True
    return all(outcomes) if ast.logic == "AND" else any(outcomes)


def compile_filter_ast_sql(
    ast: FilterGroup,
    *,
    dialect: Literal["postgres", "sqlite"] = "postgres",
) -> tuple[str, list[Any]]:
    """Compile FilterGroup AST into a strictly parameterized SQL WHERE fragment (0 raw interpolation)."""
    _validate_filter_bounds(ast)
    col_map = _POSTGRES_COLUMN_MAP if dialect == "postgres" else _SQLITE_COLUMN_MAP
    ph = "%s" if dialect == "postgres" else "?"
    params: list[Any] = []

    def _compile_group(group: FilterGroup) -> str:
        clauses: list[str] = []
        for pred in group.predicates:
            col = col_map[pred.field]
            if pred.op == "eq":
                clauses.append(f"{col} = {ph}")
                params.append(str(pred.value))
            elif pred.op == "neq":
                clauses.append(f"{col} <> {ph}")
                params.append(str(pred.value))
            elif pred.op == "contains":
                if dialect == "postgres":
                    clauses.append(f"{col} ILIKE {ph}")
                else:
                    clauses.append(f"LOWER({col}) LIKE LOWER({ph})")
                params.append(f"%{pred.value}%")
            elif pred.op == "in":
                vals = pred.value if isinstance(pred.value, list) else [str(pred.value)]
                if not vals:
                    clauses.append("1 = 0")
                elif dialect == "postgres":
                    clauses.append(f"{col} = ANY({ph})")
                    params.append([str(v) for v in vals])
                else:
                    placeholders = ", ".join(ph for _ in vals)
                    clauses.append(f"{col} IN ({placeholders})")
                    params.extend(str(v) for v in vals)
            elif pred.op == "gte":
                clauses.append(f"{col} >= {ph}")
                params.append(str(pred.value))
            elif pred.op == "lte":
                clauses.append(f"{col} <= {ph}")
                params.append(str(pred.value))
        for sub in group.groups:
            sub_sql = _compile_group(sub)
            if sub_sql:
                clauses.append(f"({sub_sql})")
        if not clauses:
            return "1 = 1"
        joiner = f" {group.logic} "
        return joiner.join(clauses)

    return _compile_group(ast), params


# ---------------------------------------------------------------------------
# 3. `chunk://N` Preview Handle Registry (R-09) & 3-Stage Retrieval Ledger (R-08)
# ---------------------------------------------------------------------------


class ChunkHandleRegistry:
    """Assigns compact `chunk://N` handles to retrieved chunks for token-saving preview & on-demand fetch."""

    def __init__(self, *, preview_chars: int = 600) -> None:
        self._preview_chars = max(64, int(preview_chars))
        self._chunk_to_handle: dict[str, str] = {}
        self._handle_to_evidence: dict[str, RetrievedEvidence] = {}

    def register(self, ev: RetrievedEvidence) -> str:
        cid = ev.chunk.chunk_id
        existing = self._chunk_to_handle.get(cid)
        if existing is not None:
            self._handle_to_evidence[existing] = ev
            return existing
        handle = f"chunk://{len(self._chunk_to_handle) + 1}"
        self._chunk_to_handle[cid] = handle
        self._handle_to_evidence[handle] = ev
        return handle

    def resolve(self, handle: str) -> RetrievedEvidence | None:
        return self._handle_to_evidence.get(handle.strip())

    def format_search_item(self, ev: RetrievedEvidence) -> dict[str, Any]:
        handle = self.register(ev)
        full = ev.chunk.content
        truncated = len(full) > self._preview_chars
        preview = full[: self._preview_chars] if truncated else full
        item: dict[str, Any] = {
            "handle": handle,
            "doc_id": ev.chunk.doc_id,
            "chunk_id": ev.chunk.chunk_id,
            "title": ev.chunk.title,
            "section_path": ev.chunk.section_path,
            "score": ev.score,
            "artifact_hash": ev.artifact_hash,
            "line_range": f"{ev.chunk.start_line}-{ev.chunk.end_line}",
            "content": preview,
            "truncated_preview": truncated,
            "full_chars": len(full),
        }
        if truncated:
            item["fetch_hint"] = f"Call kb_fetch(doc_id='{handle}') to inspect all {len(full)} chars."
        return item


class RetrievalLedger(BaseModel):
    """3-stage auditable retrieval ledger: candidates -> reranked -> cited."""

    model_config = ConfigDict(extra="forbid")

    plan: dict[str, Any] = Field(default_factory=dict)
    candidates: list[dict[str, Any]] = Field(default_factory=list)
    reranked: list[dict[str, Any]] = Field(default_factory=list)
    cited_chunk_ids: list[str] = Field(default_factory=list)

    def record_candidates(self, items: Sequence[RetrievedEvidence], *, channel: str) -> None:
        for ev in items:
            self.candidates.append(
                {
                    "chunk_id": ev.chunk.chunk_id,
                    "doc_id": ev.chunk.doc_id,
                    "channel": channel,
                    "raw_score": round(ev.score, 6),
                }
            )

    def record_reranked(self, items: Sequence[RetrievedEvidence], *, registry: ChunkHandleRegistry) -> None:
        for ev in items:
            self.reranked.append(
                {
                    "handle": registry.register(ev),
                    "chunk_id": ev.chunk.chunk_id,
                    "doc_id": ev.chunk.doc_id,
                    "score": round(ev.score, 6),
                    "rerank_degraded": bool(ev.chunk.metadata.get("rerank_degraded", False)),
                }
            )

    def record_cited(self, chunk_ids: Sequence[str]) -> None:
        for cid in chunk_ids:
            if cid not in self.cited_chunk_ids:
                self.cited_chunk_ids.append(cid)
