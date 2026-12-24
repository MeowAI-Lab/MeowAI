"""Wave C-02: RAG Retrieval Deepening — 0-LLM QueryPlanner, Parameterized Filter AST, 3-Stage Ledger & `chunk://N` Handles."""

from __future__ import annotations

import re
from collections.abc import Awaitable, Callable, Sequence
from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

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

_CORE_FILTER_FIELDS: frozenset[str] = frozenset(_POSTGRES_COLUMN_MAP.keys())
_ATTR_FIELD_RE = re.compile(r"^attr\.([a-zA-Z_][a-zA-Z0-9_]{0,47})$")

FilterField = str
FilterScalar = str | int | float
FilterOp = Literal["eq", "neq", "in", "contains", "gte", "lte"]


# ---------------------------------------------------------------------------
# 1. 0-LLM First QueryPlanner (R-01)
# ---------------------------------------------------------------------------


class QueryPlan(BaseModel):
    model_config = ConfigDict(extra="forbid")

    original_query: str
    normalized_query: str
    rewritten_query: str | None = None
    sub_queries: list[str] = Field(default_factory=list)
    expanded_queries: list[str] = Field(default_factory=list)
    exact_codes: list[str] = Field(default_factory=list)
    intent: Literal["exact_code", "comparison", "multi_hop", "factual"] = "factual"
    llm_rewritten: bool = False
    extracted_filter: dict[str, Any] | None = None
    extracted_category: str | None = None
    hyde_document: str | None = None

    def build_retrieval_queries(self, *, max_queries: int = 5) -> list[str]:
        """Return ordered retrieval branches ALWAYS anchoring the original/rewritten query first."""
        anchor = (self.rewritten_query or self.normalized_query or self.original_query).strip()
        ordered: list[str] = []
        if anchor:
            ordered.append(anchor)
        if self.normalized_query and self.normalized_query not in ordered:
            ordered.append(self.normalized_query)
        for sq in self.sub_queries:
            cleaned = sq.strip()
            if cleaned and cleaned not in ordered:
                ordered.append(cleaned)
        for eq in self.expanded_queries:
            cleaned = eq.strip()
            if cleaned and cleaned not in ordered:
                ordered.append(cleaned)
        return ordered[: max(1, int(max_queries))]


class QueryPlanner:
    """0-LLM deterministic query planner with composable Rewrite, Expansion, Self-Query & HyDE hooks."""

    def __init__(
        self,
        *,
        max_sub_queries: int = 3,
        llm_expander: Callable[[str], Awaitable[list[str]]] | None = None,
        rewriter: Any | None = None,
        expander: Any | None = None,
        self_query_extractor: Any | None = None,
        hyde_generator: Any | None = None,
        enable_self_query: bool = False,
    ) -> None:
        self._max_sub_queries = max(1, int(max_sub_queries))
        self._llm_expander = llm_expander
        self._rewriter = rewriter
        self._expander = expander
        self._self_query = self_query_extractor
        self._hyde = hyde_generator
        self._enable_self_query = enable_self_query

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

        expanded = self._expander.expand(normalized) if self._expander is not None else []
        extracted_filter: dict[str, Any] | None = None
        extracted_category: str | None = None
        if self._self_query is not None and self._enable_self_query:
            sq_res = self._self_query.extract_zero_llm(normalized)
            if sq_res.extracted_filter is not None:
                extracted_filter = sq_res.extracted_filter.model_dump(mode="json")
            extracted_category = sq_res.extracted_category

        return QueryPlan(
            original_query=query,
            normalized_query=normalized,
            sub_queries=sub_queries[: self._max_sub_queries],
            expanded_queries=expanded,
            exact_codes=exact_codes,
            intent=intent,
            llm_rewritten=False,
            extracted_filter=extracted_filter,
            extracted_category=extracted_category,
        )

    async def plan(
        self,
        query: str,
        *,
        mode: Literal["auto", "fast", "deep"] = "auto",
        conversation_history: Sequence[tuple[str, str]] = (),
    ) -> QueryPlan:
        working_query = query
        rewritten: str | None = None
        if self._rewriter is not None:
            candidate = await self._rewriter.rewrite(query, conversation_history=conversation_history)
            if candidate and candidate != " ".join(query.strip().split()):
                rewritten = candidate
                working_query = candidate

        base = self.plan_zero_llm(working_query)
        updates: dict[str, Any] = {
            "original_query": query,
            "rewritten_query": rewritten,
        }

        if self._self_query is not None and self._enable_self_query:
            sq_res = await self._self_query.extract(working_query)
            updates["extracted_filter"] = (
                sq_res.extracted_filter.model_dump(mode="json")
                if sq_res.extracted_filter is not None
                else None
            )
            updates["extracted_category"] = sq_res.extracted_category

        if mode == "deep" and self._llm_expander is not None:
            expanded = await self._llm_expander(base.normalized_query)
            merged = list(base.sub_queries)
            for item in expanded:
                cleaned = " ".join(item.strip().split())
                if cleaned and cleaned not in merged and len(merged) < self._max_sub_queries:
                    merged.append(cleaned)
            updates["sub_queries"] = merged
            updates["llm_rewritten"] = True

        if self._hyde is not None:
            hyde_doc = await self._hyde.generate(working_query, exact_codes=base.exact_codes)
            if hyde_doc:
                updates["hyde_document"] = hyde_doc

        return base.model_copy(update=updates)


# ---------------------------------------------------------------------------
# 2. Parameterized Metadata Filter AST (R-02)
# ---------------------------------------------------------------------------


class FilterPredicate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    field: FilterField
    op: FilterOp
    value: FilterScalar | list[FilterScalar]

    @field_validator("field")
    @classmethod
    def _validate_field_allowlist(cls, value: str) -> str:
        if value in _CORE_FILTER_FIELDS or _ATTR_FIELD_RE.match(value):
            return value
        raise ValueError(
            f"FILTER_FIELD_FORBIDDEN: {value!r} is not an allowed core field or safe `attr.<name>`."
        )

    @model_validator(mode="after")
    def _validate_temporal_value(self) -> FilterPredicate:
        if self.field == "updated_at" and self.op in ("eq", "neq", "gte", "lte"):
            raw = str(self.value).strip()
            try:
                datetime.fromisoformat(raw.replace("Z", "+00:00"))
            except ValueError as exc:
                raise ValueError(
                    f"FILTER_INVALID_TIMESTAMP: updated_at value {self.value!r} must be valid ISO-8601."
                ) from exc
        return self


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


def _extract_evidence_field(ev: RetrievedEvidence, field_name: str) -> Any:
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
    m = _ATTR_FIELD_RE.match(field_name)
    if m:
        attr_key = m.group(1)
        attrs = chunk.metadata.get("attrs")
        if isinstance(attrs, dict) and attr_key in attrs:
            return attrs[attr_key]
        return chunk.metadata.get(attr_key)
    return ""


def _to_number(val: Any) -> float | None:
    if isinstance(val, bool) or val is None:
        return None
    if isinstance(val, (int, float)):
        return float(val)
    try:
        return float(str(val).strip())
    except ValueError:
        return None


def _match_predicate(ev: RetrievedEvidence, pred: FilterPredicate) -> bool:
    actual = _extract_evidence_field(ev, pred.field)
    if actual is None:
        return False

    if pred.op in ("eq", "neq"):
        if isinstance(pred.value, (int, float)) and not isinstance(pred.value, bool):
            a_num = _to_number(actual)
            eq_res = a_num is not None and a_num == float(pred.value)
        else:
            eq_res = str(actual) == str(pred.value)
        return eq_res if pred.op == "eq" else not eq_res

    if pred.op == "in":
        allowed = pred.value if isinstance(pred.value, list) else [pred.value]
        a_num = _to_number(actual)
        for item in allowed:
            if isinstance(item, (int, float)) and not isinstance(item, bool):
                if a_num is not None and a_num == float(item):
                    return True
            elif str(actual) == str(item):
                return True
        return False

    if pred.op == "contains":
        return str(pred.value).lower() in str(actual).lower()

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
        if isinstance(pred.value, (int, float)) and not isinstance(pred.value, bool):
            a_num = _to_number(actual)
            if a_num is None:
                return False
            return a_num >= float(pred.value) if pred.op == "gte" else a_num <= float(pred.value)
        return str(actual) >= str(pred.value) if pred.op == "gte" else str(actual) <= str(pred.value)
    return False


def evaluate_filter_ast(ev: RetrievedEvidence, ast: FilterGroup) -> bool:
    """Evaluate a validated metadata FilterGroup AST against an in-memory RetrievedEvidence."""
    _validate_filter_bounds(ast)
    outcomes = [_match_predicate(ev, p) for p in ast.predicates]
    outcomes.extend(evaluate_filter_ast(ev, g) for g in ast.groups)
    if not outcomes:
        return True
    return all(outcomes) if ast.logic == "AND" else any(outcomes)


def escape_sql_like_wildcards(value: str) -> str:
    """Escape SQL LIKE/ILIKE metacharacters (`\\`, `%`, `_`) using `\\` as escape char."""
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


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

    def _resolve_col(field_name: str, *, numeric: bool) -> str:
        if field_name in col_map:
            return col_map[field_name]
        m = _ATTR_FIELD_RE.match(field_name)
        if not m:
            raise ValueError(f"Unsupported filter field: {field_name!r}")
        key = m.group(1)
        if dialect == "postgres":
            base_expr = f"c.metadata->'attrs'->>'{key}'"
            return f"({base_expr})::double precision" if numeric else base_expr
        base_expr = f"json_extract(c.metadata, '$.attrs.{key}')"
        return f"CAST({base_expr} AS REAL)" if numeric else base_expr

    def _compile_group(group: FilterGroup) -> str:
        clauses: list[str] = []
        for pred in group.predicates:
            is_num = isinstance(pred.value, (int, float)) and not isinstance(pred.value, bool)
            col = _resolve_col(pred.field, numeric=is_num)
            if pred.op == "eq":
                clauses.append(f"{col} = {ph}")
                params.append(float(pred.value) if is_num else str(pred.value))  # type: ignore[arg-type]
            elif pred.op == "neq":
                clauses.append(f"{col} <> {ph}")
                params.append(float(pred.value) if is_num else str(pred.value))  # type: ignore[arg-type]
            elif pred.op == "contains":
                col_str = _resolve_col(pred.field, numeric=False)
                escaped = escape_sql_like_wildcards(str(pred.value))
                if dialect == "postgres":
                    clauses.append(f"{col_str} ILIKE {ph} ESCAPE '\\'")
                else:
                    clauses.append(f"LOWER({col_str}) LIKE LOWER({ph}) ESCAPE '\\'")
                params.append(f"%{escaped}%")
            elif pred.op == "in":
                vals = pred.value if isinstance(pred.value, list) else [pred.value]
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
                params.append(float(pred.value) if is_num else str(pred.value))  # type: ignore[arg-type]
            elif pred.op == "lte":
                clauses.append(f"{col} <= {ph}")
                params.append(float(pred.value) if is_num else str(pred.value))  # type: ignore[arg-type]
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
        compressed_raw = ev.chunk.metadata.get("compressed_content")
        is_compressed = isinstance(compressed_raw, str) and bool(compressed_raw.strip())
        display_source: str = (
            compressed_raw if isinstance(compressed_raw, str) and compressed_raw.strip() else full
        )
        truncated = len(display_source) > self._preview_chars
        preview = display_source[: self._preview_chars] if truncated else display_source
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
            "truncated_preview": truncated or is_compressed,
            "full_chars": len(full),
        }
        if is_compressed:
            item["context_compressed"] = True
        if ev.chunk.metadata.get("rse_stitched"):
            item["rse_stitched"] = True
        if truncated or is_compressed:
            item["fetch_hint"] = f"Call kb_fetch(doc_id='{handle}') to inspect all {len(full)} chars."
        return item


class RetrievalLedger(BaseModel):
    """3-stage auditable retrieval ledger (`recall slice`): candidates -> reranked -> cited."""

    model_config = ConfigDict(extra="forbid")

    plan: dict[str, Any] = Field(default_factory=dict)
    candidates: list[dict[str, Any]] = Field(default_factory=list)
    reranked: list[dict[str, Any]] = Field(default_factory=list)
    cited_chunk_ids: list[str] = Field(default_factory=list)
    dropped_summary: dict[str, int] = Field(default_factory=dict)
    prompt_digest: dict[str, Any] = Field(default_factory=dict)

    def record_prompt_digest(self, question: str) -> None:
        from hashlib import sha256

        self.prompt_digest = {
            "question_chars": len(question),
            "question_sha256": sha256(question.encode("utf-8")).hexdigest()[:16],
        }

    def record_dropped(self, reason: str, count: int) -> None:
        if count > 0:
            self.dropped_summary[reason] = self.dropped_summary.get(reason, 0) + int(count)

    def record_candidates(self, items: Sequence[RetrievedEvidence], *, channel: str) -> None:
        for ev in items:
            meta = ev.chunk.metadata
            entry: dict[str, Any] = {
                "chunk_id": ev.chunk.chunk_id,
                "doc_id": ev.chunk.doc_id,
                "channel": channel,
                "raw_score": round(ev.score, 6),
            }
            for key in ("raw_dense_cosine", "raw_lexical_score", "pre_boost_score"):
                if key in meta and meta[key] is not None:
                    try:
                        entry[key] = round(float(meta[key]), 6)
                    except (TypeError, ValueError):
                        continue
            self.candidates.append(entry)

    def record_reranked(self, items: Sequence[RetrievedEvidence], *, registry: ChunkHandleRegistry) -> None:
        for ev in items:
            self.reranked.append(
                {
                    "handle": registry.register(ev),
                    "chunk_id": ev.chunk.chunk_id,
                    "doc_id": ev.chunk.doc_id,
                    "score": round(ev.score, 6),
                    "rerank_degraded": bool(ev.chunk.metadata.get("rerank_degraded", False)),
                    "rse_stitched": bool(ev.chunk.metadata.get("rse_stitched", False)),
                    "context_compressed": bool(ev.chunk.metadata.get("context_compressed", False)),
                }
            )

    def record_cited(self, chunk_ids: Sequence[str]) -> None:
        for cid in chunk_ids:
            if cid not in self.cited_chunk_ids:
                self.cited_chunk_ids.append(cid)
