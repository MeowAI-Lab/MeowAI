"""High-Precision Zero-Hallucination Text2SQL Helpers: ER/Formula RAG & Chain-of-Table (Phase 8B).

Complements `SafeReadOnlySQLTrack`'s 8-Check Static SQL Guard:
1. `SchemaFormulaRegistry`: stores authoritative wide-table schemas, ER foreign-key relations,
   and business KPI calculation formulas, retrieving only the relevant subset per question
   so LLMs never hallucinate column names or metric definitions.
2. `ChainOfTableExecutor`: executes safe, zero-`eval()` multi-step table transformations
   (`filter_rows`, `sort_rows`, `group_aggregate`, `add_derived_column`, `select_columns`)
   over read-only SQL result rows with full step-by-step audit lineage.
"""

from __future__ import annotations

import re
import unicodedata
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


def _toks(text: str) -> set[str]:
    norm = unicodedata.normalize("NFKC", text).lower()
    words = re.findall(r"[a-z0-9_]+", norm)
    cjk_runs = re.findall(r"[\u4e00-\u9fff]+", norm)
    out: set[str] = set(words)
    for run in cjk_runs:
        if len(run) == 1:
            out.add(run)
        else:
            for i in range(len(run) - 1):
                out.add(run[i : i + 2])
    return out


class TableSchemaSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    table_name: str = Field(min_length=1)
    description: str = ""
    primary_key: str = "id"
    columns: dict[str, str] = Field(default_factory=dict)


class ERRelationSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_table: str
    source_column: str
    target_table: str
    target_column: str
    relation_type: str = "N:1"
    description: str = ""


class FormulaSpec(BaseModel):
    model_config = ConfigDict(extra="forbid")

    formula_id: str = Field(min_length=1)
    metric_name: str = Field(min_length=1)
    expression: str = Field(min_length=1)
    unit: str = ""
    description: str = ""
    required_tables: list[str] = Field(default_factory=list)


@dataclass(frozen=True, slots=True)
class Text2SQLContextBundle:
    tables: tuple[TableSchemaSpec, ...]
    relations: tuple[ERRelationSpec, ...]
    formulas: tuple[FormulaSpec, ...]

    def render_prompt_context(self) -> str:
        lines: list[str] = []
        if self.tables:
            lines.append("### Authoritative Tables & Columns")
            for t in self.tables:
                cols = ", ".join(f"{k} ({v})" for k, v in t.columns.items())
                lines.append(f"- `{t.table_name}` (PK={t.primary_key}): {t.description} | Columns: {cols}")
        if self.relations:
            lines.append("### ER Join Keys")
            for r in self.relations:
                lines.append(
                    f"- `{r.source_table}.{r.source_column}` -> `{r.target_table}.{r.target_column}` "
                    f"({r.relation_type}): {r.description}"
                )
        if self.formulas:
            lines.append("### Authoritative Metric Formulas")
            for f in self.formulas:
                lines.append(f"- {f.metric_name}: `{f.expression}` ({f.unit}) — {f.description}")
        return "\n".join(lines)


class SchemaFormulaRegistry:
    """RAG retrieval registry for wide-table schemas, ER links, and authoritative KPI formulas."""

    def __init__(self) -> None:
        self._tables: dict[str, TableSchemaSpec] = {}
        self._relations: list[ERRelationSpec] = []
        self._formulas: dict[str, FormulaSpec] = {}

    def register_table(self, spec: TableSchemaSpec) -> None:
        self._tables[spec.table_name.lower()] = spec

    def register_relation(self, rel: ERRelationSpec) -> None:
        self._relations.append(rel)

    def register_formula(self, formula: FormulaSpec) -> None:
        self._formulas[formula.formula_id] = formula

    def import_ontology_schema_hints(self, hints: dict[str, Any]) -> int:
        """Ingest `MeowOntology.export_sql_schema_hints()` output into the Text2SQL registry."""
        added = 0
        for raw_tbl in hints.get("tables", []):
            if not isinstance(raw_tbl, dict) or not raw_tbl.get("table_name"):
                continue
            self.register_table(
                TableSchemaSpec(
                    table_name=str(raw_tbl["table_name"]),
                    description=str(raw_tbl.get("description", "")),
                    primary_key=str(raw_tbl.get("primary_key", "id")),
                    columns={str(k): str(v) for k, v in (raw_tbl.get("columns") or {}).items()},
                )
            )
            added += 1
        return added

    def retrieve_context(
        self,
        question: str,
        *,
        top_tables: int = 3,
        top_formulas: int = 3,
    ) -> Text2SQLContextBundle:
        q_toks = _toks(question)
        scored_tables: list[tuple[float, TableSchemaSpec]] = []
        for tbl in self._tables.values():
            hay = f"{tbl.table_name} {tbl.description} {' '.join(tbl.columns.keys())} {' '.join(tbl.columns.values())}"
            t_toks = _toks(hay)
            sc = (len(q_toks & t_toks) / len(q_toks)) if q_toks else 0.0
            if sc > 0 or len(self._tables) <= top_tables:
                scored_tables.append((sc, tbl))
        scored_tables.sort(key=lambda pair: pair[0], reverse=True)
        picked_tables = [t for _, t in scored_tables[: max(1, top_tables)]]

        scored_formulas: list[tuple[float, FormulaSpec]] = []
        for f in self._formulas.values():
            hay = f"{f.metric_name} {f.expression} {f.description}"
            f_toks = _toks(hay)
            sc = (len(q_toks & f_toks) / len(q_toks)) if q_toks else 0.0
            if sc > 0:
                scored_formulas.append((sc, f))
        scored_formulas.sort(key=lambda pair: pair[0], reverse=True)
        picked_formulas = [f for _, f in scored_formulas[: max(1, top_formulas)]]

        # Ensure any tables required by matched formulas are also included
        picked_names = {t.table_name.lower() for t in picked_tables}
        for f in picked_formulas:
            for req_tbl in f.required_tables:
                low = req_tbl.lower()
                if low in self._tables and low not in picked_names:
                    picked_tables.append(self._tables[low])
                    picked_names.add(low)

        matched_rels = [
            r
            for r in self._relations
            if r.source_table.lower() in picked_names or r.target_table.lower() in picked_names
        ]
        return Text2SQLContextBundle(
            tables=tuple(picked_tables),
            relations=tuple(matched_rels),
            formulas=tuple(picked_formulas),
        )


TableOpName = Literal[
    "filter_rows",
    "sort_rows",
    "group_aggregate",
    "add_derived_column",
    "select_columns",
]


@dataclass(frozen=True, slots=True)
class TableStep:
    op: TableOpName
    params: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class ChainOfTableTrace:
    final_rows: list[dict[str, Any]]
    step_history: list[dict[str, Any]]


def _as_float(val: Any) -> float:
    return float(val)


class ChainOfTableExecutor:
    """Safe, zero-`eval()` multi-step table transformation engine for Chain-of-Table reasoning."""

    def execute(
        self,
        rows: list[dict[str, Any]],
        steps: list[TableStep],
    ) -> ChainOfTableTrace:
        current = [dict(r) for r in rows]
        history: list[dict[str, Any]] = []

        for idx, step in enumerate(steps, start=1):
            before_cnt = len(current)
            if step.op == "filter_rows":
                col = str(step.params["column"])
                op = str(step.params.get("op", "eq"))
                target = step.params["value"]
                filtered: list[dict[str, Any]] = []
                for row in current:
                    val = row.get(col)
                    if val is None:
                        continue
                    if _match_table_filter(val, op, target):
                        filtered.append(row)
                current = filtered

            elif step.op == "sort_rows":
                col = str(step.params["column"])
                desc = bool(step.params.get("descending", False))
                current.sort(key=lambda r: (r.get(col) is None, r.get(col)), reverse=desc)

            elif step.op == "add_derived_column":
                new_col = str(step.params["new_column"])
                lhs_col = str(step.params["lhs"])
                rhs_col = str(step.params["rhs"])
                arith = str(step.params["arith"])  # add | sub | mul | div | ratio
                for row in current:
                    a = _as_float(row[lhs_col])
                    b = _as_float(row[rhs_col])
                    if arith == "add":
                        row[new_col] = round(a + b, 6)
                    elif arith == "sub":
                        row[new_col] = round(a - b, 6)
                    elif arith == "mul":
                        row[new_col] = round(a * b, 6)
                    elif arith in ("div", "ratio"):
                        row[new_col] = round(a / b, 6) if b != 0.0 else None
                    else:
                        raise ValueError(f"Unsupported arithmetic operator: {arith!r}")

            elif step.op == "group_aggregate":
                group_col = str(step.params["group_by"])
                agg_col = str(step.params["agg_column"])
                agg_fn = str(step.params.get("agg_fn", "sum"))  # sum | avg | count | min | max
                out_col = str(step.params.get("output_column", f"{agg_fn}_{agg_col}"))
                buckets: dict[Any, list[dict[str, Any]]] = defaultdict(list)
                for row in current:
                    buckets[row.get(group_col)].append(row)
                aggregated: list[dict[str, Any]] = []
                for g_val, grp_rows in buckets.items():
                    nums = [_as_float(r[agg_col]) for r in grp_rows if r.get(agg_col) is not None]
                    if agg_fn == "count":
                        res_val: Any = len(grp_rows)
                    elif not nums:
                        res_val = None
                    elif agg_fn == "sum":
                        res_val = round(sum(nums), 6)
                    elif agg_fn == "avg":
                        res_val = round(sum(nums) / len(nums), 6)
                    elif agg_fn == "min":
                        res_val = min(nums)
                    elif agg_fn == "max":
                        res_val = max(nums)
                    else:
                        raise ValueError(f"Unsupported agg_fn: {agg_fn!r}")
                    aggregated.append({group_col: g_val, out_col: res_val})
                current = aggregated

            elif step.op == "select_columns":
                cols = [str(c) for c in step.params["columns"]]
                current = [{c: r.get(c) for c in cols} for r in current]

            history.append(
                {
                    "step": idx,
                    "op": step.op,
                    "rows_before": before_cnt,
                    "rows_after": len(current),
                }
            )

        return ChainOfTableTrace(final_rows=current, step_history=history)


def _match_table_filter(val: Any, op: str, target: Any) -> bool:
    if op == "eq":
        return bool(val == target)
    if op == "neq":
        return bool(val != target)
    if op == "gt":
        return _as_float(val) > _as_float(target)
    if op == "gte":
        return _as_float(val) >= _as_float(target)
    if op == "lt":
        return _as_float(val) < _as_float(target)
    if op == "lte":
        return _as_float(val) <= _as_float(target)
    if op == "contains":
        return str(target).lower() in str(val).lower()
    return False
